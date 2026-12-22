//! Surge and Surfboard profile input.
//!
//! Reads the INI-like profile format shared by Surge (iOS/macOS) and
//! Surfboard (Android): `[General]`, `[Proxy]`, `[Proxy Group]`, `[Rule]`,
//! `[Host]`, `[Ruleset <name>]`, `[WireGuard <name>]` and `[Keystore]`.
//! Sections that only make sense inside the client (`[Panel]`, `[MITM]`,
//! `[Script]`, rewrites...) are skipped with a diagnostic.
//!
//! Written from the Surge manual (<https://manual.nssurge.com/>) and the
//! Surfboard manual (<https://getsurfboard.com/docs/>, especially
//! `docs/ai-profile-guide/reference.md` in
//! <https://github.com/getsurfboard/manual>).
//!
//! Surge-only constructs map to IR forms the other targets understand:
//! `RULE-SET,<url>` and `DOMAIN-SET,<url>` become rule providers, `[Ruleset]`
//! sections inline providers, `RULE-SET,LAN` `GEOIP,LAN`, `PROTOCOL,TCP|UDP`
//! `NETWORK`, `[Host] server:` lines `nameserver-policy`, and `policy-path`
//! a proxy provider. Rule types with no IR equivalent (`USER-AGENT`,
//! `URL-REGEX`, `SUBNET`...) are kept as [`Matcher::Other`] so a Surge to
//! Surge conversion keeps them; other targets report them.

use crate::diag::{Diagnostics, Kind, group_loc, proxy_loc};
use crate::model::*;
use crate::value::{Map, Value};
use std::collections::HashMap;

/// `[General]` keys only Loon uses.
const LOON_KEYS: &[&str] = &[
    "doh-server",
    "doq-server",
    "doh3-server",
    "real-ip",
    "ip-mode",
    "interface-mode",
    "sni-sniffing",
    "ipv6-vif",
    "disable-stun",
    "geoip-url",
    "resource-parser",
    "domain-reject-mode",
    "dns-reject-mode",
    "switch-node-after-failure-times",
    "disconnect-on-policy-change",
];

/// Sections only Loon or Quantumult X use.
const FOREIGN_SECTIONS: &[&str] = &[
    "remote proxy",
    "remote filter",
    "remote rule",
    "remote script",
    "remote rewrite",
    "proxy chain",
    "plugin",
    "server_local",
    "server_remote",
    "filter_local",
    "filter_remote",
    "policy",
    "rewrite_local",
    "rewrite_remote",
];

/// True when the text is a Surge or Surfboard profile. Loon and
/// Quantumult X files, which share some of the syntax, are rejected by their
/// own sections, `[General]` keys and proxy-line style (capitalised types
/// such as `Shadowsocks`/`AnyTLS`, positional VMess/VLESS/Trojan/Hysteria 2
/// credentials, `interface-ip`/`peers=` WireGuard lines).
pub fn detect(text: &str) -> bool {
    let mut proxy = false;
    let mut group_or_rule = false;
    let mut signal = false;
    let mut section = String::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if l.to_ascii_lowercase().starts_with("#!managed-config") {
            signal = true;
            continue;
        }
        if l.starts_with('#') || l.starts_with(';') || l.starts_with("//") {
            continue;
        }
        if l.starts_with('[') && l.ends_with(']') {
            section = l[1..l.len() - 1].trim().to_ascii_lowercase();
            if FOREIGN_SECTIONS.contains(&section.as_str()) {
                return false;
            }
            match section.as_str() {
                "proxy" => proxy = true,
                "proxy group" | "rule" => group_or_rule = true,
                "host" | "keystore" | "replica" | "panel" | "header rewrite" | "body rewrite"
                | "map local" | "ssid setting" => signal = true,
                s if s.starts_with("ruleset ") || s.starts_with("wireguard ") => signal = true,
                _ => {}
            }
            continue;
        }
        let l = strip_comment(l);
        match section.as_str() {
            "general" => {
                let key = l
                    .split('=')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if LOON_KEYS.contains(&key.as_str()) {
                    return false;
                }
                if matches!(
                    key.as_str(),
                    "encrypted-dns-server"
                        | "always-real-ip"
                        | "hijack-dns"
                        | "tun-excluded-routes"
                        | "http-listen"
                        | "socks5-listen"
                        | "external-controller-access"
                        | "exclude-simple-hostnames"
                ) {
                    signal = true;
                }
            }
            "proxy" => {
                let Some((_, rest)) = split_name(l) else {
                    continue;
                };
                let parts = split_top(&rest);
                let ty = parts.first().map(String::as_str).unwrap_or("");
                if ty.chars().any(|c| c.is_ascii_uppercase()) {
                    // Loon writes `Shadowsocks`, `AnyTLS`, `Hysteria2`...
                    return false;
                }
                if ty == "wireguard" && rest.contains("interface-ip") {
                    return false;
                }
                if ty == "direct" || ty == "reject" {
                    signal = true;
                }
                if parts
                    .iter()
                    .skip(3)
                    .any(|a| a.starts_with("encrypt-method=") || a.starts_with("psk="))
                {
                    // Surge's keyed Shadowsocks / Snell credentials
                    signal = true;
                }
                if let Some(fourth) = parts.get(3)
                    && matches!(ty, "vmess" | "vless" | "trojan" | "hysteria2")
                    && (fourth.starts_with('"') || !fourth.contains('='))
                {
                    // Surge takes these credentials only as `key=value`
                    return false;
                }
            }
            "proxy group" => {
                let lower = l.to_ascii_lowercase();
                if lower.contains("policy-path=")
                    || lower.contains("include-other-group=")
                    || lower.contains("include-all-proxies=")
                    || split_name(l).is_some_and(|(_, r)| r.trim_start().starts_with("smart"))
                {
                    signal = true;
                }
            }
            "rule" => {
                let up = l.to_ascii_uppercase();
                if (up.starts_with("FINAL") && up.contains("DNS-FAILED"))
                    || up.starts_with("RULE-SET,LAN")
                    || up.starts_with("RULE-SET,SYSTEM")
                    || up.starts_with("DOMAIN-SET,")
                {
                    signal = true;
                }
            }
            _ => {}
        }
    }
    (proxy || group_or_rule) && (signal || (proxy && group_or_rule))
}

/// Parses a Surge or Surfboard profile. Returns None when it has no
/// `[Proxy]` or `[Proxy Group]` content at all.
pub fn parse(text: &str, d: &mut Diagnostics) -> Option<Config> {
    let mut p = Parser::new(d);
    p.read(text);
    p.finish()
}

// ------------------------------------------------------------- lexing

/// One comma-separated argument.
#[derive(Debug, Clone)]
struct Arg {
    /// Unquoted text (the whole argument).
    text: String,
    /// `key = value` form, with the value unquoted.
    kv: Option<(String, String)>,
}

/// Removes quotes and resolves `\"` and `\\`; other escapes stay literal.
fn unquote(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut it = inner.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\\' && matches!(it.peek(), Some('"') | Some('\\')) {
                out.push(it.next().unwrap());
            } else {
                out.push(c);
            }
        }
        out
    } else {
        s.to_string()
    }
}

/// Strips an inline comment (`#`, `;` or `//` after whitespace, outside quotes).
fn strip_comment(line: &str) -> &str {
    let b = line.as_bytes();
    let mut in_q = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' && in_q {
            i += 2;
            continue;
        }
        if c == b'"' {
            in_q = !in_q;
        } else if !in_q
            && i > 0
            && (b[i - 1] == b' ' || b[i - 1] == b'\t')
            && (c == b'#' || c == b';' || (c == b'/' && b.get(i + 1) == Some(&b'/')))
        {
            return line[..i].trim_end();
        }
        i += 1;
    }
    line
}

/// Splits on commas outside double quotes and parentheses.
fn split_top(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut depth = 0i32;
    let mut esc = false;
    for c in s.chars() {
        if esc {
            cur.push(c);
            esc = false;
            continue;
        }
        match c {
            '\\' if in_q => {
                esc = true;
                cur.push(c);
            }
            '"' => {
                in_q = !in_q;
                cur.push(c);
            }
            '(' if !in_q => {
                depth += 1;
                cur.push(c);
            }
            ')' if !in_q => {
                depth -= 1;
                cur.push(c);
            }
            ',' if !in_q && depth <= 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    out.push(cur.trim().to_string());
    out
}

fn is_key(k: &str) -> bool {
    !k.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn args(s: &str) -> Vec<Arg> {
    split_top(s)
        .into_iter()
        .filter(|t| !t.is_empty())
        .map(|t| {
            if !t.starts_with('"')
                && let Some((k, v)) = t.split_once('=')
                && is_key(k.trim())
            {
                return Arg {
                    text: unquote(&t),
                    kv: Some((k.trim().to_ascii_lowercase(), unquote(v))),
                };
            }
            Arg {
                text: unquote(&t),
                kv: None,
            }
        })
        .collect()
}

/// Splits `name = value`, honouring a quoted name.
fn split_name(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.starts_with('"') {
        let mut esc = false;
        for (i, c) in line.char_indices().skip(1) {
            if esc {
                esc = false;
                continue;
            }
            match c {
                '\\' => esc = true,
                '"' => {
                    let name = unquote(&line[..=i]);
                    let rest = line[i + 1..].trim_start().strip_prefix('=')?;
                    return Some((name, rest.trim().to_string()));
                }
                _ => {}
            }
        }
        return None;
    }
    let (n, v) = line.split_once('=')?;
    let n = n.trim();
    if n.is_empty() {
        return None;
    }
    Some((n.to_string(), v.trim().to_string()))
}

fn truthy(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Converts a Surge port expression (`80`, `80-81`, `>=50000`, `<1024`) to
/// the plain port or range other clients take.
fn port_expr(p: &str) -> Option<String> {
    let p = p.trim();
    let num = |s: &str| {
        s.trim()
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=65535).contains(n))
    };
    let (lo, hi) = if let Some(n) = p.strip_prefix(">=") {
        (num(n)?, 65535)
    } else if let Some(n) = p.strip_prefix("<=") {
        (1, num(n)?)
    } else if let Some(n) = p.strip_prefix('>') {
        (num(n)? + 1, 65535)
    } else if let Some(n) = p.strip_prefix('<') {
        (1, num(n)?.checked_sub(1)?)
    } else if let Some((a, b)) = p.split_once('-') {
        (num(a)?, num(b)?)
    } else {
        let n = num(p)?;
        (n, n)
    };
    if lo > hi || hi > 65535 || lo == 0 {
        return None;
    }
    Some(if lo == hi {
        lo.to_string()
    } else {
        format!("{lo}-{hi}")
    })
}

/// Adds a host mask to a bare IP address.
fn cidr(p: &str) -> String {
    if p.contains('/') {
        p.to_string()
    } else if p.contains(':') {
        format!("{p}/128")
    } else {
        format!("{p}/32")
    }
}

// ------------------------------------------------------------- parser

const SKIPPED: &[&str] = &[
    "panel",
    "replica",
    "url rewrite",
    "header rewrite",
    "body rewrite",
    "map local",
    "mitm",
    "script",
    "ssid setting",
    "snell server",
    "mtproto",
    "ponte",
    "port forwarding",
    "ip rewrite",
    "testing",
    "dhcp",
    "proxy chain",
];

/// Surge built-in policies and what they become in the IR.
fn builtin_policy(name: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match name.to_ascii_uppercase().as_str() {
        "DIRECT" => ("DIRECT", None),
        "REJECT" => ("REJECT", None),
        "REJECT-DROP" => ("REJECT-DROP", None),
        "REJECT-TINYGIF" => (
            "REJECT",
            Some("REJECT-TINYGIF (answer with a 1x1 GIF) became REJECT"),
        ),
        "REJECT-NO-DROP" => (
            "REJECT",
            Some("REJECT-NO-DROP (never escalate to DROP) became REJECT"),
        ),
        "CELLULAR" | "CELLULAR-ONLY" | "HYBRID" | "NO-HYBRID" => (
            "DIRECT",
            Some("Surge's interface-selecting DIRECT variants (CELLULAR, HYBRID...) became DIRECT"),
        ),
        _ => return None,
    })
}

struct Parser<'a> {
    d: &'a mut Diagnostics,
    cfg: Config,
    /// Proxy lines in order, parsed after the whole file is read so that
    /// `[WireGuard]` and `[Keystore]` sections may come later.
    proxy_lines: Vec<(usize, String)>,
    group_lines: Vec<(usize, String)>,
    rule_lines: Vec<(usize, String)>,
    host_lines: Vec<(usize, String)>,
    general: Vec<(usize, String, String)>,
    wireguard: HashMap<String, Vec<(String, String)>>,
    keystore: HashMap<String, String>,
    inline_sets: Vec<(String, Vec<(usize, String)>)>,
    /// Policy names that are aliases of built-ins (`Block = reject`).
    aliases: HashMap<String, String>,
    /// Rule-set URL (or inline name) to provider name.
    sets: HashMap<String, String>,
    /// Rule options dropped, counted per option.
    dropped_opts: Vec<(String, usize)>,
    /// One-off notes already reported.
    notes: Vec<&'static str>,
    any_proxy_section: bool,
    /// Built-in policies replaced, with a count and the first place.
    policy_notes: Vec<(&'static str, usize, String)>,
}

impl<'a> Parser<'a> {
    fn new(d: &'a mut Diagnostics) -> Self {
        Parser {
            d,
            cfg: Config {
                source: SourceFormat::Surge,
                ..Default::default()
            },
            proxy_lines: Vec::new(),
            group_lines: Vec::new(),
            rule_lines: Vec::new(),
            host_lines: Vec::new(),
            general: Vec::new(),
            wireguard: HashMap::new(),
            keystore: HashMap::new(),
            inline_sets: Vec::new(),
            aliases: HashMap::new(),
            sets: HashMap::new(),
            dropped_opts: Vec::new(),
            notes: Vec::new(),
            any_proxy_section: false,
            policy_notes: Vec::new(),
        }
    }

    fn note(&mut self, key: &'static str, kind: Kind, loc: &str, msg: &str) {
        if !self.notes.contains(&key) {
            self.notes.push(key);
            self.d.info(kind, loc, None, msg);
        }
    }

    fn read(&mut self, text: &str) {
        let mut section = String::new();
        let mut skipped: Vec<(String, usize)> = Vec::new();
        for (i, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let n = i + 1;
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            if let Some(rest) = t.strip_prefix("#!") {
                let lower = rest.to_ascii_lowercase();
                if lower.starts_with("managed-config") {
                    self.d.info(
                        Kind::FieldDropped,
                        "profile",
                        Some("#!MANAGED-CONFIG"),
                        "the managed-profile update URL and interval are not carried over (the output is a static profile; refresh it by converting the subscription again)",
                    );
                } else if lower.starts_with("include") {
                    self.d.warn(
                        Kind::Unsupported,
                        format!("input line {n}"),
                        Some("#!include"),
                        format!(
                            "`{}` pulls another file into {}; that file is not part of the input, so its content is missing. Paste it into the profile and convert again",
                            t.chars().take(80).collect::<String>(),
                            if section.is_empty() { "the top of the profile".to_string() } else { format!("section [{section}]") }
                        ),
                    );
                }
                continue;
            }
            if t.starts_with('#') || t.starts_with(';') || t.starts_with("//") {
                continue;
            }
            if t.starts_with('[') && t.ends_with(']') {
                section = t[1..t.len() - 1].trim().to_string();
                let lower = section.to_ascii_lowercase();
                if lower == "proxy" || lower == "proxy group" {
                    self.any_proxy_section = true;
                }
                if let Some(name) = section
                    .strip_prefix("Ruleset ")
                    .or_else(|| section.strip_prefix("ruleset "))
                {
                    self.inline_sets.push((name.trim().to_string(), Vec::new()));
                }
                continue;
            }
            let line = strip_comment(t).to_string();
            let lower = section.to_ascii_lowercase();
            match lower.as_str() {
                "general" => {
                    if let Some((k, v)) = line.split_once('=') {
                        self.general
                            .push((n, k.trim().to_ascii_lowercase(), v.trim().to_string()));
                    }
                }
                "proxy" => self.proxy_lines.push((n, line)),
                "proxy group" => self.group_lines.push((n, line)),
                "rule" => self.rule_lines.push((n, line)),
                "host" => self.host_lines.push((n, line)),
                "keystore" => {
                    if let Some((k, v)) = split_name(&line) {
                        self.keystore.insert(k, v);
                    }
                }
                _ if lower.starts_with("ruleset ") => {
                    if let Some(last) = self.inline_sets.last_mut() {
                        last.1.push((n, line));
                    }
                }
                _ if lower.starts_with("wireguard ") => {
                    let name = section[10..].trim().to_string();
                    if let Some((k, v)) = line.split_once('=') {
                        self.wireguard
                            .entry(name)
                            .or_default()
                            .push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
                    }
                }
                _ => match skipped.iter_mut().find(|(s, _)| *s == section) {
                    Some(e) => e.1 += 1,
                    None => skipped.push((section.clone(), 1)),
                },
            }
        }
        for (sec, count) in skipped {
            let lower = sec.to_ascii_lowercase();
            let why = if SKIPPED.contains(&lower.as_str()) {
                "it configures the Surge app itself (UI, HTTP rewriting, scripting or MITM) and has no equivalent in a proxy config"
            } else if lower.starts_with("tailscale ") {
                "Tailscale policies exist only in Surge"
            } else if sec.is_empty() {
                "these lines come before any section header"
            } else {
                "the section is not part of the Surge proxy/rule format submorph converts"
            };
            self.d.info(
                Kind::Unsupported,
                format!("[{sec}]"),
                None,
                format!("section skipped ({count} line(s)): {why}"),
            );
        }
    }

    fn finish(mut self) -> Option<Config> {
        if !self.any_proxy_section {
            return None;
        }
        // proxies first: aliases of built-ins are needed by groups and rules
        let lines = std::mem::take(&mut self.proxy_lines);
        for (n, l) in &lines {
            self.proxy_line(*n, l);
        }
        crate::names::rename_duplicates(&mut self.cfg.proxies, self.d);
        let inline = std::mem::take(&mut self.inline_sets);
        for (name, lines) in inline {
            self.inline_set(&name, &lines);
        }
        let lines = std::mem::take(&mut self.group_lines);
        for (n, l) in &lines {
            self.group_line(*n, l);
        }
        let lines = std::mem::take(&mut self.rule_lines);
        for (i, (n, l)) in lines.iter().enumerate() {
            self.rule_line(i, *n, l);
        }
        for (opt, count) in std::mem::take(&mut self.dropped_opts) {
            let why = match opt.as_str() {
                "dns-failed" => {
                    "FINAL `dns-failed` (use FINAL when DNS fails) has no equivalent; the final rule applies to every unmatched request"
                }
                "extended-matching" => {
                    "Surge `extended-matching` (also match SNI/Host) has no equivalent; rules match the connection's domain only"
                }
                "pre-matching" => {
                    "Surge `pre-matching` (reject before DNS) has no equivalent; the rule still rejects, after the normal lookup"
                }
                "force-remote-dns" | "enhanced-mode" => {
                    "Surfboard DNS option on a rule has no equivalent"
                }
                _ => "no equivalent outside Surge",
            };
            self.d.info(
                Kind::FieldDropped,
                "rules",
                Some(&opt),
                format!("rule option on {count} rule(s) not carried over: {why}"),
            );
        }
        for (note, count, first) in std::mem::take(&mut self.policy_notes) {
            self.d.info(
                Kind::Approximated,
                "policies",
                None,
                format!("{note} ({count} use(s), first: {first})"),
            );
        }
        let lines = std::mem::take(&mut self.host_lines);
        for (n, l) in &lines {
            self.host_line(*n, l);
        }
        let general = std::mem::take(&mut self.general);
        self.general(&general);
        Some(self.cfg)
    }

    // ------------------------------------------------------------ general

    fn general(&mut self, items: &[(usize, String, String)]) {
        let mut dropped: Vec<String> = Vec::new();
        let mut plain: Vec<String> = Vec::new();
        let mut enc: Vec<String> = Vec::new();
        let mut real: Vec<String> = Vec::new();
        let mut tun_excl: Vec<String> = Vec::new();
        let mut tun_incl: Vec<String> = Vec::new();
        let mut hijack: Vec<String> = Vec::new();
        let mut test_url: Option<String> = None;
        let list = |v: &str| -> Vec<String> {
            split_top(v)
                .into_iter()
                .map(|x| unquote(&x))
                .filter(|x| !x.is_empty())
                .collect()
        };
        let g = &mut self.cfg.general;
        for (_, k, v) in items {
            match k.as_str() {
                "dns-server" => {
                    for s in list(v) {
                        if s.eq_ignore_ascii_case("system") {
                            dropped.push("dns-server = system".into());
                        } else if !plain.contains(&s) {
                            plain.push(s);
                        }
                    }
                }
                "encrypted-dns-server" => {
                    for s in list(v) {
                        let s = match s.strip_prefix("h3://") {
                            Some(r) => format!("https://{r}#h3=true"),
                            None => s,
                        };
                        if !enc.contains(&s) {
                            enc.push(s);
                        }
                    }
                }
                "always-real-ip" => real.extend(list(v)),
                "hijack-dns" => hijack.extend(list(v)),
                "tun-excluded-routes" => tun_excl.extend(list(v)),
                "tun-included-routes" => tun_incl.extend(list(v)),
                "ipv6" => g.ipv6 = truthy(v),
                "loglevel" => {
                    g.log_level = Some(
                        match v.to_ascii_lowercase().as_str() {
                            "verbose" => "debug",
                            "notify" | "info" => "info",
                            "warning" => "warning",
                            "error" | "critical" => "error",
                            _ => "info",
                        }
                        .into(),
                    )
                }
                "http-listen" | "socks5-listen" => {
                    let (host, port) = match v.rsplit_once(':') {
                        Some((h, p)) => (Some(h.trim_matches(['[', ']'])), p),
                        None => (None, v.as_str()),
                    };
                    let port = port.trim().parse::<u16>().ok().filter(|p| *p > 0);
                    if k == "http-listen" {
                        g.http_port = port;
                    } else {
                        g.socks_port = port;
                    }
                    if let Some(h) = host {
                        if h == "0.0.0.0" || h == "::" || h == "*" {
                            g.allow_lan = Some(true);
                        } else if !h.is_empty() && h != "127.0.0.1" && h != "localhost" {
                            g.bind_address = Some(h.to_string());
                            g.allow_lan = Some(true);
                        }
                    }
                }
                "allow-wifi-access" => {
                    if truthy(v) == Some(true) {
                        g.allow_lan = Some(true);
                    }
                }
                "external-controller-access" => {
                    let (secret, addr) = match v.rsplit_once('@') {
                        Some((s, a)) => (Some(s.to_string()), a.to_string()),
                        None => (None, v.clone()),
                    };
                    g.external_controller = Some(addr);
                    g.secret = secret;
                }
                "proxy-test-url" => test_url = Some(v.clone()),
                // the defaults of these already match mihomo and sing-box
                "encrypted-dns-follow-outbound-mode" if truthy(v) == Some(false) => {}
                _ => dropped.push(k.clone()),
            }
        }
        if !dropped.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                "[General]",
                None,
                format!(
                    "settings with no equivalent outside Surge were not carried over: {}",
                    dropped.join(", ")
                ),
            );
        }
        if let Some(u) = test_url {
            for g in &mut self.cfg.groups {
                if (matches!(g.kind, GroupKind::UrlTest | GroupKind::Fallback)
                    || matches!(&g.kind, GroupKind::Other(t) if t == "smart")
                    || matches!(g.kind, GroupKind::LoadBalance { .. }))
                    && g.url.is_none()
                {
                    g.url = Some(u.clone());
                }
            }
        }
        if !plain.is_empty() || !enc.is_empty() || !real.is_empty() || self.cfg.dns.is_some() {
            let dns = self.cfg.dns.get_or_insert_with(|| Dns {
                enable: true,
                ..Default::default()
            });
            if enc.is_empty() {
                dns.nameserver = plain;
            } else {
                // Surge uses plain servers only to bootstrap encrypted ones
                dns.nameserver = enc;
                dns.default_nameserver = plain;
            }
            dns.fake_ip_filter = real;
            if dns.nameserver.is_empty() && !dns.nameserver_policy.is_empty() {
                // [Host] servers only: the system resolver handles the rest
                dns.nameserver = vec!["system".into()];
            }
        }
        if !tun_excl.is_empty() || !tun_incl.is_empty() || !hijack.is_empty() {
            self.cfg.tun = Some(Tun {
                enable: false,
                route_exclude_address: tun_excl,
                route_address: tun_incl,
                dns_hijack: hijack,
                ..Default::default()
            });
            self.d.info(
                Kind::Approximated,
                "[General]",
                Some("tun-excluded-routes / tun-included-routes / hijack-dns"),
                "kept as TUN settings with TUN off: Surge turns its VPN on in the app; enable TUN in the target client if you want it",
            );
        }
    }

    // ------------------------------------------------------------ proxies

    fn proxy_line(&mut self, n: usize, line: &str) {
        let Some((name, rest)) = split_name(line) else {
            self.d.error(
                Kind::Invalid,
                format!("input line {n}"),
                None,
                "[Proxy] line is not `Name = type, ...`; skipped",
            );
            return;
        };
        let a = args(&rest);
        let kind = a
            .first()
            .map(|x| x.text.to_ascii_lowercase())
            .unwrap_or_default();
        if let Some(b) = match kind.as_str() {
            "direct" if a.len() == 1 => Some("DIRECT"),
            "reject" => Some("REJECT"),
            "reject-tinygif" => Some("REJECT-TINYGIF"),
            "reject-drop" => Some("REJECT-DROP"),
            "reject-no-drop" => Some("REJECT-NO-DROP"),
            _ => None,
        } {
            // `DIRECT = direct` (subconverter writes it) only restates the
            // built-in policy; any other name becomes an alias of it.
            if !name.eq_ignore_ascii_case(b) {
                self.aliases.insert(name, b.to_string());
            }
            return;
        }
        match self.proxy(&name, &kind, &a) {
            Ok(p) => self.cfg.proxies.push(p),
            Err(e) => self.d.error(Kind::Invalid, proxy_loc(&name), None, e),
        }
    }

    fn proxy(&mut self, name: &str, kind: &str, a: &[Arg]) -> Result<Proxy, String> {
        let loc = proxy_loc(name);
        let mut kv: Vec<(String, String)> = Vec::new();
        let mut pos: Vec<String> = Vec::new();
        for x in a.iter().skip(1) {
            match &x.kv {
                Some((k, v)) => kv.push((k.clone(), v.clone())),
                None => pos.push(x.text.clone()),
            }
        }
        let mut take = |k: &str| -> Option<String> {
            let i = kv.iter().position(|(x, _)| x == k)?;
            Some(kv.remove(i).1)
        };
        const KNOWN: &[&str] = &[
            "direct",
            "http",
            "https",
            "socks5",
            "socks5-tls",
            "h2-connect",
            "ss",
            "shadowsocks",
            "custom",
            "vmess",
            "vless",
            "trojan",
            "hysteria2",
            "tuic",
            "tuic-v5",
            "anytls",
            "snell",
            "ssh",
            "wireguard",
        ];
        if !KNOWN.contains(&kind) {
            let why = match kind {
                "" => return Err("missing proxy type".into()),
                "external" => "an external proxy program runs only inside Surge Mac",
                "hysteria" => "Surge has no Hysteria v1",
                "tailscale" => "Tailscale policies exist only in Surge",
                _ => "unknown proxy type",
            };
            return Err(format!("node skipped: `{kind}`: {why}"));
        }
        let serverless = matches!(kind, "direct" | "wireguard");
        let (server, port) = if serverless {
            (String::new(), 0u16)
        } else {
            if pos.len() < 2 {
                return Err(format!("`{kind}` needs a server and a port after the type"));
            }
            let server = pos.remove(0);
            let port_s = pos.remove(0);
            let port = port_s
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| format!("port `{port_s}` is not a valid port"))?;
            (server, port)
        };
        if server.is_empty() && !serverless {
            return Err("empty server".into());
        }
        let udp = take("udp-relay").and_then(|v| truthy(&v));
        let dial = Dial {
            interface: take("interface"),
            routing_mark: None,
            tfo: take("tfo").and_then(|v| truthy(&v)),
            mptcp: None,
            ip_version: take("ip-version").and_then(|v| match v.as_str() {
                "dual" => None,
                "v4-only" => Some("ipv4".into()),
                "v6-only" => Some("ipv6".into()),
                "prefer-v4" => Some("ipv4-prefer".into()),
                "prefer-v6" => Some("ipv6-prefer".into()),
                _ => None,
            }),
            detour: take("underlying-proxy"),
        };

        // TLS
        let tls_flag = take("tls").and_then(|v| truthy(&v)).unwrap_or(false);
        let sni_raw = take("sni");
        let insecure = take("skip-cert-verify").and_then(|v| truthy(&v));
        let alpn: Vec<String> = take("alpn")
            .map(|v| {
                v.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let cert_fp = take("server-cert-fingerprint-sha256");
        let utls = take("client-fingerprint").map(|v| {
            if v.starts_with("chromium") || v == "auto" {
                "chrome".to_string()
            } else {
                v
            }
        });
        let ech = take("ech-config").map(|c| EchOpts {
            enable: true,
            config: Some(c),
        });
        let reality_pk = take("reality-public-key");
        let reality_sid = take("reality-short-id");
        let mut sni = sni_raw.clone();
        if sni
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("off"))
        {
            sni = None;
            self.d.info(
                Kind::Approximated,
                &loc,
                Some("sni"),
                "`sni=off` (send no SNI) has no equivalent; the default server name is sent",
            );
        }

        let implicit_tls = matches!(
            kind,
            "trojan"
                | "hysteria2"
                | "tuic"
                | "tuic-v5"
                | "anytls"
                | "https"
                | "socks5-tls"
                | "h2-connect"
        );
        let reality = reality_pk.map(|pk| Reality {
            public_key: pk,
            short_id: reality_sid.unwrap_or_default(),
        });
        let tls_enabled = implicit_tls || tls_flag || reality.is_some();
        let tls = if tls_enabled {
            Some(Tls {
                enabled: true,
                sni,
                insecure,
                alpn,
                utls,
                cert_fingerprint: cert_fp,
                reality,
                ech,
                client_cert: None,
                client_key: None,
                certificate: None,
            })
        } else {
            None
        };

        // ws / grpc / xhttp
        let ws = take("ws").and_then(|v| truthy(&v)).unwrap_or(false);
        let upgrade = take("ws-http-upgrade")
            .and_then(|v| truthy(&v))
            .unwrap_or(false);
        let ws_path = take("ws-path");
        let ws_headers = take("ws-headers");
        let grpc = take("grpc").and_then(|v| truthy(&v)).unwrap_or(false);
        let grpc_service = take("grpc-service-name");
        let xhttp = take("xhttp").and_then(|v| truthy(&v)).unwrap_or(false);
        let mut transport = None;
        if ws {
            let mut host = None;
            let mut headers = Vec::new();
            if let Some(h) = &ws_headers {
                for part in h.split('|') {
                    if let Some((k, v)) = part.split_once(':') {
                        let (k, v) = (k.trim(), v.trim());
                        if k.eq_ignore_ascii_case("host") {
                            host = Some(v.to_string());
                        } else if !k.is_empty() {
                            headers.push((k.to_string(), v.to_string()));
                        }
                    }
                }
            }
            let path = ws_path.unwrap_or_else(|| "/".into());
            transport = Some(if upgrade {
                Transport::HttpUpgrade {
                    path,
                    host,
                    headers,
                }
            } else {
                Transport::Ws {
                    path,
                    host,
                    headers,
                    max_early_data: None,
                    early_data_header: None,
                }
            });
        } else if grpc {
            transport = Some(Transport::Grpc {
                service_name: grpc_service.unwrap_or_default(),
            });
        } else if xhttp {
            let path = take("xhttp-path").unwrap_or_else(|| "/".into());
            let host = take("xhttp-host");
            let mode = take("xhttp-mode");
            let rest: Vec<(String, String)> = kv
                .iter()
                .filter(|(k, _)| k.starts_with("xhttp-"))
                .cloned()
                .collect();
            kv.retain(|(k, _)| !k.starts_with("xhttp-"));
            if !rest.is_empty() {
                let keys: Vec<&str> = rest.iter().map(|(k, _)| k.as_str()).collect();
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("xhttp-*"),
                    format!(
                        "only xhttp path, host and mode are carried over; dropped: {}",
                        keys.join(", ")
                    ),
                );
            }
            transport = Some(Transport::Xhttp {
                path,
                host,
                mode,
                raw: Value::Map(Vec::new()),
            });
        }
        // re-borrow after the closure captured kv mutably
        let mut take = |k: &str| -> Option<String> {
            let i = kv.iter().position(|(x, _)| x == k)?;
            Some(kv.remove(i).1)
        };
        let mut pos_iter = pos.into_iter();
        // settings the shared model leaves to `extra`, under mihomo's keys
        let mut extra: Map = Vec::new();
        let mut user_pass = |take: &mut dyn FnMut(&str) -> Option<String>| {
            let pu = pos_iter.next();
            let pp = pos_iter.next();
            let u = take("username").or(pu);
            let p = take("password").or(pp);
            (u, p)
        };

        let protocol = match kind {
            "direct" => Protocol::Direct,
            "http" | "https" => {
                let (user, password) = user_pass(&mut take);
                let headers = take("headers")
                    .map(|h| {
                        h.split([';', '|'])
                            .filter_map(|x| x.split_once(':'))
                            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                Protocol::Http {
                    user,
                    password,
                    headers,
                }
            }
            "socks5" | "socks5-tls" => {
                let (user, password) = user_pass(&mut take);
                Protocol::Socks5 { user, password }
            }
            "h2-connect" => {
                let (user, password) = user_pass(&mut take);
                self.d.warn(
                    Kind::Approximated,
                    &loc,
                    Some("type"),
                    "h2-connect (HTTP/2 CONNECT) became an HTTPS proxy (HTTP/1.1 CONNECT over TLS); the server must also accept HTTP/1.1",
                );
                take("max-streams");
                Protocol::Http {
                    user,
                    password,
                    headers: Vec::new(),
                }
            }
            "ss" | "shadowsocks" | "custom" => {
                let cipher = take("encrypt-method")
                    .or_else(|| pos_iter.next())
                    .ok_or("missing `encrypt-method`")?;
                let password = take("password")
                    .or_else(|| pos_iter.next())
                    .ok_or("missing `password`")?;
                if kind == "custom" && pos_iter.next().is_some() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("module"),
                        "the legacy `custom` module URL is not needed and was dropped",
                    );
                }
                let obfs = take("obfs");
                let obfs_host = take("obfs-host");
                if take("obfs-uri").is_some_and(|u| u != "/") {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("obfs-uri"),
                        "simple-obfs URI path has no equivalent in the IR; `/` is used",
                    );
                }
                let stls_pw = take("shadow-tls-password");
                let stls_sni = take("shadow-tls-sni");
                let stls_v = take("shadow-tls-version").and_then(|v| v.parse::<u8>().ok());
                let plugin = if let Some(pw) = stls_pw {
                    Some(SsPlugin::ShadowTls {
                        host: stls_sni.unwrap_or_default(),
                        password: Some(pw),
                        version: stls_v.unwrap_or(2),
                    })
                } else {
                    obfs.filter(|m| m != "none" && !m.is_empty())
                        .map(|m| SsPlugin::Obfs {
                            mode: m,
                            host: obfs_host,
                        })
                };
                Protocol::Shadowsocks {
                    cipher: cipher.to_ascii_lowercase(),
                    password,
                    plugin,
                    udp_over_tcp: None,
                    udp_over_tcp_version: None,
                }
            }
            "vmess" => {
                let uuid = take("username")
                    .or_else(|| pos_iter.next())
                    .ok_or("missing `username` (the VMess UUID)")?;
                let security = match take("encrypt-method").as_deref() {
                    Some("chacha20-ietf-poly1305") | Some("chacha20-poly1305") => {
                        "chacha20-poly1305".to_string()
                    }
                    Some("aes-128-gcm") => "aes-128-gcm".to_string(),
                    _ => "auto".to_string(),
                };
                if take("vmess-aead").and_then(|v| truthy(&v)) == Some(false) {
                    self.d.info(
                        Kind::Approximated,
                        &loc,
                        Some("vmess-aead"),
                        "`vmess-aead=false` (legacy header) became alterId 0 (AEAD header), which every V2Ray 4.28+ server accepts",
                    );
                }
                Protocol::Vmess {
                    uuid,
                    alter_id: 0,
                    security,
                    global_padding: None,
                    authenticated_length: None,
                    packet_encoding: None,
                }
            }
            "vless" => {
                let uuid = take("username")
                    .or_else(|| pos_iter.next())
                    .ok_or("missing `username` (the VLESS ID)")?;
                Protocol::Vless {
                    uuid,
                    flow: take("flow"),
                    packet_encoding: None,
                    encryption: take("encryption").filter(|e| e != "none"),
                }
            }
            "trojan" => Protocol::Trojan {
                password: take("password")
                    .or_else(|| pos_iter.next())
                    .ok_or("missing `password`")?,
            },
            "hysteria2" => {
                let password = take("password")
                    .or_else(|| pos_iter.next())
                    .ok_or("missing `password`")?;
                let ports = take("port-hopping").map(|v| {
                    v.split([';', ','])
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .collect::<Vec<_>>()
                        .join(",")
                });
                let hop_interval = take("port-hopping-interval").and_then(|v| v.parse().ok());
                let down = take("download-bandwidth").map(|v| format!("{} Mbps", v.trim()));
                let up = take("upload-bandwidth").map(|v| format!("{} Mbps", v.trim()));
                let (obfs, obfs_password) = if let Some(p) = take("gecko-password") {
                    take("salamander-password");
                    (Some("gecko".to_string()), Some(p))
                } else if let Some(p) = take("salamander-password") {
                    (Some("salamander".to_string()), Some(p))
                } else {
                    (None, None)
                };
                Protocol::Hysteria2 {
                    password,
                    ports,
                    hop_interval,
                    obfs,
                    obfs_password,
                    up,
                    down,
                }
            }
            "tuic" | "tuic-v5" => {
                let token = if kind == "tuic" {
                    Some(take("token").ok_or("missing `token` (TUIC v4)")?)
                } else {
                    None
                };
                if take("port-hopping").is_some() {
                    take("port-hopping-interval");
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("port-hopping"),
                        "TUIC port hopping has no equivalent in the IR; the node uses its main port",
                    );
                }
                Protocol::Tuic {
                    uuid: take("uuid"),
                    password: take("password"),
                    token,
                    congestion_control: None,
                    udp_relay_mode: None,
                    zero_rtt: None,
                    heartbeat: None,
                }
            }
            "anytls" => Protocol::AnyTls {
                password: take("password")
                    .or_else(|| pos_iter.next())
                    .ok_or("missing `password`")?,
                idle_session_check_interval: None,
                idle_session_timeout: None,
                min_idle_session: None,
            },
            "snell" => {
                let psk = take("psk")
                    .or_else(|| pos_iter.next())
                    .ok_or("missing `psk`")?;
                let version = take("version").and_then(|v| v.parse::<u8>().ok());
                if take("reuse").and_then(|v| truthy(&v)) == Some(true) {
                    extra.push(("reuse".into(), Value::bool(true)));
                }
                if let Some(m) = take("mode").filter(|m| !m.is_empty()) {
                    extra.push(("mode".into(), Value::str(m)));
                }
                Protocol::Snell {
                    psk,
                    version,
                    obfs_mode: take("obfs").filter(|m| m != "none"),
                    obfs_host: take("obfs-host"),
                }
            }
            "ssh" => {
                let user = take("username")
                    .or_else(|| pos_iter.next())
                    .ok_or("missing `username`")?;
                let password = take("password");
                let private_key = match take("private-key") {
                    None => None,
                    Some(id) => match self.keystore_key(&id) {
                        Some(k) => Some(k),
                        None => {
                            return Err(format!(
                                "private key `{id}` is not in the profile's [Keystore] section"
                            ));
                        }
                    },
                };
                if password.is_none() && private_key.is_none() {
                    return Err("SSH needs a password or a private key".into());
                }
                let host_key = take("server-fingerprint")
                    .map(|v| {
                        v.split(',')
                            .map(|x| x.trim().to_string())
                            .filter(|x| !x.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                Protocol::Ssh {
                    user,
                    password,
                    private_key,
                    private_key_passphrase: None,
                    host_key,
                    host_key_algorithms: Vec::new(),
                }
            }
            "wireguard" => {
                let sec = take("section-name").ok_or("missing `section-name`")?;
                let (wg, server, port) = self.wireguard_section(&sec, &loc)?;
                let mut p = Proxy {
                    name: name.to_string(),
                    server,
                    port,
                    protocol: Protocol::WireGuard(wg.0),
                    transport: None,
                    tls: None,
                    udp: None,
                    dial,
                    extra: Vec::new(),
                    variants: None,
                };
                if !wg.1.is_empty() {
                    p.extra
                        .push(("dns".into(), Value::seq_str(wg.1.iter().cloned())));
                }
                self.report_rest(&loc, &kv, &[]);
                return Ok(p);
            }
            other => return Err(format!("node skipped: unknown proxy type `{other}`")),
        };
        let rest_pos: Vec<String> = pos_iter.collect();
        if !rest_pos.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                &loc,
                None,
                format!("{} unexpected positional value(s) ignored", rest_pos.len()),
            );
        }
        let tls = match (&protocol, tls) {
            (Protocol::Direct, _) => None,
            (_, t) => t,
        };
        if tls.is_none() && (sni_raw.is_some() || insecure.is_some()) {
            // `sni` or `skip-cert-verify` on a protocol without TLS is ignored by Surge too
        }
        self.report_rest(&loc, &kv, &[]);
        Ok(Proxy {
            name: name.to_string(),
            server,
            port,
            protocol,
            transport,
            tls,
            udp,
            dial,
            extra,
            variants: None,
        })
    }

    /// Reports parameters that were not consumed.
    fn report_rest(&mut self, loc: &str, kv: &[(String, String)], _keep: &[&str]) {
        // client-side test and behaviour knobs with no proxy-level equivalent
        let quiet = [
            "test-url",
            "test-udp",
            "test-timeout",
            "block-quic",
            "no-error-alert",
            "allow-other-interface",
            "hybrid",
            "ecn",
            "reuse",
            "server-cert-verify-name",
            "idle-timeout",
            "udp-port",
            "version",
            "mode",
        ];
        if kv.is_empty() {
            return;
        }
        let keys: Vec<&str> = kv.iter().map(|(k, _)| k.as_str()).collect();
        let unknown: Vec<&&str> = keys.iter().filter(|k| !quiet.contains(k)).collect();
        let msg = format!(
            "parameters with no equivalent outside Surge were not carried over: {}",
            keys.join(", ")
        );
        if unknown.is_empty() {
            self.d.info(Kind::FieldDropped, loc, None, msg);
        } else {
            self.d.warn(Kind::FieldDropped, loc, None, msg);
        }
    }

    fn keystore_key(&self, id: &str) -> Option<String> {
        use base64::Engine;
        let v = self.keystore.get(id)?;
        let b64 = args(v).into_iter().find_map(|a| match a.kv {
            Some((k, v)) if k == "base64" => Some(v),
            _ => None,
        })?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .ok()?;
        String::from_utf8(bytes).ok()
    }

    #[allow(clippy::type_complexity)]
    fn wireguard_section(
        &mut self,
        sec: &str,
        loc: &str,
    ) -> Result<((WireGuard, Vec<String>), String, u16), String> {
        let items = self
            .wireguard
            .get(sec)
            .cloned()
            .ok_or_else(|| format!("section [WireGuard {sec}] is missing"))?;
        let mut wg = WireGuard::default();
        let mut dns = Vec::new();
        let mut peers: Vec<Vec<(String, String)>> = Vec::new();
        let mut dropped = Vec::new();
        for (k, v) in items {
            match k.as_str() {
                "private-key" => wg.private_key = unquote(&v),
                "self-ip" => wg.ip = Some(unquote(&v)),
                "self-ip-v6" => wg.ipv6 = Some(unquote(&v)),
                "dns-server" => {
                    dns = split_top(&v).into_iter().map(|x| unquote(&x)).collect();
                }
                "mtu" => wg.mtu = v.trim().parse().ok(),
                "peer" => {
                    let inner = v
                        .trim()
                        .strip_prefix('(')
                        .and_then(|x| x.strip_suffix(')'))
                        .unwrap_or(&v);
                    let items = args(inner)
                        .into_iter()
                        .filter_map(|a| a.kv)
                        .collect::<Vec<_>>();
                    peers.push(items);
                }
                _ => dropped.push(k),
            }
        }
        if !dropped.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                loc,
                None,
                format!(
                    "[WireGuard {sec}] settings not carried over: {}",
                    dropped.join(", ")
                ),
            );
        }
        if wg.private_key.is_empty() {
            return Err(format!("[WireGuard {sec}] has no private-key"));
        }
        let mut endpoint = None;
        for (i, peer) in peers.into_iter().enumerate() {
            let g = |k: &str| peer.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone());
            let ep = g("endpoint").ok_or("WireGuard peer has no endpoint")?;
            let (host, port) = ep
                .rsplit_once(':')
                .ok_or_else(|| format!("peer endpoint `{ep}` has no port"))?;
            let host = host.trim_matches(['[', ']']).to_string();
            let port: u16 = port
                .parse()
                .map_err(|_| format!("peer endpoint `{ep}` has a bad port"))?;
            let ips: Vec<String> = g("allowed-ips")
                .map(|v| {
                    v.split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if i == 0 {
                wg.public_key = g("public-key").ok_or("WireGuard peer has no public-key")?;
                wg.pre_shared_key = g("preshared-key");
                wg.allowed_ips = ips;
                wg.keepalive = g("keepalive").and_then(|v| v.parse().ok());
                wg.reserved = g("client-id").and_then(|v| {
                    let b: Option<Vec<u8>> = v.split('/').map(|x| x.trim().parse().ok()).collect();
                    b.filter(|b| b.len() == 3)
                });
                endpoint = Some((host, port));
            } else {
                let mut m = vec![
                    ("server".to_string(), Value::str(host)),
                    ("port".to_string(), Value::int(port as i64)),
                    (
                        "public-key".to_string(),
                        Value::str(g("public-key").unwrap_or_default()),
                    ),
                    ("allowed-ips".to_string(), Value::seq_str(ips)),
                ];
                if let Some(k) = g("preshared-key") {
                    m.push(("pre-shared-key".into(), Value::str(k)));
                }
                wg.extra_peers.push(Value::Map(m));
            }
        }
        let (server, port) = endpoint.ok_or_else(|| format!("[WireGuard {sec}] has no peer"))?;
        Ok(((wg, dns), server, port))
    }

    // ------------------------------------------------------------ groups

    fn policy_name(&mut self, name: &str, loc: &str) -> String {
        if let Some(b) = self.aliases.get(name) {
            return b.clone();
        }
        if let Some((b, note)) = builtin_policy(name) {
            if let Some(n) = note {
                match self.policy_notes.iter_mut().find(|(x, _, _)| *x == n) {
                    Some(e) => e.1 += 1,
                    None => self.policy_notes.push((n, 1, loc.to_string())),
                }
            }
            return b.to_string();
        }
        name.to_string()
    }

    fn group_line(&mut self, n: usize, line: &str) {
        let Some((name, rest)) = split_name(line) else {
            self.d.error(
                Kind::Invalid,
                format!("input line {n}"),
                None,
                "[Proxy Group] line is not `Name = type, ...`; skipped",
            );
            return;
        };
        let loc = group_loc(&name);
        let a = args(&rest);
        let kind_s = a
            .first()
            .map(|x| x.text.to_ascii_lowercase())
            .unwrap_or_default();
        let mut members: Vec<String> = Vec::new();
        let mut kv: Vec<(String, String)> = Vec::new();
        let mut subnet: Vec<(String, String)> = Vec::new();
        for x in a.iter().skip(1) {
            if kind_s == "subnet" || kind_s == "ssid" {
                // `default = P`, `SSID:x = P`, `TYPE:WIFI = P`
                if let Some((k, v)) = x.text.split_once('=') {
                    let (k, v) = (k.trim(), unquote(v));
                    if k.eq_ignore_ascii_case("default") || k.contains(':') || kind_s == "ssid" {
                        subnet.push((k.to_string(), v));
                        continue;
                    }
                }
            }
            match &x.kv {
                Some((k, v)) => kv.push((k.clone(), v.clone())),
                None => members.push(x.text.clone()),
            }
        }
        let mut take = |k: &str| -> Option<String> {
            let i = kv.iter().position(|(x, _)| x == k)?;
            Some(kv.remove(i).1)
        };
        let kind = match kind_s.as_str() {
            "select" => GroupKind::Select,
            "url-test" => GroupKind::UrlTest,
            "fallback" => GroupKind::Fallback,
            "load-balance" => GroupKind::LoadBalance {
                strategy: match take("persistent").and_then(|v| truthy(&v)) {
                    Some(true) => Some("consistent-hashing".into()),
                    _ => None,
                },
            },
            "smart" => GroupKind::Other("smart".into()),
            "subnet" | "ssid" => {
                let default = subnet
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("default"))
                    .map(|(_, v)| v.clone());
                let mut ms: Vec<String> = default.iter().cloned().collect();
                for (_, v) in &subnet {
                    if !ms.contains(v) {
                        ms.push(v.clone());
                    }
                }
                members = ms;
                self.d.warn(
                    Kind::Approximated,
                    &loc,
                    Some("type"),
                    format!(
                        "`{kind_s}` (pick a policy by Wi-Fi/cellular network) became a select group with its policies, the default first: {}",
                        subnet
                            .iter()
                            .map(|(k, v)| format!("{k} = {v}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                );
                GroupKind::Select
            }
            "" => {
                self.d
                    .error(Kind::Invalid, &loc, None, "missing group type; skipped");
                return;
            }
            other => {
                self.d.warn(
                    Kind::Approximated,
                    &loc,
                    Some("type"),
                    format!("unknown group type `{other}`; read as select"),
                );
                GroupKind::Select
            }
        };
        let url = take("url");
        let interval = take("interval").and_then(|v| v.parse().ok());
        let tolerance = take("tolerance").and_then(|v| v.parse().ok());
        // Surge: seconds; IR (mihomo): milliseconds
        let timeout = take("timeout")
            .and_then(|v| v.parse::<f64>().ok())
            .map(|s| (s * 1000.0) as u64);
        let hidden = take("hidden").and_then(|v| truthy(&v));
        let icon = take("icon-url");
        let include_all_proxies = take("include-all-proxies")
            .and_then(|v| truthy(&v))
            .unwrap_or(false);
        let filter = take("policy-regex-filter");
        let mut use_providers = Vec::new();
        if let Some(path) = take("policy-path") {
            let interval = take("update-interval")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(86400);
            if path.starts_with("http://") || path.starts_with("https://") {
                let mut pname = format!("{name}-policy-path");
                while self.cfg.proxy_providers.iter().any(|(k, _)| *k == pname) {
                    pname.push('_');
                }
                self.cfg.proxy_providers.push((
                    pname.clone(),
                    Value::Map(vec![
                        ("type".into(), Value::str("http")),
                        ("url".into(), Value::str(path)),
                        ("interval".into(), Value::int(interval as i64)),
                    ]),
                ));
                use_providers.push(pname);
                self.d.warn(
                    Kind::Approximated,
                    &loc,
                    Some("policy-path"),
                    "became a proxy provider; the URL serves Surge [Proxy] lines, which mihomo and sing-box cannot read, unless the server picks the format by User-Agent (many subscription servers do). If the target shows no nodes for this group, use the provider's Clash or share-link URL",
                );
            } else {
                self.d.warn(
                    Kind::Unsupported,
                    &loc,
                    Some("policy-path"),
                    format!("`{path}` is a local file on the Surge device; its nodes are not in the input"),
                );
            }
        }
        if let Some(other) = take("include-other-group") {
            for g in other.split(',').map(str::trim).filter(|g| !g.is_empty()) {
                if !members.iter().any(|m| m == g) {
                    members.push(g.to_string());
                }
            }
            self.d.info(
                Kind::Approximated,
                &loc,
                Some("include-other-group"),
                "the included groups are members of this group (nested) instead of having their members merged in",
            );
        }
        let dropped: Vec<String> = kv.iter().map(|(k, _)| k.clone()).collect();
        if !dropped.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                &loc,
                None,
                format!(
                    "parameters with no equivalent outside Surge were not carried over: {}",
                    dropped.join(", ")
                ),
            );
        }
        let members: Vec<String> =
            members
                .iter()
                .map(|m| self.policy_name(m, &loc))
                .fold(Vec::new(), |mut acc, m| {
                    if !acc.contains(&m) {
                        acc.push(m);
                    }
                    acc
                });
        let (filter, include_all_proxies) = if include_all_proxies || use_providers.is_empty() {
            (filter, include_all_proxies)
        } else {
            (filter, false)
        };
        self.cfg.groups.push(Group {
            name,
            kind,
            members,
            use_providers,
            url,
            interval,
            tolerance,
            timeout,
            lazy: None,
            filter,
            exclude_filter: None,
            exclude_type: None,
            include_all: false,
            include_all_proxies,
            include_all_providers: false,
            hidden,
            icon,
            extra: Vec::new(),
        });
    }

    // ------------------------------------------------------------ rules

    fn count_opt(&mut self, opt: &str) {
        match self.dropped_opts.iter_mut().find(|(o, _)| o == opt) {
            Some(e) => e.1 += 1,
            None => self.dropped_opts.push((opt.to_string(), 1)),
        }
    }

    /// Registers a provider for a remote list and returns its name.
    fn remote_set(&mut self, url: &str, domain_set: bool, interval: Option<u64>) -> String {
        let key = format!("{}{url}", if domain_set { "D:" } else { "R:" });
        if let Some(n) = self.sets.get(&key) {
            return n.clone();
        }
        let stem = url
            .split(['?', '#'])
            .next()
            .unwrap_or(url)
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("set");
        let stem = stem
            .rsplit_once('.')
            .map(|(a, _)| a)
            .filter(|a| !a.is_empty())
            .unwrap_or(stem);
        let mut name: String = stem
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        if name.is_empty() {
            name = "set".into();
        }
        let base = name.clone();
        let mut k = 2;
        while self.cfg.rule_providers.iter().any(|p| p.name == name) {
            name = format!("{base}-{k}");
            k += 1;
        }
        self.cfg.rule_providers.push(RuleProvider {
            name: name.clone(),
            kind: "http".into(),
            behavior: if domain_set { "domain" } else { "classical" }.into(),
            format: Some("text".into()),
            url: Some(url.to_string()),
            path: None,
            interval,
            proxy: None,
            payload: Vec::new(),
            extra: Vec::new(),
        });
        if domain_set {
            self.note(
                "domainset",
                Kind::Approximated,
                "rules",
                "DOMAIN-SET lists became `domain` rule providers in text format: their `.example.com` lines match subdomains only in mihomo (Surge also matches example.com itself)",
            );
        } else {
            self.note(
                "ruleset",
                Kind::Approximated,
                "rules",
                "RULE-SET lists became `classical` rule providers in text format: Surge-only line types in them (USER-AGENT, URL-REGEX...) are skipped by mihomo, and sing-box needs a source or binary rule set",
            );
        }
        self.sets.insert(key, name.clone());
        name
    }

    fn inline_set(&mut self, name: &str, lines: &[(usize, String)]) {
        let loc = format!("[Ruleset {name}]");
        let mut payload = Vec::new();
        for (n, l) in lines {
            let parts = split_top(l);
            let (m, opts) = match self.matcher(&parts, &loc, true) {
                Ok(x) => x,
                Err(e) => {
                    self.d.warn(
                        Kind::Unsupported,
                        &loc,
                        None,
                        format!("line {n} `{l}` dropped: {e}"),
                    );
                    continue;
                }
            };
            if let Matcher::Other(t, _) = &m {
                self.d.warn(
                    Kind::Unsupported,
                    &loc,
                    None,
                    format!(
                        "line {n} `{l}` dropped: rule providers cannot hold Surge-only `{t}` lines"
                    ),
                );
                continue;
            }
            let Some(text) = crate::output::mihomo::matcher_text(&m) else {
                continue;
            };
            let mut text = text;
            if opts.contains(&"no-resolve".to_string()) {
                text.push_str(",no-resolve");
            }
            payload.push(text);
        }
        let mut pname = name.to_string();
        while self.cfg.rule_providers.iter().any(|p| p.name == pname) {
            pname.push('_');
        }
        self.cfg.rule_providers.push(RuleProvider {
            name: pname.clone(),
            kind: "inline".into(),
            behavior: "classical".into(),
            format: None,
            url: None,
            path: None,
            interval: None,
            proxy: None,
            payload,
            extra: Vec::new(),
        });
        self.sets.insert(format!("I:{name}"), pname);
    }

    /// Parses `TYPE,value[,options]` (no policy). Returns the matcher and
    /// the remaining option words.
    fn matcher(
        &mut self,
        parts: &[String],
        loc: &str,
        in_set: bool,
    ) -> Result<(Matcher, Vec<String>), String> {
        let ty = parts
            .first()
            .map(|t| t.trim().to_ascii_uppercase())
            .unwrap_or_default();
        let val = parts.get(1).map(|v| unquote(v)).unwrap_or_default();
        let opts: Vec<String> = parts.iter().skip(2).map(|x| x.trim().to_string()).collect();
        if matches!(ty.as_str(), "AND" | "OR" | "NOT") {
            let raw = parts.get(1).cloned().unwrap_or_default();
            let inner = raw
                .trim()
                .strip_prefix('(')
                .and_then(|x| x.strip_suffix(')'))
                .ok_or_else(|| format!("{ty} expects `((rule),(rule))`"))?;
            let mut subs = Vec::new();
            for item in split_top(inner) {
                let item = item.trim();
                let body = item
                    .strip_prefix('(')
                    .and_then(|x| x.strip_suffix(')'))
                    .ok_or_else(|| format!("bad sub-rule `{item}`"))?;
                let (m, _) = self.matcher(&split_top(body), loc, true)?;
                subs.push(m);
            }
            let m = match ty.as_str() {
                "AND" => Matcher::And(subs),
                "OR" => Matcher::Or(subs),
                _ => {
                    if subs.len() != 1 {
                        return Err("NOT takes exactly one sub-rule".into());
                    }
                    Matcher::Not(Box::new(subs.remove(0)))
                }
            };
            return Ok((m, opts));
        }
        if val.is_empty() {
            return Err(format!("{ty} has no value"));
        }
        let interval = opts
            .iter()
            .find_map(|o| o.strip_prefix("update-interval="))
            .and_then(|v| v.trim().parse().ok());
        let m = match ty.as_str() {
            "DOMAIN" => Matcher::Domain(val),
            "DOMAIN-SUFFIX" => Matcher::DomainSuffix(val.trim_start_matches('.').to_string()),
            "DOMAIN-KEYWORD" => Matcher::DomainKeyword(val),
            "DOMAIN-WILDCARD" => Matcher::DomainWildcard(val),
            "IP-CIDR" | "IP-CIDR6" => Matcher::IpCidr(cidr(&val)),
            "GEOIP" => Matcher::Geoip(val.to_ascii_uppercase()),
            "IP-ASN" => Matcher::IpAsn(val.trim_start_matches("AS").to_string()),
            "SRC-IP" => Matcher::SrcIpCidr(cidr(&val)),
            "DEST-PORT" | "DST-PORT" | "SRC-PORT" | "IN-PORT" => {
                let p = port_expr(&val).ok_or_else(|| format!("bad port expression `{val}`"))?;
                match ty.as_str() {
                    "SRC-PORT" => Matcher::SrcPort(p),
                    "IN-PORT" => Matcher::InPort(p),
                    _ => Matcher::DstPort(p),
                }
            }
            "PROCESS-NAME" => Matcher::ProcessName(val),
            "PROTOCOL" => match val.to_ascii_uppercase().as_str() {
                "TCP" => Matcher::Network("tcp".into()),
                "UDP" => Matcher::Network("udp".into()),
                other => Matcher::Other("PROTOCOL".into(), other.to_string()),
            },
            "USER-AGENT" | "URL-REGEX" | "HOSTNAME-TYPE" | "SUBNET" | "CELLULAR-RADIO"
            | "CELLULAR-CARRIER" | "DEVICE-NAME" | "MAC-ADDRESS" | "SCRIPT" => {
                Matcher::Other(ty.clone(), val)
            }
            "RULE-SET" | "DOMAIN-SET" => {
                if in_set {
                    return Err(format!("{ty} cannot be nested here"));
                }
                if ty == "RULE-SET" && val.eq_ignore_ascii_case("LAN") {
                    Matcher::Geoip("LAN".into())
                } else if ty == "RULE-SET" && val.eq_ignore_ascii_case("SYSTEM") {
                    return Err(
                        "Surge's built-in SYSTEM set (Apple system services) exists only in Surge"
                            .into(),
                    );
                } else if val.starts_with("http://") || val.starts_with("https://") {
                    Matcher::RuleSet(self.remote_set(&val, ty == "DOMAIN-SET", interval))
                } else if let Some(p) = self.sets.get(&format!("I:{val}")).cloned() {
                    Matcher::RuleSet(p)
                } else {
                    return Err(format!(
                        "`{val}` is neither a URL nor a [Ruleset] section in the profile (a local file on the Surge device is not part of the input)"
                    ));
                }
            }
            "GEOSITE" => Matcher::Geosite(val),
            "DOMAIN-REGEX" => Matcher::DomainRegex(val),
            other => return Err(format!("unknown rule type `{other}`")),
        };
        let _ = loc;
        Ok((m, opts))
    }

    fn rule_line(&mut self, i: usize, n: usize, line: &str) {
        let loc = crate::diag::rule_loc(i, line);
        let parts = split_top(line);
        let ty = parts
            .first()
            .map(|t| t.trim().to_ascii_uppercase())
            .unwrap_or_default();
        if ty == "FINAL" || ty == "MATCH" {
            let Some(target) = parts.get(1).map(|t| unquote(t)).filter(|t| !t.is_empty()) else {
                self.d
                    .error(Kind::Invalid, &loc, None, "FINAL without a policy; skipped");
                return;
            };
            for o in parts.iter().skip(2) {
                self.count_opt(o.trim());
            }
            let target = self.policy_name(&target, &loc);
            self.cfg.rules.push(Rule {
                matcher: Matcher::Match,
                target,
                no_resolve: false,
                src: false,
                raw: line.to_string(),
            });
            return;
        }
        // policy is the third field (second for logical rules, after the condition)
        if parts.len() < 3 {
            self.d.error(
                Kind::Invalid,
                &loc,
                None,
                format!("input line {n}: a rule needs a type, a value and a policy; skipped"),
            );
            return;
        }
        let target = unquote(&parts[2]);
        let mut cond = vec![parts[0].clone(), parts[1].clone()];
        let opts: Vec<String> = parts[3..].iter().map(|x| x.trim().to_string()).collect();
        cond.extend(opts.iter().cloned());
        match self.matcher(&cond[..2], &loc, false) {
            Ok((m, _)) => {
                let mut no_resolve = false;
                for o in &opts {
                    let ol = o.to_ascii_lowercase();
                    if ol == "no-resolve" {
                        no_resolve = true;
                    } else if let Some(ivs) = ol.strip_prefix("update-interval=") {
                        if let Matcher::RuleSet(name) = &m
                            && let Some(iv) = ivs.trim().parse::<u64>().ok()
                            && let Some(p) =
                                self.cfg.rule_providers.iter_mut().find(|p| &p.name == name)
                        {
                            p.interval = Some(iv);
                        }
                    } else if !ol.is_empty() {
                        self.count_opt(&ol);
                    }
                }
                let target = self.policy_name(&target, &loc);
                self.cfg.rules.push(Rule {
                    matcher: m,
                    target,
                    no_resolve,
                    src: false,
                    raw: line.to_string(),
                });
            }
            Err(e) => self
                .d
                .error(Kind::Unsupported, &loc, None, format!("rule dropped: {e}")),
        }
    }

    // ------------------------------------------------------------ hosts

    fn host_line(&mut self, n: usize, line: &str) {
        let Some((key, value)) = split_name(line) else {
            self.d.warn(
                Kind::Invalid,
                format!("input line {n}"),
                None,
                "[Host] line is not `name = value`; skipped",
            );
            return;
        };
        let loc = format!("[Host] {key}");
        let vals: Vec<String> = split_top(&value)
            .into_iter()
            .map(|v| unquote(&v))
            .filter(|v| !v.is_empty())
            .collect();
        // DNS servers: `server:a,b` (later values may repeat `server:` or not)
        let mut servers: Vec<String> = Vec::new();
        let mut addrs: Vec<String> = Vec::new();
        let mut in_servers = false;
        for v in vals {
            if let Some(s) = v.strip_prefix("server:") {
                in_servers = true;
                servers.push(s.trim().to_string());
            } else if in_servers {
                servers.push(v);
            } else {
                addrs.push(v);
            }
        }
        if v_is_script(&addrs) {
            self.d.warn(
                Kind::Unsupported,
                &loc,
                None,
                "script-based resolution exists only in Surge; dropped",
            );
            return;
        }
        // keys
        let key = if let Some(u) = key.strip_prefix("DOMAIN-SET:") {
            format!("rule-set:{}", self.remote_set(u.trim(), true, None))
        } else if let Some(u) = key.strip_prefix("RULE-SET:") {
            format!("rule-set:{}", self.remote_set(u.trim(), false, None))
        } else {
            key
        };
        if !servers.is_empty() {
            let mut out = Vec::new();
            for s in servers {
                if s.eq_ignore_ascii_case("system") || s.eq_ignore_ascii_case("syslib") {
                    out.push("system".to_string());
                } else if let Some(r) = s.strip_prefix("h3://") {
                    out.push(format!("https://{r}#h3=true"));
                } else {
                    out.push(s);
                }
            }
            let dns = self.cfg.dns.get_or_insert_with(|| Dns {
                enable: true,
                ..Default::default()
            });
            dns.nameserver_policy.push((key.clone(), out));
        }
        if !addrs.is_empty() {
            if key.starts_with("rule-set:") {
                self.d.warn(
                    Kind::Unsupported,
                    &loc,
                    None,
                    "static addresses for a whole domain list have no equivalent in hosts; dropped",
                );
                return;
            }
            self.cfg.hosts.push((key, addrs));
        }
    }
}

fn v_is_script(addrs: &[String]) -> bool {
    addrs.iter().any(|a| a.starts_with("script:"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexing() {
        let a = args(
            r#"ss, a.example, 443, encrypt-method="aes-256-gcm", password="p,w\"x", "pos=itional""#,
        );
        assert_eq!(a[0].text, "ss");
        assert_eq!(a[3].kv.as_ref().unwrap().1, "aes-256-gcm");
        assert_eq!(a[4].kv.as_ref().unwrap().1, "p,w\"x");
        assert!(a[5].kv.is_none());
        assert_eq!(a[5].text, "pos=itional");
        assert_eq!(strip_comment("a = b // c"), "a = b");
        assert_eq!(strip_comment("a = \"b # c\""), "a = \"b # c\"");
        assert_eq!(strip_comment("a = https://x/y"), "a = https://x/y");
        assert_eq!(port_expr(">=50000").as_deref(), Some("50000-65535"));
        assert_eq!(port_expr("<1024").as_deref(), Some("1-1023"));
        assert_eq!(port_expr("80").as_deref(), Some("80"));
        assert_eq!(port_expr("0"), None);
        assert_eq!(
            split_top("AND,((DOMAIN,a),(DEST-PORT,1)),P"),
            vec!["AND", "((DOMAIN,a),(DEST-PORT,1))", "P"]
        );
        assert_eq!(
            split_name(r#""a=b, c" = http, h, 1"#),
            Some(("a=b, c".into(), "http, h, 1".into()))
        );
    }

    /// The shape of a provider-generated Surge profile (fake data).
    const YYSSR_SURGE: &str = "#!MANAGED-CONFIG https://sub.example/s interval=43200 strict=true
[General]
loglevel = notify
encrypted-dns-server = https://dns.example/dns-query
skip-proxy = localhost, *.local
proxy-test-url = http://www.gstatic.com/generate_204
[Panel]
Info = title=x, content=y, style=info
[Proxy]
HK 01=anytls, hk.example, 443, password=fake, sni=hk.example
HK 02=hysteria2, hk2.example, 443, password=fake, port-hopping=\"1000-2000\", port-hopping-interval=30
[Proxy Group]
Proxy = select, auto, HK 01, HK 02
auto = url-test, HK 01, HK 02, url=http://www.gstatic.com/generate_204, interval=300
[Host]
hk.example = server:https://doh.example/dns-query, quic://doq.example
[Rule]
USER-AGENT,AppStore*,DIRECT
RULE-SET,LAN,DIRECT
FINAL,Proxy,dns-failed
";

    /// The shape of a provider-generated Surfboard profile (fake data).
    const YYSSR_SURFBOARD: &str =
        "#!MANAGED-CONFIG https://sub.example/b interval=21600 strict=false
[General]
dns-server = 223.5.5.5
encrypted-dns-server = https://dns.example/dns-query
proxy-test-url = http://www.gstatic.com/generate_204
[Host]
hk.example = server:https://doh.example/dns-query
[Proxy]
HK 01 = anytls, hk.example, 443, fake-positional-password, sni=hk.example, udp-relay=true
[Proxy Group]
Auto = url-test, HK 01, url=http://www.gstatic.com/generate_204, interval=300
[Rule]
DOMAIN-SUFFIX,example.com,Auto
FINAL,Auto
";

    #[test]
    fn detects_surge_and_surfboard() {
        assert!(detect(YYSSR_SURGE));
        assert!(detect(YYSSR_SURFBOARD));
        assert!(detect(
            "[Proxy]\nA = ss, a.example, 1, encrypt-method=aes-128-gcm, password=x\n[Proxy Group]\nG = smart, A\n"
        ));
        assert!(detect(
            "[Proxy Group]\nG = select, policy-path=https://x.example/l\n[Rule]\nFINAL,G\n"
        ));
        // a bare node list with a Surge-only section
        assert!(detect(
            "[Proxy]\nA = trojan, a.example, 443, password=x\n[Ruleset R]\nDOMAIN,a.example\n"
        ));
        let c = parse(YYSSR_SURGE, &mut Diagnostics::default()).unwrap();
        assert_eq!(c.proxies.len(), 2);
        let c = parse(YYSSR_SURFBOARD, &mut Diagnostics::default()).unwrap();
        assert!(
            matches!(&c.proxies[0].protocol, Protocol::AnyTls { password, .. } if password == "fake-positional-password")
        );
    }

    #[test]
    fn rejects_loon_and_others() {
        // Loon sections
        assert!(!detect(
            "[General]\n[Proxy]\nA = trojan, a.example, 443, password=x\n[Remote Proxy]\nSub = https://x.example\n[Rule]\nFINAL,A\n"
        ));
        assert!(!detect(
            "[Proxy]\nA = ss, a.example, 1, encrypt-method=aes-128-gcm, password=x\n[Remote Filter]\nF = NameRegex, FilterKey = HK\n"
        ));
        // Loon general keys
        assert!(!detect(
            "[General]\nip-mode = dual\n[Proxy]\nA = trojan, a.example, 443, password=x\n[Proxy Group]\nG = select, A\n"
        ));
        assert!(!detect(
            "[General]\ndoh-server = https://d.example/dns-query\n[Proxy]\nA = trojan, a.example, 443, password=x\n[Rule]\nFINAL,A\n"
        ));
        // Loon proxy-line style
        assert!(!detect(
            "[Proxy]\nA = AnyTLS, a.example, 443, \"x\"\n[Proxy Group]\nG = select, A\n"
        ));
        assert!(!detect(
            "[Proxy]\nA = Shadowsocks, a.example, 1, aes-128-gcm, \"x\"\n[Rule]\nFINAL,A\n"
        ));
        assert!(!detect(
            "[Proxy]\nA = trojan, a.example, 443, \"x\"\n[Rule]\nFINAL,A\n"
        ));
        assert!(!detect(
            "[Proxy]\nA = vmess, a.example, 443, aes-128-gcm, \"uuid\"\n[Rule]\nFINAL,A\n"
        ));
        // Quantumult X, Clash, links
        assert!(!detect(
            "[server_local]\nshadowsocks=a.example:1, method=aes-128-gcm, password=x, tag=A\n[policy]\n"
        ));
        assert!(!detect("proxies:\n  - {name: a, type: ss}\n"));
        assert!(!detect("trojan://x@a.example:443#A\n"));
        // no proxy content at all
        assert!(!detect("[General]\ndns-server = 1.1.1.1\n"));
    }
}

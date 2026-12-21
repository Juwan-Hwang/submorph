//! Loon configuration output (`.conf` / `.lcf`).
//!
//! Written against the official Loon manual (<https://nsloon.app/docs/>) and
//! the official example configuration
//! (<https://github.com/Loon0x00/LoonExampleConfig>): `[General]` with the
//! DNS keys, `[Proxy]` node lines, `[Remote Proxy]`, `[Remote Filter]`,
//! `[Proxy Group]`, `[Proxy Chain]`, `[Rule]`, `[Remote Rule]` and `[Host]`.
//!
//! Loon differs from mihomo in ways that matter for a faithful conversion:
//! - every `[Rule]` line is evaluated before any `[Remote Rule]`, so rule sets
//!   that cannot be inlined move behind the local rules (reported);
//! - there is no GEOSITE database; GEOSITE and geosite rule sets point at the
//!   classical text build of the same MetaCubeX list (reported);
//! - names are comma separated, so `,`, `=` and `"` in names are replaced.
//!
//! Anything that cannot be written is reported, never silently dropped.

use crate::ConvertOptions;
use crate::diag::{Diagnostics, Kind, group_loc, proxy_loc, rule_loc};
use crate::model::*;
use crate::value::Value;
use std::collections::{HashMap, HashSet};

/// Built-in Loon policies (manual: Policy).
const BUILTIN: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "REJECT-IMG",
    "REJECT-VIDEO",
    "REJECT-DICT",
    "REJECT-ARRAY",
    "REJECT-NO-DROP",
    "REJECT-IMG-NO-DROP",
    "REJECT-VIDEO-NO-DROP",
    "REJECT-DICT-NO-DROP",
    "REJECT-ARRAY-NO-DROP",
];

const SS_CIPHERS: &[&str] = &[
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "rc4",
    "rc4-md5",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "bf-cfb",
    "camellia-128-cfb",
    "camellia-192-cfb",
    "camellia-256-cfb",
    "cast5-cfb",
    "des-cfb",
    "idea-cfb",
    "rc2-cfb",
    "seed-cfb",
    "salsa20",
    "chacha20",
    "chacha20-ietf",
];
const SSR_CIPHERS: &[&str] = &[
    "none",
    "rc4",
    "rc4-md5-6",
    "rc4-md5",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "bf-cfb",
    "camellia-128-cfb",
    "camellia-192-cfb",
    "camellia-256-cfb",
    "salsa20",
    "chacha20",
    "chacha20-ietf",
];
const SSR_PROTOCOLS: &[&str] = &[
    "origin",
    "auth_chain_a",
    "auth_chain_b",
    "auth_aes128_md5",
    "auth_aes128_sha1",
    "auth_sha1_v4",
    "auth_sha1_v2",
    "auth_sha1",
];
const SSR_OBFS: &[&str] = &["plain", "tls1.2_ticket_auth", "http_simple", "http_post"];
const VMESS_CIPHERS: &[&str] = &[
    "none",
    "auto",
    "aes-128-cfb",
    "aes-128-gcm",
    "chacha20-ietf-poly1305",
];

/// Private ranges used to express mihomo's `GEOIP,LAN`.
pub(crate) const LAN_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

/// Renders a config as a Loon configuration file.
pub fn render(cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
    let mut r = Renderer::new(cfg, d);
    r.run(opts);
    r.finish()
}

// ---------------------------------------------------------------- helpers

/// A value that may need double quotes: Loon wraps a whole field value in
/// one pair of quotes when it contains a comma. A value containing a double
/// quote cannot be written at all.
fn qv(v: &str) -> Result<String, String> {
    if v.contains('"') {
        return Err(format!(
            "value {v:?} contains a double quote, which Loon cannot express"
        ));
    }
    if v.contains(',') || v.trim() != v || v.is_empty() {
        Ok(format!("\"{v}\""))
    } else {
        Ok(v.to_string())
    }
}

/// A value always written in double quotes (passwords, UUIDs, keys, paths).
fn qq(v: &str) -> Result<String, String> {
    if v.contains('"') {
        return Err("value contains a double quote, which Loon cannot express".to_string());
    }
    Ok(format!("\"{v}\""))
}

/// Makes a name safe for Loon's comma separated lists.
fn sanitize(name: &str) -> String {
    let mut s: String = name
        .trim()
        .chars()
        .map(|c| match c {
            ',' => '，',
            '=' => '＝',
            '"' => '＂',
            '\n' | '\r' | '\t' => ' ',
            c => c,
        })
        .collect();
    if s.is_empty() {
        s = "_".into();
    }
    if s.starts_with('#') || s.starts_with(';') || s.starts_with("//") || s.starts_with('[') {
        s.insert(0, '_');
    }
    s
}

/// mihomo `client-fingerprint` to Loon `tls-profile`.
fn tls_profile(fp: &str) -> Option<(&'static str, bool)> {
    match fp.to_ascii_lowercase().as_str() {
        "chrome" => Some(("chrome", true)),
        "edge" => Some(("chrome", false)),
        "safari" | "ios" => Some(("safari-ios18", false)),
        // Loon-native names, kept as they are
        "safari-ios18" => Some(("safari-ios18", true)),
        "safari-ios-26" => Some(("safari-ios-26", true)),
        "chrome147" => Some(("chrome147", true)),
        "default" => Some(("default", true)),
        "global" => Some(("global", true)),
        _ => None,
    }
}

/// mihomo `ip-version` to Loon `ip-mode`.
fn ip_mode(v: &str) -> Option<&'static str> {
    match v.to_ascii_lowercase().as_str() {
        "dual" => Some("dual"),
        "ipv4" | "v4-only" => Some("v4-only"),
        "ipv6" | "v6-only" => Some("v6-only"),
        "ipv4-prefer" | "prefer-v4" => Some("prefer-v4"),
        "ipv6-prefer" | "prefer-v6" => Some("prefer-v6"),
        _ => None,
    }
}

fn hex_fingerprint(fp: &str) -> Option<String> {
    let h: String = fp
        .chars()
        .filter(|c| *c != ':' && *c != ' ')
        .collect::<String>()
        .to_ascii_lowercase();
    (h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit())).then_some(h)
}

/// "100 Mbps" / "100" / "1 Gbps" to whole Mbps.
fn mbps(s: &str) -> Option<u64> {
    let l = s.trim().to_ascii_lowercase();
    let i = l
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(l.len());
    let n: f64 = l[..i].parse().ok()?;
    let unit = l[i..].trim();
    let v = if unit.starts_with('g') {
        n * 1000.0
    } else if unit.starts_with('k') {
        n / 1000.0
    } else {
        n
    };
    Some(v.max(1.0).round() as u64)
}

/// One DNS server as Loon understands it.
enum DnsServer {
    Plain(String),
    Doh(String),
    Doq(String),
    Doh3(String),
}

impl DnsServer {
    fn text(&self) -> &str {
        match self {
            DnsServer::Plain(s) | DnsServer::Doh(s) | DnsServer::Doq(s) | DnsServer::Doh3(s) => s,
        }
    }
}

/// Converts a mihomo nameserver entry. Err carries the reason.
fn dns_server(raw: &str) -> Result<(DnsServer, Option<String>), String> {
    let raw = raw.trim();
    let (main, frag) = match raw.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (raw, None),
    };
    let h3 = frag.is_some_and(|f| f.split('&').any(|p| p.eq_ignore_ascii_case("h3=true")));
    let mut note = frag
        .filter(|f| !f.split('&').all(|p| p.eq_ignore_ascii_case("h3=true")))
        .map(|f| format!("the `#{f}` options are not supported by Loon and were dropped"));
    let lower = main.to_ascii_lowercase();
    let srv = if lower == "system" || lower.starts_with("system://") {
        DnsServer::Plain("system".into())
    } else if lower.starts_with("dhcp://") {
        note = Some("DHCP DNS is written as Loon's `system`".into());
        DnsServer::Plain("system".into())
    } else if let Some(rest) = lower.strip_prefix("https://").map(|_| &main[8..]) {
        if h3 {
            DnsServer::Doh3(format!("h3://{rest}"))
        } else {
            DnsServer::Doh(main.to_string())
        }
    } else if lower.starts_with("h3://") {
        DnsServer::Doh3(main.to_string())
    } else if lower.starts_with("quic://") {
        DnsServer::Doq(main.to_string())
    } else if lower.starts_with("tls://") {
        return Err("DNS over TLS is not supported by Loon (it has UDP, DoH, DoQ and DoH3)".into());
    } else if lower.starts_with("tcp://") {
        return Err("DNS over TCP is not supported by Loon".into());
    } else if lower.starts_with("rcode://") || lower.starts_with("fakeip") {
        return Err("this special resolver has no Loon equivalent".into());
    } else {
        let host = main.strip_prefix("udp://").unwrap_or(main);
        let ok = host.parse::<std::net::IpAddr>().is_ok()
            || host.parse::<std::net::SocketAddr>().is_ok();
        if !ok {
            return Err("plain DNS servers must be IP addresses in Loon".into());
        }
        DnsServer::Plain(host.to_string())
    };
    if srv.text().contains(',') || srv.text().contains('"') {
        return Err("the address contains a comma or a quote".into());
    }
    Ok((srv, note))
}

/// mihomo domain pattern (`+.x`, `*.x`, `x`) to Loon wildcard patterns.
fn domain_patterns(p: &str) -> Vec<String> {
    if let Some(rest) = p.strip_prefix("+.") {
        vec![rest.to_string(), format!("*.{rest}")]
    } else if let Some(rest) = p.strip_prefix('.') {
        vec![format!("*.{rest}")]
    } else {
        vec![p.to_string()]
    }
}

// ---------------------------------------------------------------- rule sets

/// A rule provider as Loon can use it.
enum SetPlan {
    /// Point a `[Remote Rule]` at this URL (with an optional note).
    Remote(String, Option<String>),
    /// Replace the rule with `GEOIP,<code>` (Loon's own MMDB).
    Geoip(String),
}

/// The meta-rules-dat classical text build of a geosite/geoip list.
fn meta_classical(url: &str) -> Option<(String, &'static str, String)> {
    if !url.contains("meta-rules-dat") {
        return None;
    }
    // sing-box branch -> meta branch
    let url = if url.contains("/sing/geo") {
        url.replacen("/sing/geo", "/meta/geo", 1)
    } else if url.contains("@sing/") {
        url.replacen("@sing/", "@meta/", 1)
    } else if url.contains("/refs/heads/sing/") {
        url.replacen("/refs/heads/sing/", "/refs/heads/meta/", 1)
    } else {
        url.to_string()
    };
    if !(url.contains("/meta/") || url.contains("@meta/")) {
        return None;
    }
    let kind = if url.contains("/geo/geosite/") || url.contains("/geo-lite/geosite/") {
        "geosite"
    } else if url.contains("/geo/geoip/") || url.contains("/geo-lite/geoip/") {
        "geoip"
    } else {
        return None;
    };
    let (dir, file) = url.rsplit_once('/')?;
    let (stem, ext) = file.rsplit_once('.')?;
    if !matches!(ext, "mrs" | "yaml" | "yml" | "list" | "txt" | "srs") {
        return None;
    }
    if dir.ends_with("/classical") {
        return Some((format!("{dir}/{stem}.list"), kind, stem.to_string()));
    }
    Some((
        format!("{dir}/classical/{stem}.list"),
        kind,
        stem.to_string(),
    ))
}

/// blackmatrix7/ios_rule_script publishes the same list for Clash and Loon.
fn blackmatrix_loon(url: &str) -> Option<String> {
    if !url.contains("ios_rule_script") {
        return None;
    }
    let i = url.find("/rule/Clash/")?;
    let rest = &url[i + "/rule/Clash/".len()..];
    let (name, file) = rest.split_once('/')?;
    let stem = file.rsplit_once('.').map(|x| x.0).unwrap_or(file);
    let ok = stem == name
        || stem == format!("{name}_Classical")
        || stem == format!("{name}_No_Resolve")
        || stem == format!("{name}_Classical_No_Resolve");
    if !ok || name.contains('/') {
        return None;
    }
    Some(format!("{}/rule/Loon/{name}/{name}.list", &url[..i]))
}

/// The format of a provider, from its declaration or its URL.
fn provider_format(p: &RuleProvider) -> String {
    if let Some(f) = &p.format {
        return f.to_ascii_lowercase();
    }
    let u = p.url.as_deref().unwrap_or("").to_ascii_lowercase();
    let u = u.split(['?', '#']).next().unwrap_or("");
    if u.ends_with(".mrs") {
        "mrs".into()
    } else if u.ends_with(".srs") {
        "srs".into()
    } else if u.ends_with(".yaml") || u.ends_with(".yml") {
        "yaml".into()
    } else {
        "text".into()
    }
}

fn plan_rule_set(p: &RuleProvider) -> Result<SetPlan, String> {
    let Some(url) = p.url.as_deref().filter(|u| u.starts_with("http")) else {
        return Err(
            "Loon can only fetch rule sets over HTTP(S) and this provider has no URL and no content; supply its list with --provider".into(),
        );
    };
    let mut url = url.to_string();
    if url.ends_with(".srs")
        && let Some(m) = crate::output::rulesets::srs_to_mrs(&url)
    {
        url = m;
    }
    if let Some((list, kind, name)) = meta_classical(&url) {
        if kind == "geoip" && name.len() == 2 && name.chars().all(|c| c.is_ascii_alphabetic()) {
            return Ok(SetPlan::Geoip(name.to_ascii_uppercase()));
        }
        let note = if kind == "geosite" {
            "Loon cannot read this format; used the classical text build of the same MetaCubeX list (its few DOMAIN-REGEX lines are not documented Loon syntax and may be ignored)"
        } else {
            "Loon cannot read this format; used the classical text build of the same MetaCubeX list (it writes IPv6 ranges as IP-CIDR rather than IP-CIDR6)"
        };
        return Ok(SetPlan::Remote(list, Some(note.into())));
    }
    if p.behavior.eq_ignore_ascii_case("classical")
        && let Some(l) = blackmatrix_loon(&url)
    {
        return Ok(SetPlan::Remote(
            l,
            Some("used the Loon build of the same blackmatrix7 list".into()),
        ));
    }
    let fmt = provider_format(p);
    match (p.behavior.to_ascii_lowercase().as_str(), fmt.as_str()) {
        ("classical", "text") => Ok(SetPlan::Remote(url, None)),
        ("classical", "yaml") => Err(
            "Loon remote rules are plain text, one rule per line; this is a YAML `payload:` list and no text build of it is known. Supply its content with --provider to inline it".into(),
        ),
        (b, "mrs" | "srs") => Err(format!(
            "Loon cannot read binary {fmt} rule sets and no text build of this {b} list is known; supply its source list with --provider"
        )),
        (b, _) => Err(format!(
            "this is a {b}-behaviour list (bare domains or CIDRs), which Loon remote rules do not read; supply its content with --provider to inline it"
        )),
    }
}

/// Parses one line of a provider payload into a matcher.
fn provider_line(line: &str, behavior: &str) -> Result<(Matcher, bool), String> {
    let line = line.trim();
    match behavior.to_ascii_lowercase().as_str() {
        "domain" => {
            if let Some(rest) = line.strip_prefix("+.") {
                Ok((Matcher::DomainSuffix(rest.into()), false))
            } else if let Some(rest) = line.strip_prefix('.') {
                Ok((Matcher::DomainWildcard(format!("*.{rest}")), false))
            } else if line.contains('*') || line.contains('?') {
                Ok((Matcher::DomainWildcard(line.into()), false))
            } else {
                Ok((Matcher::Domain(line.into()), false))
            }
        }
        "ipcidr" => Ok((Matcher::IpCidr(line.into()), true)),
        _ => {
            let (body, nr) = match line.strip_suffix(",no-resolve") {
                Some(b) => (b, true),
                None => (line, false),
            };
            let r = crate::input::clash::parse_rule(&format!("{body},__T__"))?;
            Ok((r.matcher, nr || r.no_resolve))
        }
    }
}

// ---------------------------------------------------------------- renderer

struct Remote {
    url: String,
    policy: String,
    tag: String,
    /// Index of the source rule, for the ordering diagnostic.
    from: usize,
}

struct Renderer<'a> {
    cfg: &'a Config,
    d: &'a mut Diagnostics,
    /// Source name -> Loon policy name for everything that was written.
    names: HashMap<String, String>,
    used: HashSet<String>,
    proxy_lines: Vec<String>,
    chains: Vec<String>,
    remote_proxy: Vec<String>,
    filters: Vec<String>,
    group_lines: Vec<String>,
    rules: Vec<String>,
    /// Source index of each emitted local rule (FINAL excluded).
    rule_src: Vec<usize>,
    remote_rules: Vec<Remote>,
    hosts: Vec<String>,
    general: Vec<String>,
    providers: HashMap<String, &'a RuleProvider>,
    /// Plain nodes written (source name), for chains.
    nodes: HashMap<String, &'a Proxy>,
    /// Source name -> Loon name of the bare node line, when a dialer-proxy
    /// chain took the node's own name.
    bare: HashMap<String, String>,
    server_dns: Option<String>,
}

impl<'a> Renderer<'a> {
    fn new(cfg: &'a Config, d: &'a mut Diagnostics) -> Self {
        let mut used = HashSet::new();
        for b in BUILTIN {
            used.insert(b.to_string());
        }
        Renderer {
            cfg,
            d,
            names: HashMap::new(),
            used,
            proxy_lines: Vec::new(),
            chains: Vec::new(),
            remote_proxy: Vec::new(),
            filters: Vec::new(),
            group_lines: Vec::new(),
            rules: Vec::new(),
            rule_src: Vec::new(),
            remote_rules: Vec::new(),
            hosts: Vec::new(),
            general: Vec::new(),
            providers: cfg
                .rule_providers
                .iter()
                .map(|p| (p.name.clone(), p))
                .collect(),
            nodes: HashMap::new(),
            bare: HashMap::new(),
            server_dns: None,
        }
    }

    /// Reserves a unique Loon name for `orig`, reporting any change.
    fn claim(&mut self, orig: &str, loc: &str) -> String {
        let base = sanitize(orig);
        let mut name = base.clone();
        let mut i = 2;
        while self.used.contains(&name) || BUILTIN.iter().any(|b| b.eq_ignore_ascii_case(&name)) {
            name = format!("{base} {i}");
            i += 1;
        }
        if name != orig {
            self.d.info(
                Kind::Renamed,
                loc,
                None,
                format!(
                    "renamed to {name:?}: Loon names cannot contain `,` `=` or `\"`, start with a comment marker, repeat, or reuse a built-in policy name"
                ),
            );
        }
        self.used.insert(name.clone());
        name
    }

    fn run(&mut self, opts: &ConvertOptions) {
        let cfg = self.cfg;
        let (groups, rules) = crate::output::default_groups(cfg, opts, self.d);
        self.dns_and_general();
        self.render_proxies();
        self.render_providers();
        // names for every group first: groups may reference later groups
        let mut group_names: HashMap<String, String> = HashMap::new();
        for g in &groups {
            let n = self.claim(&g.name, &group_loc(&g.name));
            group_names.insert(g.name.clone(), n);
        }
        // relays become proxy chains; resolve them before regular groups so
        // a dropped chain is not referenced
        for g in &groups {
            if g.kind == GroupKind::Relay {
                let n = group_names[&g.name].clone();
                if self.render_chain(g, &n) {
                    self.names.insert(g.name.clone(), n);
                }
            } else {
                self.names
                    .insert(g.name.clone(), group_names[&g.name].clone());
            }
        }
        for g in &groups {
            if g.kind != GroupKind::Relay {
                let n = group_names[&g.name].clone();
                self.render_group(g, &n);
            }
        }
        self.render_rules(&rules);
        self.render_hosts();
    }

    // ------------------------------------------------------------ general

    fn dns_and_general(&mut self) {
        let cfg = self.cfg;
        let g = &cfg.general;
        let ipv6 = g.ipv6.or(cfg.dns.as_ref().and_then(|x| x.ipv6));
        match ipv6 {
            Some(false) => self.general.push("ip-mode = v4-only".into()),
            Some(true) => self.general.push("ip-mode = dual".into()),
            None => {}
        }
        if let Some(dns) = &cfg.dns {
            self.dns(dns);
        }
        if let Some(t) = &cfg.tun {
            self.tun(t);
        }
        if let Some(a) = g.allow_lan {
            self.general.push(format!("allow-wifi-access = {a}"));
        }
        let http = g.http_port.or(g.mixed_port);
        let socks = g.socks_port.or(g.mixed_port);
        if http.is_some() || socks.is_some() {
            if let Some(p) = http {
                self.general.push(format!("wifi-access-http-port = {p}"));
            }
            if let Some(p) = socks {
                self.general.push(format!("wifi-access-socks5-port = {p}"));
            }
            self.d.info(
                Kind::Approximated,
                "general",
                Some("port"),
                "Loon is a TUN client; the listening ports are written as its LAN-sharing HTTP/SOCKS5 ports (used when allow-wifi-access is on)",
            );
        }
        let mut dropped: Vec<&str> = Vec::new();
        if g.redir_port.is_some() {
            dropped.push("redir-port");
        }
        if g.tproxy_port.is_some() {
            dropped.push("tproxy-port");
        }
        if g.bind_address.is_some() {
            dropped.push("bind-address");
        }
        if g.log_level.is_some() {
            dropped.push("log-level");
        }
        if g.external_controller.is_some() {
            dropped.push("external-controller");
        }
        if g.secret.is_some() {
            dropped.push("secret");
        }
        if g.find_process_mode.is_some() {
            dropped.push("find-process-mode");
        }
        if g.interface_name.is_some() {
            dropped.push("interface-name");
        }
        if g.routing_mark.is_some() {
            dropped.push("routing-mark");
        }
        if !dropped.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                "general",
                None,
                format!("not written: {} (no Loon equivalent)", dropped.join(", ")),
            );
        }
        if let Some(m) = &g.mode
            && !m.eq_ignore_ascii_case("rule")
        {
            self.d.warn(
                Kind::FieldDropped,
                "general",
                Some("mode"),
                format!("mode {m:?} is not written: Loon picks rule/global/direct in the app (or with ssid-trigger)"),
            );
        }
        if !cfg.extra.is_empty() {
            let keys: Vec<&str> = cfg.extra.iter().map(|(k, _)| k.as_str()).collect();
            self.d.info(
                Kind::FieldDropped,
                "general",
                None,
                format!(
                    "top-level settings without a Loon equivalent were not written: {}",
                    keys.join(", ")
                ),
            );
        }
        if !cfg.sub_rules.is_empty() {
            // expanded into the rules that use them
        }
    }

    fn dns(&mut self, dns: &Dns) {
        if !dns.enable {
            self.d.info(
                Kind::Approximated,
                "dns",
                Some("enable"),
                "the DNS block is disabled; its servers are still written because Loon always resolves through its own DNS",
            );
        }
        let mut plain: Vec<String> = Vec::new();
        let mut doh: Vec<String> = Vec::new();
        let mut doq: Vec<String> = Vec::new();
        let mut doh3: Vec<String> = Vec::new();
        let lists = [
            ("nameserver", &dns.nameserver),
            ("default-nameserver", &dns.default_nameserver),
        ];
        for (field, list) in lists {
            for s in list {
                match dns_server(s) {
                    Ok((srv, note)) => {
                        if let Some(n) = note {
                            self.d.info(
                                Kind::FieldDropped,
                                "dns",
                                Some(field),
                                format!("{s}: {n}"),
                            );
                        }
                        let (v, t) = match srv {
                            DnsServer::Plain(t) => (&mut plain, t),
                            DnsServer::Doh(t) => (&mut doh, t),
                            DnsServer::Doq(t) => (&mut doq, t),
                            DnsServer::Doh3(t) => (&mut doh3, t),
                        };
                        if !v.contains(&t) {
                            v.push(t);
                        }
                    }
                    Err(why) => self.d.warn(
                        Kind::FieldDropped,
                        "dns",
                        Some(field),
                        format!("server {s:?} dropped: {why}"),
                    ),
                }
            }
        }
        for (k, v) in [
            ("dns-server", &plain),
            ("doh-server", &doh),
            ("doq-server", &doq),
            ("doh3-server", &doh3),
        ] {
            if !v.is_empty() {
                self.general.push(format!("{k} = {}", v.join(",")));
            }
        }
        if !dns.fallback.is_empty() {
            self.d.warn(
                Kind::FieldDropped,
                "dns",
                Some("fallback"),
                "Loon has no fallback resolvers (it queries every server at once and takes the first answer); the fallback servers were not written",
            );
        }
        if !dns.direct_nameserver.is_empty() {
            self.d.warn(
                Kind::FieldDropped,
                "dns",
                Some("direct-nameserver"),
                "Loon has no separate resolver for direct connections; not written",
            );
        }
        // proxy-server-nameserver: Loon's per-node server-dns has the same meaning
        if !dns.proxy_server_nameserver.is_empty() {
            let mut list = Vec::new();
            for s in &dns.proxy_server_nameserver {
                match dns_server(s) {
                    Ok((srv, _)) => list.push(srv.text().to_string()),
                    Err(why) => self.d.warn(
                        Kind::FieldDropped,
                        "dns",
                        Some("proxy-server-nameserver"),
                        format!("server {s:?} dropped: {why}"),
                    ),
                }
            }
            if !list.is_empty() {
                self.server_dns = Some(format!("\"{}\"", list.join(",")));
                self.d.info(
                    Kind::Approximated,
                    "dns",
                    Some("proxy-server-nameserver"),
                    "written as server-dns on every node (Loon 3.5.2+), which resolves node addresses the same way",
                );
            }
        }
        // nameserver-policy -> [Host] server:
        for (pat, servers) in &dns.nameserver_policy {
            let mut list = Vec::new();
            for s in servers {
                match dns_server(s) {
                    Ok((srv, _)) => list.push(srv.text().to_string()),
                    Err(why) => self.d.warn(
                        Kind::FieldDropped,
                        "dns",
                        Some("nameserver-policy"),
                        format!("{pat}: server {s:?} dropped: {why}"),
                    ),
                }
            }
            if list.is_empty() {
                continue;
            }
            let value = format!("server:\"{}\"", list.join(","));
            for p in pat.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                let lower = p.to_ascii_lowercase();
                if lower.starts_with("geosite:") || lower.starts_with("rule-set:") {
                    self.d.warn(
                        Kind::FieldDropped,
                        "dns",
                        Some("nameserver-policy"),
                        format!("{p:?} not written: Loon's [Host] matches domain patterns only, not rule sets or geosite"),
                    );
                    continue;
                }
                for dp in domain_patterns(p) {
                    self.hosts.push(format!("{dp} = {value}"));
                }
            }
        }
        // fake-ip-filter -> real-ip
        if !dns.fake_ip_filter.is_empty() {
            if dns
                .fake_ip_filter_mode
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("whitelist"))
            {
                self.d.warn(
                    Kind::FieldDropped,
                    "dns",
                    Some("fake-ip-filter"),
                    "whitelist mode (fake IP only for the listed domains) has no Loon equivalent; not written",
                );
            } else {
                let mut out = Vec::new();
                for p in &dns.fake_ip_filter {
                    let lower = p.to_ascii_lowercase();
                    if lower.starts_with("geosite:") || lower.starts_with("rule-set:") {
                        self.d.warn(
                            Kind::FieldDropped,
                            "dns",
                            Some("fake-ip-filter"),
                            format!("{p:?} not written: Loon's real-ip takes domain patterns only"),
                        );
                        continue;
                    }
                    out.extend(domain_patterns(p));
                }
                if !out.is_empty() {
                    self.general.push(format!("real-ip = {}", out.join(",")));
                }
            }
        }
        if let Some(m) = &dns.enhanced_mode
            && !m.eq_ignore_ascii_case("fake-ip")
        {
            self.d.info(
                Kind::Approximated,
                "dns",
                Some("enhanced-mode"),
                format!("Loon always answers with fake IPs in TUN mode; {m:?} cannot be selected (list domains under real-ip instead)"),
            );
        }
        let mut dropped = Vec::new();
        if dns.listen.is_some() {
            dropped.push("listen");
        }
        if dns.fake_ip_range.is_some() {
            dropped.push("fake-ip-range");
        }
        if dns.fake_ip_range6.is_some() {
            dropped.push("fake-ip-range6");
        }
        if dns.respect_rules.is_some() {
            dropped.push("respect-rules");
        }
        if dns.use_hosts.is_some() {
            dropped.push("use-hosts");
        }
        if dns.use_system_hosts.is_some() {
            dropped.push("use-system-hosts");
        }
        if dns.prefer_h3.is_some() {
            dropped.push("prefer-h3");
        }
        let extra: Vec<String> = dns.extra.iter().map(|(k, _)| k.clone()).collect();
        let mut all: Vec<String> = dropped.into_iter().map(str::to_string).collect();
        all.extend(extra);
        if !all.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                "dns",
                None,
                format!("not written (no Loon equivalent): {}", all.join(", ")),
            );
        }
    }

    fn tun(&mut self, t: &Tun) {
        if !t.dns_hijack.is_empty() {
            let mut out = Vec::new();
            for h in &t.dns_hijack {
                let h = h.split("://").last().unwrap_or(h);
                let h = if let Some(p) = h.strip_prefix("any:") {
                    format!("*:{p}")
                } else {
                    h.to_string()
                };
                if !out.contains(&h) {
                    out.push(h);
                }
            }
            self.general.push(format!("hijack-dns = {}", out.join(",")));
        }
        if !t.route_exclude_address.is_empty() {
            self.general.push(format!(
                "bypass-tun = {}",
                t.route_exclude_address.join(",")
            ));
        }
        if !t.route_address.is_empty() {
            self.d.warn(
                Kind::FieldDropped,
                "tun",
                Some("route-address"),
                "not written: Loon's include-tun adds routes to its default ones instead of replacing them, so the meaning would change",
            );
        }
        let mut dropped = Vec::new();
        if t.stack.is_some() {
            dropped.push("stack".to_string());
        }
        if t.mtu.is_some() {
            dropped.push("mtu".into());
        }
        if t.strict_route.is_some() {
            dropped.push("strict-route".into());
        }
        if t.device.is_some() {
            dropped.push("device".into());
        }
        if !t.inet4_address.is_empty() {
            dropped.push("inet4-address".into());
        }
        if !t.inet6_address.is_empty() {
            dropped.push("inet6-address".into());
        }
        dropped.extend(t.extra.iter().map(|(k, _)| k.clone()));
        if !dropped.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                "tun",
                None,
                format!(
                    "Loon manages its own TUN; not written: {}",
                    dropped.join(", ")
                ),
            );
        }
    }

    fn render_hosts(&mut self) {
        for (k, vals) in &self.cfg.hosts {
            let vals: Vec<&String> = vals.iter().filter(|v| !v.contains('"')).collect();
            if vals.is_empty() || k.contains('=') {
                self.d.warn(
                    Kind::FieldDropped,
                    "hosts",
                    Some(k),
                    "entry cannot be written in Loon's [Host]",
                );
                continue;
            }
            let value = if vals.len() == 1 {
                vals[0].clone()
            } else {
                format!(
                    "\"{}\"",
                    vals.iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                )
            };
            for p in domain_patterns(k) {
                self.hosts.push(format!("{p} = {value}"));
            }
        }
    }

    // ------------------------------------------------------------ proxies

    fn render_proxies(&mut self) {
        let cfg = self.cfg;
        // claim names first so chains and groups can refer to them
        for p in &cfg.proxies {
            let loc = proxy_loc(&p.name);
            if matches!(p.protocol, Protocol::Direct) {
                self.names.insert(p.name.clone(), "DIRECT".into());
                self.d.warn(
                    Kind::Approximated,
                    &loc,
                    None,
                    "a named direct outbound is written as Loon's built-in DIRECT; its interface/routing-mark binding is not carried over",
                );
                continue;
            }
            match self.proxy_line(p) {
                Ok(body) => {
                    let name = self.claim(&p.name, &loc);
                    self.names.insert(p.name.clone(), name.clone());
                    self.nodes.insert(p.name.clone(), p);
                    self.proxy_lines.push(format!("{name} = {body}"));
                }
                Err(why) => self.d.error(
                    Kind::Unsupported,
                    &loc,
                    None,
                    format!("node dropped: {why}"),
                ),
            }
        }
        // dialer-proxy -> [Proxy Chain]
        for p in &cfg.proxies {
            let Some(det) = &p.dial.detour else { continue };
            let loc = proxy_loc(&p.name);
            let Some(me) = self.names.get(&p.name).cloned() else {
                continue;
            };
            if me == "DIRECT" {
                continue;
            }
            let ok_hop = self.nodes.contains_key(det)
                && !matches!(self.nodes[det].transport, Some(Transport::Grpc { .. }))
                && !matches!(p.transport, Some(Transport::Grpc { .. }));
            if !ok_hop {
                self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("dialer-proxy"),
                    format!("{det:?} is not a plain node Loon can chain through (groups and gRPC nodes cannot be in a [Proxy Chain]); the node connects directly"),
                );
                continue;
            }
            // the node keeps its name as the chain; the bare node is renamed
            let inner = self.claim(&format!("{me} hop"), &loc);
            if let Some(line) = self
                .proxy_lines
                .iter_mut()
                .find(|l| l.starts_with(&format!("{me} = ")))
            {
                *line = format!("{inner}{}", &line[me.len()..]);
            }
            self.bare.insert(p.name.clone(), inner.clone());
            let via = self.bare.get(det).unwrap_or(&self.names[det]).clone();
            let udp = p.udp == Some(true) && self.nodes[det].udp == Some(true);
            self.chains.push(format!(
                "{me} = {via},{inner}{}",
                if udp { ",udp=true" } else { "" }
            ));
            self.d.info(
                Kind::Approximated,
                &loc,
                Some("dialer-proxy"),
                format!("written as the [Proxy Chain] {me:?} ({via} -> {inner}); the bare node is named {inner:?}"),
            );
        }
    }

    fn proxy_line(&mut self, p: &Proxy) -> Result<String, String> {
        let loc = proxy_loc(&p.name);
        let mut parts: Vec<String> = Vec::new();
        let host = qv(&p.server)?;
        let mut tls_used = false; // whether the protocol consumes `tls`
        let mut transport_ok = false; // whether the protocol consumes `transport`
        match &p.protocol {
            Protocol::Shadowsocks {
                cipher,
                password,
                plugin,
                udp_over_tcp,
                ..
            } => {
                if !SS_CIPHERS.contains(&cipher.to_ascii_lowercase().as_str()) {
                    return Err(format!(
                        "Shadowsocks cipher {cipher:?} is not supported by Loon"
                    ));
                }
                parts.extend([
                    "Shadowsocks".into(),
                    host,
                    p.port.to_string(),
                    cipher.to_ascii_lowercase(),
                    qq(password)?,
                ]);
                match plugin {
                    None => {}
                    Some(SsPlugin::Obfs { mode, host }) => {
                        let mode = mode.to_ascii_lowercase();
                        if mode != "http" && mode != "tls" {
                            return Err(format!(
                                "simple-obfs mode {mode:?} is not supported by Loon"
                            ));
                        }
                        parts.push(format!("obfs-name={mode}"));
                        if let Some(h) = host {
                            parts.push(format!("obfs-host={}", qv(h)?));
                        }
                    }
                    Some(SsPlugin::ShadowTls {
                        host,
                        password,
                        version,
                    }) => {
                        if *version != 2 && *version != 3 {
                            return Err(format!(
                                "ShadowTLS v{version} is not supported by Loon (v2 and v3 are)"
                            ));
                        }
                        if let Some(pw) = password {
                            parts.push(format!("shadow-tls-password={}", qv(pw)?));
                        }
                        parts.push(format!("shadow-tls-sni={}", qv(host)?));
                        parts.push(format!("shadow-tls-version={version}"));
                    }
                    Some(SsPlugin::V2ray { .. }) => {
                        return Err("Loon does not support the v2ray-plugin for Shadowsocks".into());
                    }
                    Some(SsPlugin::Other { name, .. }) => {
                        return Err(format!(
                            "Loon does not support the Shadowsocks plugin {name:?}"
                        ));
                    }
                }
                if *udp_over_tcp == Some(true) {
                    parts.push("udp-over-tcp=true".into());
                }
            }
            Protocol::ShadowsocksR {
                cipher,
                password,
                obfs,
                obfs_param,
                protocol,
                protocol_param,
            } => {
                if !SSR_CIPHERS.contains(&cipher.as_str()) {
                    return Err(format!(
                        "ShadowsocksR cipher {cipher:?} is not supported by Loon"
                    ));
                }
                if !SSR_PROTOCOLS.contains(&protocol.as_str()) {
                    return Err(format!(
                        "ShadowsocksR protocol {protocol:?} is not supported by Loon"
                    ));
                }
                if !SSR_OBFS.contains(&obfs.as_str()) {
                    return Err(format!(
                        "ShadowsocksR obfs {obfs:?} is not supported by Loon"
                    ));
                }
                parts.extend([
                    "ShadowsocksR".into(),
                    host,
                    p.port.to_string(),
                    cipher.clone(),
                    qq(password)?,
                    format!("protocol={protocol}"),
                    format!(
                        "protocol-param={}",
                        protocol_param
                            .as_deref()
                            .map(qv)
                            .transpose()?
                            .unwrap_or_default()
                    ),
                    format!("obfs={obfs}"),
                    format!(
                        "obfs-param={}",
                        obfs_param
                            .as_deref()
                            .map(qv)
                            .transpose()?
                            .unwrap_or_default()
                    ),
                ]);
            }
            Protocol::Vmess {
                uuid,
                alter_id,
                security,
                global_padding,
                authenticated_length,
                packet_encoding,
            } => {
                let sec = security.to_ascii_lowercase();
                if !VMESS_CIPHERS.contains(&sec.as_str()) {
                    return Err(format!(
                        "VMess security {security:?} is not supported by Loon (none, auto, aes-128-cfb, aes-128-gcm, chacha20-ietf-poly1305)"
                    ));
                }
                parts.extend(["VMess".into(), host, p.port.to_string(), sec, qq(uuid)?]);
                self.transport(p, &mut parts, false)?;
                transport_ok = true;
                parts.push(format!("alterId={alter_id}"));
                self.over_tls(p, &mut parts);
                tls_used = true;
                let mut dropped = Vec::new();
                if *global_padding == Some(true) {
                    dropped.push("global-padding");
                }
                if *authenticated_length == Some(true) {
                    dropped.push("authenticated-length");
                }
                if packet_encoding.is_some() {
                    dropped.push("packet-encoding");
                }
                for f in dropped {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some(f),
                        "not configurable in Loon",
                    );
                }
            }
            Protocol::Vless {
                uuid,
                flow,
                packet_encoding,
                encryption,
            } => {
                parts.extend(["VLESS".into(), host, p.port.to_string(), qq(uuid)?]);
                self.transport(p, &mut parts, false)?;
                transport_ok = true;
                let enc = match encryption
                    .as_deref()
                    .filter(|e| !e.is_empty() && *e != "none")
                {
                    Some(e) => Some(vless_encryption(e)?),
                    None => None,
                };
                if let Some(f) = flow.as_deref().filter(|f| !f.is_empty()) {
                    let f = f.trim_end_matches("-udp443");
                    if f != "xtls-rprx-vision" {
                        return Err(format!(
                            "VLESS flow {f:?} is not supported by Loon (xtls-rprx-vision only)"
                        ));
                    }
                    // mihomo's vision lets UDP/443 through, like Loon's -udp443 variant;
                    // that variant only differs when VLESS Encryption is on
                    if enc.is_some() {
                        parts.push("flow=xtls-rprx-vision-udp443".into());
                    } else {
                        parts.push("flow=xtls-rprx-vision".into());
                    }
                }
                if let Some(e) = enc {
                    parts.extend(e);
                }
                self.over_tls(p, &mut parts);
                tls_used = true;
                if packet_encoding.is_some() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("packet-encoding"),
                        "not configurable in Loon",
                    );
                }
            }
            Protocol::Trojan { password } => {
                parts.extend(["Trojan".into(), host, p.port.to_string(), qq(password)?]);
                self.transport(p, &mut parts, true)?;
                transport_ok = true;
                let tls_on = p.tls.as_ref().is_none_or(|t| t.enabled);
                if !tls_on {
                    if matches!(
                        p.transport,
                        Some(Transport::Grpc { .. }) | Some(Transport::Xhttp { .. })
                    ) {
                        parts.push("over-tls=false".into());
                    } else {
                        return Err(
                            "Trojan without TLS is only possible over gRPC or XHTTP in Loon".into(),
                        );
                    }
                }
                self.tls(p, &mut parts)?;
                tls_used = true;
            }
            Protocol::Hysteria2 {
                password,
                ports,
                hop_interval,
                obfs,
                obfs_password,
                up,
                down,
            } => {
                parts.extend(["Hysteria2".into(), host, p.port.to_string(), qq(password)?]);
                self.tls(p, &mut parts)?;
                tls_used = true;
                match obfs.as_deref().map(str::to_ascii_lowercase).as_deref() {
                    None | Some("") | Some("none") => {}
                    Some("salamander") => {
                        parts.push(format!(
                            "salamander-password={}",
                            qv(obfs_password.as_deref().unwrap_or(""))?
                        ));
                    }
                    Some("gecko") => {
                        parts.push(format!(
                            "gecko-password={}",
                            qq(obfs_password.as_deref().unwrap_or(""))?
                        ));
                    }
                    Some(o) => {
                        return Err(format!("Hysteria2 obfs {o:?} is not supported by Loon"));
                    }
                }
                if let Some(pr) = ports {
                    parts.push(format!("server-ports={}", qq(&pr.replace(' ', ""))?));
                }
                if let Some(h) = hop_interval {
                    parts.push(format!("hop-interval={h}"));
                }
                if let Some(dn) = down.as_deref().and_then(mbps) {
                    parts.push(format!("download-bandwidth={dn}"));
                }
                if up.is_some() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("up"),
                        "Loon only takes a download bandwidth hint; the upload bandwidth was not written",
                    );
                }
            }
            Protocol::AnyTls {
                password,
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
            } => {
                parts.extend(["AnyTLS".into(), host, p.port.to_string(), qq(password)?]);
                self.tls(p, &mut parts)?;
                tls_used = true;
                if let Some(t) = idle_session_timeout {
                    parts.push(format!("idle-session-timeout={t}"));
                }
                if idle_session_check_interval.is_some() || min_idle_session.is_some() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        None,
                        "idle-session-check-interval and min-idle-session are not configurable in Loon",
                    );
                }
            }
            Protocol::WireGuard(wg) => {
                parts.push("WireGuard".into());
                if let Some(ip) = &wg.ip {
                    parts.push(format!(
                        "interface-ip={}",
                        ip.split('/').next().unwrap_or(ip)
                    ));
                }
                if let Some(ip) = &wg.ipv6 {
                    parts.push(format!(
                        "interface-ipv6={}",
                        ip.split('/').next().unwrap_or(ip)
                    ));
                }
                if wg.ip.is_none() && wg.ipv6.is_none() {
                    return Err("WireGuard needs an interface address (`ip`/`ipv6`)".into());
                }
                parts.push(format!("private-key={}", qq(&wg.private_key)?));
                if let Some(m) = wg.mtu {
                    parts.push(format!("mtu={m}"));
                }
                if let Some(k) = wg.keepalive {
                    parts.push(format!("keepalive={k}"));
                }
                // tunnel DNS (mihomo `dns`): Loon takes one IPv4 and one IPv6
                if let Some((_, v)) = p.extra.iter().find(|(k, _)| k == "dns") {
                    let list = v.as_str_list();
                    let v4 = list
                        .iter()
                        .find(|s| s.parse::<std::net::Ipv4Addr>().is_ok());
                    let v6 = list
                        .iter()
                        .find(|s| s.parse::<std::net::Ipv6Addr>().is_ok());
                    if let Some(a) = v4 {
                        parts.push(format!("dns={a}"));
                    }
                    if let Some(a) = v6 {
                        parts.push(format!("dnsv6={a}"));
                    }
                    let used = v4.is_some() as usize + v6.is_some() as usize;
                    if list.len() > used {
                        self.d.info(
                            Kind::FieldDropped,
                            &loc,
                            Some("dns"),
                            "Loon takes one IPv4 and one IPv6 tunnel DNS server; the others were not written",
                        );
                    }
                }
                let mut peers = vec![wg_peer(
                    &p.server,
                    p.port,
                    &wg.public_key,
                    wg.pre_shared_key.as_deref(),
                    &wg.allowed_ips,
                    wg.reserved.as_deref(),
                )?];
                for (i, extra) in wg.extra_peers.iter().enumerate() {
                    let peer = extra.as_map().and_then(|m| {
                        let get = |k: &str| crate::value::get(m, k).and_then(Value::as_string);
                        let server = get("server")?;
                        let port = crate::value::get(m, "port")
                            .and_then(Value::as_u64)
                            .and_then(|x| u16::try_from(x).ok())?;
                        let pk = get("public-key")?;
                        let ips = crate::value::get(m, "allowed-ips")
                            .map(Value::as_str_list)
                            .unwrap_or_default();
                        let reserved: Option<Vec<u8>> = crate::value::get(m, "reserved")
                            .and_then(Value::as_seq)
                            .map(|s| {
                                s.iter()
                                    .filter_map(|x| x.as_u64().map(|n| n as u8))
                                    .collect()
                            });
                        wg_peer(
                            &server,
                            port,
                            &pk,
                            get("pre-shared-key").as_deref(),
                            &ips,
                            reserved.as_deref(),
                        )
                        .ok()
                    });
                    match peer {
                        Some(pe) => peers.push(pe),
                        None => self.d.warn(
                            Kind::FieldDropped,
                            &loc,
                            Some("peers"),
                            format!(
                                "peer #{} dropped: it needs server, port and public-key",
                                i + 2
                            ),
                        ),
                    }
                }
                parts.push(format!("peers=[{}]", peers.join(",")));
            }
            Protocol::Http {
                user,
                password,
                headers,
            } => {
                let https = p.tls.as_ref().is_some_and(|t| t.enabled);
                parts.extend([
                    if https { "https" } else { "http" }.into(),
                    host,
                    p.port.to_string(),
                ]);
                userpass(&mut parts, user, password)?;
                if https {
                    self.tls(p, &mut parts)?;
                }
                tls_used = true;
                if !headers.is_empty() {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("headers"),
                        "custom HTTP proxy headers are not configurable in Loon",
                    );
                }
            }
            Protocol::Socks5 { user, password } => {
                parts.extend(["socks5".into(), host, p.port.to_string()]);
                userpass(&mut parts, user, password)?;
                if p.tls.as_ref().is_some_and(|t| t.enabled) {
                    parts.push("over-tls=true".into());
                    self.tls(p, &mut parts)?;
                }
                tls_used = true;
            }
            Protocol::Snell {
                psk,
                version,
                obfs_mode,
                obfs_host,
            } => {
                let v = version.unwrap_or(1);
                if v != 4 && v != 5 {
                    return Err(format!(
                        "Snell v{v} is not supported by Loon (v4 and v5 are)"
                    ));
                }
                parts.extend([
                    "Snell".into(),
                    host,
                    p.port.to_string(),
                    qq(psk)?,
                    format!("version={v}"),
                ]);
                match obfs_mode.as_deref() {
                    None | Some("none") | Some("") => {}
                    Some("http") => {
                        parts.push("obfs=http".into());
                        if let Some(h) = obfs_host {
                            parts.push(format!("obfs-host={}", qv(h)?));
                        }
                    }
                    Some(o) => {
                        return Err(format!(
                            "Snell obfs {o:?} is not supported by Loon (none or http)"
                        ));
                    }
                }
            }
            Protocol::Mieru {
                user,
                password,
                transport,
                port_range,
                multiplexing,
            } => {
                if transport
                    .as_deref()
                    .is_some_and(|t| !t.eq_ignore_ascii_case("tcp"))
                {
                    return Err("Loon supports Mieru over TCP only".into());
                }
                parts.extend([
                    "mieru".into(),
                    host,
                    p.port.to_string(),
                    qq(user)?,
                    qq(password)?,
                ]);
                if port_range.is_some() {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("port-range"),
                        format!("Loon connects to a single port; using {}", p.port),
                    );
                }
                if multiplexing.is_some() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("multiplexing"),
                        "not configurable in Loon",
                    );
                }
            }
            Protocol::Tuic { .. } => return Err("Loon does not support TUIC".into()),
            Protocol::Hysteria { .. } => {
                return Err("Loon does not support Hysteria v1 (only Hysteria2)".into());
            }
            Protocol::Ssh { .. } => return Err("Loon does not support SSH nodes".into()),
            Protocol::Naive { .. } => return Err("Loon does not support NaiveProxy".into()),
            Protocol::Direct => unreachable!("handled by the caller"),
            Protocol::Other { kind } => {
                return Err(format!("protocol {kind:?} is not supported by Loon"));
            }
        }
        if !transport_ok && let Some(t) = &p.transport {
            return Err(format!(
                "the {} transport is not supported for this protocol in Loon",
                t.name()
            ));
        }
        if !tls_used && p.tls.as_ref().is_some_and(|t| t.enabled) {
            match &p.protocol {
                Protocol::Shadowsocks { .. }
                | Protocol::ShadowsocksR { .. }
                | Protocol::Snell { .. }
                | Protocol::Mieru { .. }
                | Protocol::WireGuard(_) => {
                    return Err("TLS on this protocol is not supported by Loon".into());
                }
                _ => {}
            }
        }
        // common options
        if let Some(u) = p.udp {
            parts.push(format!("udp={u}"));
        }
        if p.dial.tfo == Some(true) {
            parts.push("fast-open=true".into());
        }
        if let Some(v) = &p.dial.ip_version {
            match ip_mode(v) {
                Some(m) => parts.push(format!("ip-mode={m}")),
                None => self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("ip-version"),
                    format!("{v:?} has no Loon ip-mode"),
                ),
            }
        }
        if let Some(sd) = &self.server_dns
            && !matches!(p.protocol, Protocol::WireGuard(_))
        {
            parts.push(format!("server-dns={sd}"));
        }
        let mut dropped: Vec<String> = Vec::new();
        if p.dial.interface.is_some() {
            dropped.push("interface-name".into());
        }
        if p.dial.routing_mark.is_some() {
            dropped.push("routing-mark".into());
        }
        if p.dial.mptcp.is_some() {
            dropped.push("mptcp".into());
        }
        dropped.extend(p.extra.iter().map(|(k, _)| k.clone()).filter(|k| {
            !(k == "client-fingerprint"
                || k == "dns" && matches!(p.protocol, Protocol::WireGuard(_)))
        }));
        if !dropped.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                &loc,
                None,
                format!("not configurable in Loon: {}", dropped.join(", ")),
            );
        }
        Ok(parts.join(","))
    }

    /// `over-tls=true` plus TLS options for VMess/VLESS.
    fn over_tls(&mut self, p: &Proxy, parts: &mut Vec<String>) {
        if p.tls.as_ref().is_some_and(|t| t.enabled) {
            parts.push("over-tls=true".into());
            if let Err(e) = self.tls(p, parts) {
                self.d.warn(Kind::FieldDropped, proxy_loc(&p.name), None, e);
            }
        }
    }

    /// sni, skip-cert-verify, alpn, tls-profile, fingerprints and Reality.
    fn tls(&mut self, p: &Proxy, parts: &mut Vec<String>) -> Result<(), String> {
        let loc = proxy_loc(&p.name);
        let Some(t) = &p.tls else { return Ok(()) };
        if let Some(s) = &t.sni {
            parts.push(format!("sni={}", qv(s)?));
        }
        if let Some(i) = t.insecure {
            parts.push(format!("skip-cert-verify={i}"));
        }
        if !t.alpn.is_empty() {
            let grpc = matches!(p.transport, Some(Transport::Grpc { .. }));
            if grpc && t.alpn != ["h2"] {
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("alpn"),
                    "gRPC in Loon always uses HTTP/2; the ALPN list was not written",
                );
            } else {
                parts.push(format!("alpn={}", qq(&t.alpn.join(","))?));
            }
        }
        let utls = t.utls.clone().or_else(|| {
            p.extra
                .iter()
                .find(|(k, _)| k == "client-fingerprint")
                .and_then(|(_, v)| v.as_string())
        });
        if let Some(fp) = utls
            && !matches!(p.protocol, Protocol::Hysteria2 { .. })
        {
            match tls_profile(&fp) {
                Some((prof, exact)) => {
                    parts.push(format!("tls-profile={prof}"));
                    if !exact {
                        self.d.info(
                            Kind::Approximated,
                            &loc,
                            Some("client-fingerprint"),
                            format!("{fp:?} written as Loon's closest TLS profile {prof:?}"),
                        );
                    }
                }
                None => self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("client-fingerprint"),
                    format!("{fp:?} has no Loon tls-profile (chrome, safari-ios18, safari-ios-26, chrome147, default, global); Loon's default is used"),
                ),
            }
        }
        if let Some(fp) = &t.cert_fingerprint {
            match hex_fingerprint(fp) {
                Some(h) => parts.push(format!("tls-cert-sha256={h}")),
                None => self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("fingerprint"),
                    "not a SHA-256 certificate fingerprint; not written",
                ),
            }
        }
        if let Some(r) = &t.reality {
            match &p.protocol {
                Protocol::Vless { .. }
                | Protocol::Vmess { .. }
                | Protocol::Trojan { .. }
                | Protocol::AnyTls { .. } => {
                    parts.push(format!("public-key={}", qq(&r.public_key)?));
                    if !r.short_id.is_empty() {
                        parts.push(format!("short-id={}", qv(&r.short_id)?));
                    }
                }
                _ => return Err("Reality is not supported for this protocol in Loon".into()),
            }
        }
        if t.ech
            .as_ref()
            .is_some_and(|e| e.enable || e.config.is_some())
        {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("ech-opts"),
                "Loon does not document ECH; the node is written without it and may fail if the server requires ECH",
            );
        }
        if t.client_cert.is_some() || t.client_key.is_some() {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("certificate"),
                "TLS client certificates are not configurable in Loon",
            );
        }
        Ok(())
    }

    /// `transport=` and its options for VMess, VLESS and Trojan.
    fn transport(
        &mut self,
        p: &Proxy,
        parts: &mut Vec<String>,
        trojan: bool,
    ) -> Result<(), String> {
        let loc = proxy_loc(&p.name);
        match &p.transport {
            None => parts.push("transport=tcp".into()),
            Some(Transport::Ws {
                path,
                host,
                headers,
                max_early_data,
                early_data_header,
            }) => {
                parts.push("transport=ws".into());
                parts.push(format!(
                    "path={}",
                    qv(if path.is_empty() { "/" } else { path })?
                ));
                let host = host.clone().or_else(|| {
                    headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                        .map(|(_, v)| v.clone())
                });
                if let Some(h) = host {
                    parts.push(format!("host={}", qv(&h)?));
                }
                if headers.iter().any(|(k, _)| !k.eq_ignore_ascii_case("host")) {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("ws-opts.headers"),
                        "Loon only sets the WebSocket Host header; other headers were not written",
                    );
                }
                if max_early_data.is_some() || early_data_header.is_some() {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("ws-opts.max-early-data"),
                        "WebSocket early data is not documented for Loon; not written",
                    );
                }
            }
            Some(Transport::Http {
                method,
                paths,
                hosts,
                headers,
            }) => {
                if trojan {
                    return Err("Loon reads Trojan `transport=http` as WebSocket; HTTP header obfuscation is not supported for Trojan".into());
                }
                parts.push("transport=http".into());
                parts.push(format!(
                    "path={}",
                    qv(paths.first().map(String::as_str).unwrap_or("/"))?
                ));
                let host = hosts.first().cloned().or_else(|| {
                    headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                        .and_then(|(_, v)| v.first().cloned())
                });
                if let Some(h) = host {
                    parts.push(format!("host={}", qv(&h)?));
                }
                let extra_headers = headers.iter().any(|(k, _)| !k.eq_ignore_ascii_case("host"));
                if paths.len() > 1
                    || hosts.len() > 1
                    || extra_headers
                    || method
                        .as_deref()
                        .is_some_and(|m| !m.eq_ignore_ascii_case("GET"))
                {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("http-opts"),
                        "Loon takes one path and one host for HTTP obfuscation; extra paths, hosts, headers and the method were not written",
                    );
                }
            }
            Some(Transport::Grpc { service_name }) => {
                parts.push("transport=grpc".into());
                if !service_name.is_empty() {
                    parts.push(format!("grpc-service-name={}", qq(service_name)?));
                }
            }
            Some(Transport::Xhttp {
                path,
                host,
                mode,
                raw,
            }) => {
                parts.push("transport=xhttp".into());
                parts.push(format!(
                    "path={}",
                    qq(if path.is_empty() { "/" } else { path })?
                ));
                if let Some(h) = host {
                    parts.push(format!("host={}", qq(h)?));
                }
                if let Some(m) = mode {
                    let m = m.to_ascii_lowercase();
                    if !matches!(
                        m.as_str(),
                        "auto" | "packet-up" | "stream-up" | "stream-one"
                    ) {
                        return Err(format!("XHTTP mode {m:?} is not supported by Loon"));
                    }
                    parts.push(format!("xhttp-mode={m}"));
                }
                let dropped = xhttp_opts(raw, parts)?;
                if !dropped.is_empty() {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("xhttp-opts"),
                        format!("no Loon equivalent, not written: {}", dropped.join(", ")),
                    );
                }
            }
            Some(t) => {
                return Err(format!(
                    "the {} transport is not supported by Loon (tcp, ws, http, grpc and xhttp are)",
                    t.name()
                ));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------ providers

    fn render_providers(&mut self) {
        let cfg = self.cfg;
        for (name, v) in &cfg.proxy_providers {
            let loc = format!("proxy-provider {name:?}");
            let kind = v.get("type").and_then(Value::as_string).unwrap_or_default();
            let url = v.get("url").and_then(Value::as_string);
            let Some(url) =
                url.filter(|u| u.starts_with("http") && kind != "inline" && kind != "file")
            else {
                self.d.error(
                    Kind::Unsupported,
                    &loc,
                    None,
                    "dropped: Loon subscriptions ([Remote Proxy]) must be HTTP(S) URLs; file and inline providers cannot be written",
                );
                continue;
            };
            let Ok(u) = qv(&url) else {
                self.d.error(
                    Kind::Unsupported,
                    &loc,
                    Some("url"),
                    "dropped: the URL contains a double quote",
                );
                continue;
            };
            let n = self.claim(name, &loc);
            self.names.insert(name.clone(), n.clone());
            let mut line = format!("{n} = {u}");
            if let Some(sd) = &self.server_dns {
                line.push_str(&format!(",server-dns={sd}"));
            }
            // provider `override` keys Loon has as subscription switches
            let mut ignored: Vec<String> = Vec::new();
            if let Some(ov) = v.get("override").and_then(Value::as_map) {
                for (k, val) in ov {
                    let key = match k.as_str() {
                        "udp" => "udp",
                        "tfo" => "fast-open",
                        "skip-cert-verify" => "skip-cert-verify",
                        _ => {
                            ignored.push(format!("override.{k}"));
                            continue;
                        }
                    };
                    match val.as_bool() {
                        Some(b) => line.push_str(&format!(",{key}={b}")),
                        None => ignored.push(format!("override.{k}")),
                    }
                }
            }
            line.push_str(",enabled=true");
            self.remote_proxy.push(line);
            self.d.info(
                Kind::Approximated,
                &loc,
                Some("url"),
                "written as a Loon subscription; Loon downloads it itself, so the URL must serve Loon nodes, share links or Base64 (providers often choose the format by User-Agent)",
            );
            if v.get("interval").is_some() {
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("interval"),
                    "Loon refreshes subscriptions on its own schedule (set in the app)",
                );
            }
            ignored.extend(
                v.as_map()
                    .map(|m| {
                        m.iter()
                            .map(|(k, _)| k.clone())
                            .filter(|k| {
                                !matches!(
                                    k.as_str(),
                                    "type" | "url" | "path" | "interval" | "override"
                                )
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default(),
            );
            if !ignored.is_empty() {
                self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    None,
                    format!("not configurable on a Loon subscription: {} (use a group filter instead of a provider filter)", ignored.join(", ")),
                );
            }
        }
    }

    // ------------------------------------------------------------ groups

    /// Loon policy name for a member/target, if it exists in the output.
    fn policy(&self, name: &str) -> Option<String> {
        let up = name.to_ascii_uppercase();
        if let Some(n) = self.names.get(name) {
            return Some(n.clone());
        }
        match up.as_str() {
            "DIRECT" => Some("DIRECT".into()),
            "REJECT" => Some("REJECT".into()),
            "REJECT-DROP" => Some("REJECT-DROP".into()),
            "REJECT-TINYGIF" => Some("REJECT-IMG".into()),
            "COMPATIBLE" => Some("DIRECT".into()),
            _ if BUILTIN.contains(&up.as_str()) => Some(up),
            // Loon's built-in PROXY picks an available node
            "PROXY" => Some("PROXY".into()),
            _ => None,
        }
    }

    fn render_chain(&mut self, g: &Group, name: &str) -> bool {
        let loc = group_loc(&g.name);
        let mut members = Vec::new();
        let mut udp = true;
        for m in &g.members {
            match self.nodes.get(m) {
                Some(p) if !matches!(p.transport, Some(Transport::Grpc { .. })) => {
                    // a chain cannot contain a chain: use the bare node
                    members.push(self.bare.get(m).unwrap_or(&self.names[m]).clone());
                    udp &= p.udp == Some(true);
                }
                _ => {
                    self.d.error(
                        Kind::Unsupported,
                        &loc,
                        Some("proxies"),
                        format!("relay dropped: member {m:?} is not a node Loon can chain (groups, dropped nodes and gRPC nodes cannot be in a [Proxy Chain])"),
                    );
                    return false;
                }
            }
        }
        if members.len() < 2 {
            self.d.error(
                Kind::Unsupported,
                &loc,
                None,
                "relay dropped: a proxy chain needs at least two nodes",
            );
            return false;
        }
        self.chains.push(format!(
            "{name} = {}{}",
            members.join(","),
            if udp { ",udp=true" } else { "" }
        ));
        true
    }

    fn render_group(&mut self, g: &Group, name: &str) {
        let cfg = self.cfg;
        let loc = group_loc(&g.name);
        // offline expansion of include-all / filter, as mihomo does at runtime
        let mut members: Vec<String> = g.members.clone();
        if g.include_all || g.include_all_proxies {
            for p in &cfg.proxies {
                if !members.contains(&p.name) {
                    members.push(p.name.clone());
                }
            }
        }
        let compile =
            |pat: &Option<String>, field: &str, d: &mut Diagnostics| -> Vec<regex::Regex> {
                let Some(pat) = pat else { return Vec::new() };
                pat.split('`')
                    .filter(|s| !s.is_empty())
                    .filter_map(|s| match regex::Regex::new(s) {
                        Ok(r) => Some(r),
                        Err(e) => {
                            d.warn(
                                Kind::FieldDropped,
                                group_loc(&g.name),
                                Some(field),
                                format!("regex not understood ({e}); ignored"),
                            );
                            None
                        }
                    })
                    .collect()
            };
        let filt = compile(&g.filter, "filter", self.d);
        let excl = compile(&g.exclude_filter, "exclude-filter", self.d);
        let excl_types: Vec<String> = g
            .exclude_type
            .as_deref()
            .map(|t| {
                t.split('|')
                    .map(|x| x.trim().to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        members.retain(|m| {
            let Some(p) = cfg.proxies.iter().find(|p| &p.name == m) else {
                return true;
            };
            (filt.is_empty() || filt.iter().any(|r| r.is_match(&p.name)))
                && !excl.iter().any(|r| r.is_match(&p.name))
                && !excl_types.iter().any(|t| t == p.protocol.clash_type())
        });
        let mut out: Vec<String> = Vec::new();
        for m in &members {
            if m.eq_ignore_ascii_case("PASS") {
                self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("proxies"),
                    "member PASS removed: Loon has no PASS policy",
                );
                continue;
            }
            match self.policy(m) {
                Some(n) => {
                    if !out.contains(&n) {
                        out.push(n);
                    }
                }
                None => self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("proxies"),
                    format!("member {m:?} removed: it was dropped or does not exist"),
                ),
            }
        }
        // proxy providers: the subscription itself, or a [Remote Filter] over it
        let mut provs: Vec<String> = g.use_providers.clone();
        if g.include_all || g.include_all_providers {
            for (k, _) in &cfg.proxy_providers {
                if !provs.contains(k) {
                    provs.push(k.clone());
                }
            }
        }
        let regex = filter_regex(g.filter.as_deref(), g.exclude_filter.as_deref());
        for pv in &provs {
            let Some(sub) = self.names.get(pv).cloned() else {
                self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("use"),
                    format!("provider {pv:?} was dropped; its nodes are not in the group"),
                );
                continue;
            };
            match &regex {
                Some(re) if !re.contains('"') => {
                    let fname = self.claim(&format!("{name} {sub}"), &loc);
                    self.filters
                        .push(format!("{fname} = NameRegex,{sub},FilterKey=\"{re}\""));
                    out.push(fname);
                }
                _ => out.push(sub),
            }
            if g.exclude_type.is_some() {
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("exclude-type"),
                    "Loon filters subscription nodes by name only; exclude-type is not applied to provider nodes",
                );
            }
        }
        if out.is_empty() {
            self.d.warn(
                Kind::Approximated,
                &loc,
                None,
                "group has no usable members; DIRECT added so Loon can load it",
            );
            out.push("DIRECT".into());
        }
        let mut params: Vec<String> = Vec::new();
        let kind = match &g.kind {
            GroupKind::Select => "select",
            GroupKind::UrlTest => {
                self.health(g, &mut params, false);
                if let Some(t) = g.tolerance {
                    params.push(format!("tolerance={t}"));
                }
                "url-test"
            }
            GroupKind::Fallback => {
                self.health(g, &mut params, true);
                "fallback"
            }
            GroupKind::LoadBalance { strategy } => {
                self.health(g, &mut params, true);
                let alg = match strategy.as_deref().unwrap_or("consistent-hashing") {
                    "round-robin" => "round-robin",
                    "consistent-hashing" => "pcc",
                    s => {
                        self.d.info(
                            Kind::Approximated,
                            &loc,
                            Some("strategy"),
                            format!("{s:?} written as Loon's PCC (same host, same node)"),
                        );
                        "pcc"
                    }
                };
                params.push(format!("algorithm={alg}"));
                "load-balance"
            }
            GroupKind::Relay => unreachable!(),
            GroupKind::Other(t) => {
                self.d.warn(
                    Kind::Approximated,
                    &loc,
                    Some("type"),
                    format!("Loon has no {t:?} group; written as select"),
                );
                "select"
            }
        };
        if let Some(icon) = &g.icon {
            match qv(icon) {
                Ok(v) => params.push(format!("img-url={v}")),
                Err(_) => self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("icon"),
                    "contains a quote; not written",
                ),
            }
        }
        let mut dropped = Vec::new();
        if g.lazy.is_some() {
            dropped.push("lazy".to_string());
        }
        if g.hidden.is_some() {
            dropped.push("hidden".into());
        }
        if matches!(g.kind, GroupKind::Select) && (g.url.is_some() || g.interval.is_some()) {
            dropped.push("url/interval (select groups are not tested)".into());
        }
        dropped.extend(g.extra.iter().map(|(k, _)| k.clone()));
        if !dropped.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                &loc,
                None,
                format!("not configurable in Loon: {}", dropped.join(", ")),
            );
        }
        let mut line = format!("{name} = {kind},{}", out.join(","));
        for p in params {
            line.push(',');
            line.push_str(&p);
        }
        self.group_lines.push(line);
    }

    fn health(&mut self, g: &Group, params: &mut Vec<String>, timeout: bool) {
        if let Some(u) = &g.url {
            match qv(u) {
                Ok(v) => params.push(format!("url={v}")),
                Err(e) => self
                    .d
                    .warn(Kind::FieldDropped, group_loc(&g.name), Some("url"), e),
            }
        }
        if let Some(i) = g.interval {
            params.push(format!("interval={i}"));
        }
        if let Some(t) = g.timeout {
            if timeout {
                params.push(format!("max-timeout={t}"));
            } else {
                self.d.info(
                    Kind::FieldDropped,
                    group_loc(&g.name),
                    Some("timeout"),
                    "Loon's url-test group has no timeout (test-timeout in [General] applies)",
                );
            }
        }
    }

    // ------------------------------------------------------------ rules

    fn render_rules(&mut self, rules: &[Rule]) {
        let cfg = self.cfg;
        let sub_rules: HashMap<&str, &Vec<Rule>> =
            cfg.sub_rules.iter().map(|(k, v)| (k.as_str(), v)).collect();
        let mut final_rule: Option<String> = None;
        let mut used_remote: HashSet<String> = HashSet::new();
        for (i, r) in rules.iter().enumerate() {
            let loc = rule_loc(i, &r.raw);
            if r.matcher == Matcher::Match {
                match self.policy(&r.target) {
                    Some(p) => final_rule = Some(p),
                    None => self.d.error(
                        Kind::Unsupported,
                        &loc,
                        None,
                        format!(
                            "target {:?} does not exist or was dropped; FINAL,DIRECT used",
                            r.target
                        ),
                    ),
                }
                if i + 1 < rules.len() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        None,
                        format!(
                            "{} rule(s) after MATCH were never reachable and were not written",
                            rules.len() - i - 1
                        ),
                    );
                }
                break;
            }
            // expand sub-rules into AND conditions
            let expanded: Vec<(Matcher, String, bool)> = match &r.matcher {
                Matcher::SubRule(cond, name) => match sub_rules.get(name.as_str()) {
                    Some(list) => list
                        .iter()
                        .map(|sr| {
                            let m = if sr.matcher == Matcher::Match {
                                (**cond).clone()
                            } else {
                                Matcher::And(vec![(**cond).clone(), sr.matcher.clone()])
                            };
                            (m, sr.target.clone(), sr.no_resolve || r.no_resolve)
                        })
                        .collect(),
                    None => {
                        self.d.error(
                            Kind::Invalid,
                            &loc,
                            None,
                            format!("sub-rule {name:?} does not exist; rule dropped"),
                        );
                        continue;
                    }
                },
                m => vec![(m.clone(), r.target.clone(), r.no_resolve)],
            };
            for (m, target, nr) in expanded {
                if target.eq_ignore_ascii_case("PASS") {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        None,
                        "a PASS rule only skips to the next rule; it is left out",
                    );
                    continue;
                }
                let Some(policy) = self.policy(&target) else {
                    self.d.error(
                        Kind::Unsupported,
                        &loc,
                        None,
                        format!("rule dropped: target {target:?} does not exist or was dropped"),
                    );
                    continue;
                };
                if r.src {
                    self.d.error(
                        Kind::Unsupported,
                        &loc,
                        Some("src"),
                        "rule dropped: Loon cannot match on the source address",
                    );
                    continue;
                }
                self.one_rule(i, &loc, &m, &policy, nr, &mut used_remote);
            }
        }
        if final_rule.is_none() && (!rules.is_empty() || !self.remote_rules.is_empty()) {
            self.d.info(
                Kind::Repaired,
                "rules",
                None,
                "no MATCH rule; added FINAL,DIRECT (what mihomo does when nothing matches)",
            );
        }
        let final_policy = final_rule.unwrap_or_else(|| "DIRECT".into());
        // ordering: Loon evaluates every [Rule] line before [Remote Rule]
        for rm in &self.remote_rules {
            let later = self.rule_src.iter().filter(|&&s| s > rm.from).count();
            if later > 0 {
                self.d.warn(
                    Kind::Approximated,
                    rule_loc(rm.from, &rules[rm.from].raw),
                    None,
                    format!(
                        "moved to [Remote Rule]: Loon checks every [Rule] line before remote rules, so {later} rule(s) that came after this one now take precedence"
                    ),
                );
            }
        }
        if !rules.is_empty() || !self.rules.is_empty() {
            self.rules.push(format!("FINAL,{final_policy}"));
        }
    }

    fn one_rule(
        &mut self,
        i: usize,
        loc: &str,
        m: &Matcher,
        policy: &str,
        nr: bool,
        used_remote: &mut HashSet<String>,
    ) {
        match m {
            Matcher::RuleSet(name) => {
                let Some(p) = self.providers.get(name).copied() else {
                    self.d.error(
                        Kind::Invalid,
                        loc,
                        None,
                        format!("rule dropped: rule-provider {name:?} does not exist"),
                    );
                    return;
                };
                if !p.payload.is_empty() {
                    self.inline_set(i, loc, p, policy, nr);
                    return;
                }
                match plan_rule_set(p) {
                    Ok(SetPlan::Geoip(cc)) => {
                        self.d.info(
                            Kind::Approximated,
                            loc,
                            None,
                            format!("rule set {name:?} is the public {cc} country list; written as GEOIP,{cc} (Loon's own GeoIP database)"),
                        );
                        let line =
                            format!("GEOIP,{cc},{policy}{}", if nr { ",no-resolve" } else { "" });
                        self.push_rule(i, line);
                    }
                    Ok(SetPlan::Remote(url, note)) => {
                        if let Some(n) = note {
                            self.d.info(
                                Kind::Approximated,
                                format!("rule-provider {name:?}"),
                                Some("url"),
                                n,
                            );
                        }
                        self.push_remote(i, loc, url, policy, name, used_remote);
                    }
                    Err(why) => self.d.error(
                        Kind::Unsupported,
                        loc,
                        None,
                        format!("rule dropped: rule-provider {name:?}: {why}"),
                    ),
                }
            }
            Matcher::Geosite(name) => {
                let n = name.to_ascii_lowercase();
                if n.contains('@') || n.contains(':') || n.contains('/') || n.contains(',') {
                    self.d.error(
                        Kind::Unsupported,
                        loc,
                        None,
                        format!("rule dropped: Loon has no GEOSITE and no text list is known for {name:?} (attribute filters are not published as lists)"),
                    );
                    return;
                }
                let url = format!(
                    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/classical/{n}.list"
                );
                self.d.warn(
                    Kind::Approximated,
                    loc,
                    None,
                    format!("Loon has no GEOSITE; written as a [Remote Rule] with the MetaCubeX text build of geosite {n:?}"),
                );
                self.push_remote(i, loc, url, policy, &format!("geosite-{n}"), used_remote);
            }
            m => match self.cond(m, nr, loc) {
                Ok(c) => {
                    let mut line = format!("{},{policy}", c.text);
                    if c.ip_leaf && nr {
                        line.push_str(",no-resolve");
                    }
                    self.push_rule(i, line);
                }
                Err(why) => {
                    self.d
                        .error(Kind::Unsupported, loc, None, format!("rule dropped: {why}"))
                }
            },
        }
    }

    fn push_rule(&mut self, i: usize, line: String) {
        self.rules.push(line);
        self.rule_src.push(i);
    }

    fn push_remote(
        &mut self,
        i: usize,
        loc: &str,
        url: String,
        policy: &str,
        tag: &str,
        used: &mut HashSet<String>,
    ) {
        if url.contains(',') || url.contains('"') {
            self.d.error(
                Kind::Unsupported,
                loc,
                None,
                "rule dropped: the rule-set URL contains a comma or a quote",
            );
            return;
        }
        if !used.insert(url.clone()) {
            self.d.info(
                Kind::FieldDropped,
                loc,
                None,
                "this rule set was already used by an earlier rule, so this rule could never match; left out",
            );
            return;
        }
        let mut t = sanitize(tag);
        let mut k = 2;
        while self.remote_rules.iter().any(|r| r.tag == t) {
            t = format!("{} {k}", sanitize(tag));
            k += 1;
        }
        self.remote_rules.push(Remote {
            url,
            policy: policy.to_string(),
            tag: t,
            from: i,
        });
    }

    /// Writes a rule set's own lines as local rules, keeping its position.
    fn inline_set(&mut self, i: usize, loc: &str, p: &RuleProvider, policy: &str, nr: bool) {
        let mut bad: Vec<String> = Vec::new();
        let mut n = 0;
        for line in &p.payload {
            let res = provider_line(line, &p.behavior)
                .and_then(|(m, lnr)| self.cond(&m, nr || lnr, loc).map(|c| (c, nr || lnr)));
            match res {
                Ok((c, lnr)) => {
                    let mut l = format!("{},{policy}", c.text);
                    if c.ip_leaf && lnr {
                        l.push_str(",no-resolve");
                    }
                    self.push_rule(i, l);
                    n += 1;
                }
                Err(e) => bad.push(format!("{line} ({e})")),
            }
        }
        self.d.info(
            Kind::Approximated,
            loc,
            None,
            format!(
                "rule set {:?} inlined as {n} local rule(s), keeping its position",
                p.name
            ),
        );
        if !bad.is_empty() {
            let shown: Vec<&str> = bad.iter().take(5).map(String::as_str).collect();
            self.d.warn(
                Kind::Unsupported,
                format!("rule-provider {:?}", p.name),
                None,
                format!(
                    "{} line(s) Loon cannot express were left out, e.g. {}",
                    bad.len(),
                    shown.join("; ")
                ),
            );
        }
    }

    /// One condition in Loon syntax (without policy).
    fn cond(&mut self, m: &Matcher, nr: bool, loc: &str) -> Result<Cond, String> {
        let leaf = |t: &str, v: &str| -> Result<Cond, String> {
            Ok(Cond {
                text: format!("{t},{}", qv(v)?),
                ip_leaf: false,
            })
        };
        let ip = |t: &str, v: &str| -> Result<Cond, String> {
            Ok(Cond {
                text: format!("{t},{}", qv(v)?),
                ip_leaf: true,
            })
        };
        match m {
            Matcher::Domain(v) => leaf("DOMAIN", v),
            Matcher::DomainSuffix(v) => leaf("DOMAIN-SUFFIX", v),
            Matcher::DomainKeyword(v) => leaf("DOMAIN-KEYWORD", v),
            Matcher::DomainWildcard(v) => {
                self.d.info(
                    Kind::Approximated,
                    loc,
                    None,
                    "DOMAIN-WILDCARD needs Loon build 1008+; Loon's `*` also matches across dots",
                );
                leaf("DOMAIN-WILDCARD", v)
            }
            Matcher::DomainRegex(_) => {
                Err("Loon has no DOMAIN-REGEX (URL-REGEX only sees HTTP URLs)".into())
            }
            Matcher::Geoip(c)
                if c.eq_ignore_ascii_case("lan") || c.eq_ignore_ascii_case("private") =>
            {
                self.d.info(
                    Kind::Approximated,
                    loc,
                    None,
                    "Loon's GeoIP database has no LAN entry; written as the private and reserved IP ranges",
                );
                let subs: Vec<String> = LAN_CIDRS
                    .iter()
                    .map(|c| {
                        let t = if c.contains(':') {
                            "IP-CIDR6"
                        } else {
                            "IP-CIDR"
                        };
                        if nr {
                            format!("({t},{c},no-resolve)")
                        } else {
                            format!("({t},{c})")
                        }
                    })
                    .collect();
                Ok(Cond {
                    text: format!("OR,({})", subs.join(",")),
                    ip_leaf: false,
                })
            }
            Matcher::Geoip(c) => ip("GEOIP", &c.to_ascii_uppercase()),
            Matcher::IpCidr(v) => {
                if v.contains(':') {
                    ip("IP-CIDR6", v)
                } else {
                    ip("IP-CIDR", v)
                }
            }
            Matcher::IpAsn(v) => ip("IP-ASN", v),
            Matcher::DstPort(v) => self.ports("DEST-PORT", v),
            Matcher::SrcPort(v) => self.ports("SRC-PORT", v),
            Matcher::ProcessName(v) | Matcher::ProcessPath(v) => {
                self.d.info(
                    Kind::Approximated,
                    loc,
                    None,
                    "process rules only take effect in Loon for macOS (iOS and tvOS ignore them)",
                );
                leaf("PROCESS-NAME", v)
            }
            Matcher::Network(n) => {
                let protos: &[&str] = match n.to_ascii_lowercase().as_str() {
                    "tcp" => &["TCP", "HTTP", "HTTPS"],
                    "udp" => &["UDP", "QUIC", "STUN"],
                    _ => return Err(format!("unknown network {n:?}")),
                };
                Ok(Cond {
                    text: format!(
                        "OR,({})",
                        protos
                            .iter()
                            .map(|p| format!("(PROTOCOL,{p})"))
                            .collect::<Vec<_>>()
                            .join(",")
                    ),
                    ip_leaf: false,
                })
            }
            Matcher::And(v) | Matcher::Or(v) => {
                let op = if matches!(m, Matcher::And(_)) {
                    "AND"
                } else {
                    "OR"
                };
                let mut subs = Vec::new();
                for s in v {
                    subs.push(self.sub(s, nr, loc)?);
                }
                Ok(Cond {
                    text: format!("{op},({})", subs.join(",")),
                    ip_leaf: false,
                })
            }
            Matcher::Not(x) => {
                let s = self.sub(x, nr, loc)?;
                Ok(Cond {
                    text: format!("NOT,({s})"),
                    ip_leaf: false,
                })
            }
            Matcher::RuleSet(name) => {
                // inside a logic rule only an inlined list can be used
                let p = self
                    .providers
                    .get(name)
                    .copied()
                    .ok_or_else(|| format!("rule-provider {name:?} does not exist"))?;
                if p.payload.is_empty() {
                    return Err(format!(
                        "rule set {name:?} is used inside a logic rule; Loon can only do that when its content is inlined (supply it with --provider)"
                    ));
                }
                let mut subs = Vec::new();
                for line in &p.payload {
                    let (mm, lnr) = provider_line(line, &p.behavior)?;
                    subs.push(self.sub(&mm, nr || lnr, loc)?);
                }
                if subs.len() == 1 {
                    let s = &subs[0];
                    return Ok(Cond {
                        text: s[1..s.len() - 1].to_string(),
                        ip_leaf: false,
                    });
                }
                Ok(Cond {
                    text: format!("OR,({})", subs.join(",")),
                    ip_leaf: false,
                })
            }
            Matcher::Other(t, v) => {
                let up = t.to_ascii_uppercase();
                match up.as_str() {
                    "URL-REGEX" | "USER-AGENT" | "PROTOCOL" => leaf(&up, v),
                    _ => Err(format!("rule type {t} is not supported by Loon")),
                }
            }
            Matcher::Geosite(_) => Err("GEOSITE cannot be used inside a logic rule in Loon".into()),
            Matcher::SrcGeoip(_) => Err("Loon has no SRC-GEOIP".into()),
            Matcher::SrcIpCidr(_) => Err("Loon has no source-address rules (SRC-IP-CIDR)".into()),
            Matcher::SrcIpAsn(_) => Err("Loon has no SRC-IP-ASN".into()),
            Matcher::IpSuffix(_) => Err("Loon has no IP-SUFFIX".into()),
            Matcher::InPort(_) | Matcher::InType(_) | Matcher::InUser(_) | Matcher::InName(_) => {
                Err("Loon has no inbound rules (IN-PORT/IN-TYPE/IN-USER/IN-NAME)".into())
            }
            Matcher::ProcessNameRegex(_) | Matcher::ProcessPathRegex(_) => {
                Err("Loon process rules take wildcards, not regular expressions".into())
            }
            Matcher::Uid(_) => Err("Loon has no UID rule".into()),
            Matcher::Dscp(_) => Err("Loon has no DSCP rule".into()),
            Matcher::SubRule(..) => Err("nested SUB-RULE cannot be expressed".into()),
            Matcher::Match => Err("MATCH inside a logic rule".into()),
        }
    }

    fn sub(&mut self, m: &Matcher, nr: bool, loc: &str) -> Result<String, String> {
        let c = self.cond(m, nr, loc)?;
        Ok(if c.ip_leaf && nr {
            format!("({},no-resolve)", c.text)
        } else {
            format!("({})", c.text)
        })
    }

    /// mihomo port lists (`80/443`, `1000-2000`) to Loon port conditions.
    fn ports(&mut self, ty: &str, v: &str) -> Result<Cond, String> {
        let items: Vec<&str> = v
            .split(['/', ','])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        for it in &items {
            let ok = it
                .trim_start_matches(['>', '<', '='])
                .split('-')
                .all(|x| x.parse::<u16>().is_ok());
            if !ok {
                return Err(format!("port {it:?} is not understood"));
            }
        }
        match items.as_slice() {
            [] => Err("empty port list".into()),
            [one] => Ok(Cond {
                text: format!("{ty},{one}"),
                ip_leaf: false,
            }),
            many => Ok(Cond {
                text: format!(
                    "OR,({})",
                    many.iter()
                        .map(|p| format!("({ty},{p})"))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                ip_leaf: false,
            }),
        }
    }

    // ------------------------------------------------------------ output

    fn finish(self) -> String {
        let mut s = String::new();
        let section = |s: &mut String, name: &str, lines: &[String], always: bool| {
            if lines.is_empty() && !always {
                return;
            }
            if !s.is_empty() {
                s.push('\n');
            }
            s.push_str(&format!("[{name}]\n"));
            for l in lines {
                s.push_str(l);
                s.push('\n');
            }
        };
        section(&mut s, "General", &self.general, true);
        section(&mut s, "Proxy", &self.proxy_lines, true);
        section(&mut s, "Remote Proxy", &self.remote_proxy, false);
        section(&mut s, "Remote Filter", &self.filters, false);
        section(&mut s, "Proxy Group", &self.group_lines, true);
        section(&mut s, "Proxy Chain", &self.chains, false);
        section(&mut s, "Rule", &self.rules, true);
        let remote: Vec<String> = self
            .remote_rules
            .iter()
            .map(|r| format!("{},policy={},tag={},enabled=true", r.url, r.policy, r.tag))
            .collect();
        section(&mut s, "Remote Rule", &remote, false);
        section(&mut s, "Host", &self.hosts, false);
        s
    }
}

struct Cond {
    text: String,
    /// An IP condition that can take `no-resolve`.
    ip_leaf: bool,
}

fn userpass(
    parts: &mut Vec<String>,
    user: &Option<String>,
    pass: &Option<String>,
) -> Result<(), String> {
    match (user, pass) {
        (None, None) => {}
        (u, p) => {
            parts.push(qv(u.as_deref().unwrap_or(""))?);
            parts.push(qq(p.as_deref().unwrap_or(""))?);
        }
    }
    Ok(())
}

fn wg_peer(
    server: &str,
    port: u16,
    public_key: &str,
    psk: Option<&str>,
    allowed: &[String],
    reserved: Option<&[u8]>,
) -> Result<String, String> {
    let mut f = vec![format!("public-key={}", qq(public_key)?)];
    if let Some(k) = psk {
        f.push(format!("preshared-key={}", qq(k)?));
    }
    if let Some(r) = reserved {
        f.push(format!(
            "reserved=[{}]",
            r.iter().map(u8::to_string).collect::<Vec<_>>().join(",")
        ));
    }
    let ips = if allowed.is_empty() {
        "0.0.0.0/0,::/0".to_string()
    } else {
        allowed.join(",")
    };
    f.push(format!("allowed-ips={}", qq(&ips)?));
    let ep = if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    };
    f.push(format!("endpoint={ep}"));
    Ok(format!("{{{}}}", f.join(",")))
}

/// Combines a mihomo filter and exclude-filter into one regex for a Loon
/// `NameRegex` filter. mihomo separates alternatives with a backtick.
fn filter_regex(filter: Option<&str>, exclude: Option<&str>) -> Option<String> {
    let alt = |p: &str| {
        p.split('`')
            .filter(|s| !s.is_empty())
            .map(|s| format!("(?:{s})"))
            .collect::<Vec<_>>()
            .join("|")
    };
    let f = filter.map(alt).filter(|s| !s.is_empty());
    let e = exclude.map(alt).filter(|s| !s.is_empty());
    match (f, e) {
        (None, None) => None,
        (Some(f), None) => Some(format!("^(?=.*(?:{f})).*$")),
        (None, Some(e)) => Some(format!("^(?!.*(?:{e})).*$")),
        (Some(f), Some(e)) => Some(format!("^(?=.*(?:{f}))(?!.*(?:{e})).*$")),
    }
}

/// mihomo VLESS `encryption` (`mlkem768x25519plus.<mode>.<rtt>[.padding...].<keys...>`)
/// to Loon's encryption-* parameters.
fn vless_encryption(e: &str) -> Result<Vec<String>, String> {
    let parts: Vec<&str> = e.split('.').collect();
    if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
        return Err(format!(
            "VLESS encryption {e:?} is not in a form Loon understands"
        ));
    }
    let mode = parts[1];
    if !matches!(mode, "native" | "xorpub" | "random") {
        return Err(format!(
            "VLESS encryption mode {mode:?} is not supported by Loon"
        ));
    }
    let rtt = parts[2];
    if !matches!(rtt, "0rtt" | "1rtt") {
        return Err(format!("VLESS encryption {rtt:?} is not 0rtt or 1rtt"));
    }
    let is_pad = |s: &str| {
        let v: Vec<&str> = s.split('-').collect();
        v.len() == 3
            && v.iter()
                .all(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit()))
    };
    let pads: Vec<&str> = parts[3..].iter().copied().filter(|s| is_pad(s)).collect();
    let keys: Vec<&str> = parts[3..].iter().copied().filter(|s| !is_pad(s)).collect();
    if keys.is_empty() {
        return Err("VLESS encryption has no public key".into());
    }
    let mut out = vec![
        format!("encryption-mode={mode}"),
        format!("encryption-rtt={rtt}"),
        format!("encryption-public-keys={}", keys.join(".")),
    ];
    if !pads.is_empty() {
        out.push(format!("encryption-padding={}", pads.join(".")));
    }
    Ok(out)
}

/// mihomo `xhttp-opts` key, Loon parameter, whether Loon quotes the value.
pub(crate) const XHTTP_MAIN: &[(&str, &str, bool)] = &[
    ("no-grpc-header", "xhttp-no-grpc-header", false),
    ("x-padding-bytes", "xhttp-padding-bytes", false),
    ("x-padding-obfs-mode", "xhttp-padding-obfs-mode", false),
    ("x-padding-key", "xhttp-padding-key", true),
    ("x-padding-header", "xhttp-padding-header", false),
    ("x-padding-placement", "xhttp-padding-placement", false),
    ("x-padding-method", "xhttp-padding-method", false),
    ("uplink-http-method", "xhttp-uplink-method", false),
    ("session-placement", "xhttp-session-id-placement", false),
    ("session-key", "xhttp-session-id-key", true),
    ("session-table", "xhttp-session-id-table", true),
    ("session-length", "xhttp-session-id-length", false),
    ("seq-placement", "xhttp-seq-placement", false),
    ("seq-key", "xhttp-seq-key", true),
    (
        "uplink-data-placement",
        "xhttp-uplink-data-placement",
        false,
    ),
    ("uplink-data-key", "xhttp-uplink-data-key", false),
    ("uplink-chunk-size", "xhttp-uplink-chunk-size", false),
    ("sc-max-each-post-bytes", "xhttp-max-post-bytes", false),
    (
        "sc-min-posts-interval-ms",
        "xhttp-min-post-interval-ms",
        false,
    ),
];
/// mihomo `reuse-settings` key and Loon `xhttp-xmux-` suffix.
pub(crate) const XHTTP_XMUX: &[(&str, &str)] = &[
    ("max-concurrency", "max-concurrency"),
    ("max-connections", "max-connections"),
    ("c-max-reuse-times", "max-reuse-times"),
    ("h-max-request-times", "http-max-requests"),
    ("h-max-reusable-secs", "http-max-reusable-secs"),
    ("h-keep-alive-period", "http-keepalive-secs"),
];

/// mihomo `xhttp-opts` (beyond path/host/mode) to Loon `xhttp-*` parameters.
/// Returns the keys that have no Loon equivalent.
fn xhttp_opts(raw: &Value, parts: &mut Vec<String>) -> Result<Vec<String>, String> {
    let mut dropped = Vec::new();
    let Some(m) = raw.as_map() else {
        return Ok(dropped);
    };
    let val = |v: &Value, quote: bool| -> Result<String, String> {
        let s = v.as_string().ok_or("not a scalar")?;
        if quote { qq(&s) } else { qv(&s) }
    };
    for (k, v) in m {
        match k.as_str() {
            "path" | "host" | "mode" => {}
            "headers" => {
                for (hk, hv) in v.as_map().cloned().unwrap_or_default() {
                    if let Some(hv) = hv.as_string() {
                        parts.push(format!("xhttp-header={}", qq(&format!("{hk}: {hv}"))?));
                    }
                }
            }
            "reuse-settings" => {
                for (rk, rv) in v.as_map().cloned().unwrap_or_default() {
                    match XHTTP_XMUX.iter().find(|(a, _)| *a == rk) {
                        Some((_, b)) => parts.push(format!("xhttp-xmux-{b}={}", val(&rv, false)?)),
                        None => dropped.push(format!("reuse-settings.{rk}")),
                    }
                }
            }
            "download-settings" => {
                let dm = v.as_map().cloned().unwrap_or_default();
                for (dk, dv) in &dm {
                    let s = dv.as_string();
                    match dk.as_str() {
                        "server" => {
                            parts.push(format!("xhttp-download-server={}", val(dv, false)?))
                        }
                        "port" => parts.push(format!("xhttp-download-port={}", val(dv, false)?)),
                        "path" => parts.push(format!("xhttp-download-path={}", val(dv, true)?)),
                        "host" => parts.push(format!("xhttp-download-host={}", val(dv, true)?)),
                        "servername" => {
                            parts.push(format!("xhttp-download-sni={}", val(dv, false)?))
                        }
                        "tls" => parts.push(format!(
                            "xhttp-download-over-tls={}",
                            dv.as_bool().unwrap_or(false)
                        )),
                        "skip-cert-verify" => parts.push(format!(
                            "xhttp-download-skip-cert-verify={}",
                            dv.as_bool().unwrap_or(false)
                        )),
                        "alpn" => parts.push(format!(
                            "xhttp-download-alpn={}",
                            qq(&dv.as_str_list().join(","))?
                        )),
                        "client-fingerprint" => match s.as_deref().and_then(tls_profile) {
                            Some((p, _)) => parts.push(format!("xhttp-download-tls-profile={p}")),
                            None => dropped.push("download-settings.client-fingerprint".into()),
                        },
                        "fingerprint" => match s.as_deref().and_then(hex_fingerprint) {
                            Some(h) => parts.push(format!("xhttp-download-tls-cert-sha256={h}")),
                            None => dropped.push("download-settings.fingerprint".into()),
                        },
                        "reality-opts" => {
                            if let Some(pk) = dv.get("public-key").and_then(Value::as_string) {
                                parts.push(format!("xhttp-download-public-key={}", qq(&pk)?));
                            }
                            if let Some(sid) = dv
                                .get("short-id")
                                .and_then(Value::as_string)
                                .filter(|x| !x.is_empty())
                            {
                                parts.push(format!("xhttp-download-short-id={}", qv(&sid)?));
                            }
                        }
                        "headers" => {
                            for (hk, hv) in dv.as_map().cloned().unwrap_or_default() {
                                if let Some(hv) = hv.as_string() {
                                    parts.push(format!(
                                        "xhttp-download-header={}",
                                        qq(&format!("{hk}: {hv}"))?
                                    ));
                                }
                            }
                        }
                        "reuse-settings" => {
                            for (rk, rv) in dv.as_map().cloned().unwrap_or_default() {
                                match XHTTP_XMUX.iter().find(|(a, _)| *a == rk) {
                                    Some((_, b)) => parts.push(format!(
                                        "xhttp-download-xmux-{b}={}",
                                        val(&rv, false)?
                                    )),
                                    None => dropped
                                        .push(format!("download-settings.reuse-settings.{rk}")),
                                }
                            }
                        }
                        "x-padding-bytes"
                        | "x-padding-obfs-mode"
                        | "x-padding-placement"
                        | "x-padding-key"
                        | "x-padding-header"
                        | "x-padding-method" => {
                            let suffix = &dk["x-padding-".len()..];
                            let quote = suffix == "key";
                            parts.push(format!(
                                "xhttp-download-padding-{suffix}={}",
                                val(dv, quote)?
                            ));
                        }
                        "session-placement" => parts.push(format!(
                            "xhttp-download-session-id-placement={}",
                            val(dv, false)?
                        )),
                        "session-key" => {
                            parts.push(format!("xhttp-download-session-id-key={}", val(dv, true)?))
                        }
                        other => dropped.push(format!("download-settings.{other}")),
                    }
                }
            }
            other => match XHTTP_MAIN.iter().find(|(a, _, _)| *a == other) {
                Some((_, b, quote)) => parts.push(format!("{b}={}", val(v, *quote)?)),
                None => dropped.push(other.to_string()),
            },
        }
    }
    Ok(dropped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_public_rule_sets() {
        let p = |url: &str, behavior: &str| RuleProvider {
            name: "x".into(),
            kind: "http".into(),
            behavior: behavior.into(),
            format: None,
            url: Some(url.into()),
            path: None,
            interval: None,
            proxy: None,
            payload: Vec::new(),
            extra: Vec::new(),
        };
        match plan_rule_set(&p(
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/openai.mrs",
            "domain",
        )) {
            Ok(SetPlan::Remote(u, _)) => assert_eq!(
                u,
                "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/classical/openai.list"
            ),
            _ => panic!(),
        }
        assert!(matches!(
            plan_rule_set(&p(
                "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs",
                "ipcidr"
            )),
            Ok(SetPlan::Geoip(c)) if c == "CN"
        ));
        match plan_rule_set(&p(
            "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/OpenAI/OpenAI.yaml",
            "classical",
        )) {
            Ok(SetPlan::Remote(u, _)) => assert_eq!(
                u,
                "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Loon/OpenAI/OpenAI.list"
            ),
            _ => panic!(),
        }
        assert!(matches!(
            plan_rule_set(&p("https://example.com/a.list", "classical")),
            Ok(SetPlan::Remote(..))
        ));
        assert!(plan_rule_set(&p("https://example.com/a.yaml", "classical")).is_err());
        assert!(plan_rule_set(&p("https://example.com/a.mrs", "domain")).is_err());
        assert!(plan_rule_set(&p("https://example.com/a.txt", "domain")).is_err());
    }

    #[test]
    fn vless_encryption_parts() {
        let v =
            vless_encryption("mlkem768x25519plus.native.0rtt.100-111-1111.75-0-111.AAAA-BB_c.DDDD")
                .unwrap();
        assert!(v.contains(&"encryption-public-keys=AAAA-BB_c.DDDD".to_string()));
        assert!(v.contains(&"encryption-padding=100-111-1111.75-0-111".to_string()));
        assert!(vless_encryption("bogus").is_err());
    }

    #[test]
    fn dns_servers() {
        assert!(matches!(
            dns_server("223.5.5.5").unwrap().0,
            DnsServer::Plain(_)
        ));
        assert!(
            matches!(dns_server("https://dns.alidns.com/dns-query#h3=true").unwrap().0, DnsServer::Doh3(s) if s == "h3://dns.alidns.com/dns-query")
        );
        assert!(matches!(
            dns_server("quic://dns.adguard.com").unwrap().0,
            DnsServer::Doq(_)
        ));
        assert!(dns_server("tls://dot.pub").is_err());
        assert!(dns_server("dns.google").is_err());
    }
}

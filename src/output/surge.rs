//! Surge and Surfboard profile output.
//!
//! Both clients read the same INI-like profile format; Surfboard implements a
//! subset of Surge. One renderer serves both and consults a [`Flavor`] for
//! every feature that differs, so a profile for either client only uses what
//! that client's documentation lists.
//!
//! References:
//! - Surge manual: <https://manual.nssurge.com/> (policies, policy groups,
//!   rules, DNS, `[General]`).
//! - Surfboard manual: <https://getsurfboard.com/docs/> (source:
//!   <https://github.com/getsurfboard/manual>, especially
//!   `docs/ai-profile-guide/reference.md`).

use crate::ConvertOptions;
use crate::diag::{Diagnostics, Kind, group_loc, proxy_loc, rule_loc};
use crate::model::*;
use std::collections::{HashMap, HashSet};

/// Which client the profile is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    /// Surge for iOS and macOS (current manual).
    Surge,
    /// Surfboard for Android (a Surge-format subset).
    Surfboard,
}

impl Flavor {
    fn client(self) -> &'static str {
        match self {
            Flavor::Surge => "Surge",
            Flavor::Surfboard => "Surfboard",
        }
    }
    fn is_surge(self) -> bool {
        self == Flavor::Surge
    }
}

/// Renders a config as a Surge or Surfboard profile.
pub fn render(cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics, flavor: Flavor) -> String {
    let mut r = Renderer::new(cfg, opts, d, flavor);
    r.run()
}

// ---------------------------------------------------------------- quoting

/// Quotes a value when the profile parser would otherwise split or truncate
/// it: commas, quotes, comment markers after a space, or edge whitespace.
pub fn quote(v: &str) -> String {
    let needs = v.contains(',')
        || v.contains('"')
        || v.contains(" #")
        || v.contains(" ;")
        || v.contains(" //")
        || v.starts_with('#')
        || v.starts_with(';')
        || v.starts_with("//")
        || v != v.trim()
        || v.is_empty();
    if !needs {
        return v.to_string();
    }
    let mut s = String::with_capacity(v.len() + 2);
    s.push('"');
    for c in v.chars() {
        if c == '"' || c == '\\' {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('"');
    s
}

fn kv(k: &str, v: impl AsRef<str>) -> String {
    format!("{k}={}", quote(v.as_ref()))
}

/// Policy names Surge or Surfboard define themselves.
const BUILTIN: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "REJECT-TINYGIF",
    "REJECT-NO-DROP",
    "CELLULAR",
    "CELLULAR-ONLY",
    "HYBRID",
    "NO-HYBRID",
];

/// Makes a name safe as a policy name: no commas or `=` (they split lines),
/// no double quotes, and no comment marker after whitespace.
fn sanitize_name(n: &str) -> String {
    let mut out = String::with_capacity(n.len());
    let mut prev_space = true;
    let chars: Vec<char> = n.trim().chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let mapped = match c {
            ',' => '，',
            '=' => '＝',
            '"' => '＂',
            '#' if prev_space => '＃',
            ';' if prev_space => '；',
            '/' if prev_space && next == Some('/') => '／',
            c => c,
        };
        out.push(mapped);
        prev_space = c.is_whitespace();
        i += 1;
    }
    if out.is_empty() {
        out.push_str("unnamed");
    }
    out
}

// ----------------------------------------------------- rule-set mapping

/// What a rule-provider or geo list turns into.
#[derive(Debug, Clone, PartialEq)]
enum SetRef {
    /// `RULE-SET,<url>`.
    RuleSet { url: String, interval: Option<u64> },
    /// `DOMAIN-SET,<url>`.
    DomainSet { url: String, interval: Option<u64> },
    /// An inline `[Ruleset <name>]` section (Surge) or rules expanded in place (Surfboard).
    Inline { section: String, lines: Vec<String> },
    /// Surge's built-in `LAN` set.
    Lan,
    /// `GEOIP,<code>`.
    Geoip(String),
}

const LOYAL: &str = "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release";
const BM7: &str =
    "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge";

/// Contents of Surge's built-in LAN rule set (manual, rules/ruleset), used
/// where the client has no `RULE-SET,LAN` (Surfboard).
const LAN_LINES: &[&str] = &[
    "DOMAIN-SUFFIX,local",
    "IP-CIDR,0.0.0.0/8",
    "IP-CIDR,10.0.0.0/8",
    "IP-CIDR,100.64.0.0/10",
    "IP-CIDR,127.0.0.0/8",
    "IP-CIDR,169.254.0.0/16",
    "IP-CIDR,172.16.0.0/12",
    "IP-CIDR,192.0.0.0/24",
    "IP-CIDR,192.0.2.0/24",
    "IP-CIDR,192.168.0.0/16",
    "IP-CIDR,224.0.0.0/4",
    "IP-CIDR6,::1/128",
    "IP-CIDR6,fc00::/7",
    "IP-CIDR6,fe80::/10",
];

/// A public Surge-format list for a v2fly/MetaCubeX geosite category.
/// Loyalsoldier/surge-rules is built from the same v2fly data as the
/// Loyalsoldier geosite categories; blackmatrix7 lists cover the same
/// services with their own curation. Both are approximations.
fn geosite_list(name: &str) -> Option<(SetRef, String)> {
    let n = name.trim().to_ascii_lowercase();
    let loyal = |f: &str| {
        Some((
            SetRef::DomainSet {
                url: format!("{LOYAL}/{f}.txt"),
                interval: None,
            },
            format!("Loyalsoldier/surge-rules {f}.txt"),
        ))
    };
    match n.as_str() {
        "cn" | "geolocation-cn" | "china-list" => return loyal("direct"),
        "geolocation-!cn" => return loyal("proxy"),
        "category-ads-all" => return loyal("reject"),
        "private" => return loyal("private"),
        "apple-cn" | "apple@cn" => return loyal("apple"),
        "google-cn" | "google@cn" => return loyal("google"),
        "icloud" => return loyal("icloud"),
        "gfw" => return loyal("gfw"),
        "greatfire" => return loyal("greatfire"),
        "tld-!cn" => return loyal("tld-not-cn"),
        _ => {}
    }
    let bm = match n.as_str() {
        "openai" => "OpenAI",
        "google" => "Google",
        "youtube" => "YouTube",
        "telegram" => "Telegram",
        "netflix" => "Netflix",
        "github" => "GitHub",
        "microsoft" => "Microsoft",
        "apple" => "Apple",
        "twitter" | "x" => "Twitter",
        "facebook" => "Facebook",
        "instagram" => "Instagram",
        "spotify" => "Spotify",
        "disney" => "Disney",
        "bilibili" => "BiliBili",
        "tiktok" => "TikTok",
        "amazon" => "Amazon",
        "cloudflare" => "Cloudflare",
        "steam" => "Steam",
        "paypal" => "PayPal",
        "whatsapp" => "Whatsapp",
        "discord" => "Discord",
        "bing" => "Bing",
        "onedrive" => "OneDrive",
        "anthropic" | "claude" => "Claude",
        "google-gemini" | "gemini" => "Gemini",
        "twitch" => "Twitch",
        "reddit" => "Reddit",
        "primevideo" => "PrimeVideo",
        "hbo" => "HBO",
        "hulu" => "Hulu",
        "docker" => "Docker",
        "notion" => "Notion",
        "line" => "Line",
        "pixiv" => "Pixiv",
        "epicgames" => "Epic",
        "nintendo" => "Nintendo",
        "sony" => "Sony",
        "playstation" => "PlayStation",
        "xbox" => "Xbox",
        "tencent" => "Tencent",
        "alibaba" => "Alibaba",
        "bytedance" => "ByteDance",
        "baidu" => "Baidu",
        "bahamut" => "Bahamut",
        "dropbox" => "Dropbox",
        "speedtest" | "ookla-speedtest" => "Speedtest",
        _ => return None,
    };
    Some((
        SetRef::RuleSet {
            url: format!("{BM7}/{bm}/{bm}.list"),
            interval: None,
        },
        format!("blackmatrix7 {bm}.list"),
    ))
}

/// Surge form of a GEOIP code or MetaCubeX geoip category.
fn geoip_ref(code: &str) -> Option<(SetRef, Option<String>)> {
    let c = code.trim();
    let l = c.to_ascii_lowercase();
    match l.as_str() {
        "lan" | "private" => Some((SetRef::Lan, None)),
        "telegram" => Some((
            SetRef::RuleSet {
                url: format!("{LOYAL}/ruleset/telegramcidr.txt"),
                interval: None,
            },
            Some("Loyalsoldier/surge-rules telegramcidr.txt".into()),
        )),
        _ if c.len() == 2 && c.chars().all(|x| x.is_ascii_alphabetic()) => {
            Some((SetRef::Geoip(c.to_ascii_uppercase()), None))
        }
        _ => None,
    }
}

/// `(geosite|geoip, name)` for a MetaCubeX meta-rules-dat or SagerNet
/// sing-geosite/sing-geoip URL.
fn public_geo_list(url: &str) -> Option<(&'static str, String)> {
    let file = url.rsplit('/').next()?;
    let stem = file.split('.').next()?.to_string();
    if url.contains("meta-rules-dat") {
        if url.contains("/geosite/") {
            return Some(("geosite", stem));
        }
        if url.contains("/geoip/") {
            return Some(("geoip", stem));
        }
        return None;
    }
    if url.contains("sing-geosite") {
        return stem.strip_prefix("geosite-").map(|n| ("geosite", n.into()));
    }
    if url.contains("sing-geoip") {
        return stem.strip_prefix("geoip-").map(|n| ("geoip", n.into()));
    }
    None
}

/// blackmatrix7 Clash lists have a Surge build in the same repository.
fn bm7_clash_to_surge(url: &str) -> Option<String> {
    let i = url.find("/rule/Clash/")?;
    let rest = &url[i + "/rule/Clash/".len()..];
    let (dir, file) = rest.split_once('/')?;
    if file.contains('/') {
        return None;
    }
    let ok = file == format!("{dir}.yaml")
        || file == format!("{dir}_No_Resolve.yaml")
        || file == format!("{dir}_Classical.yaml")
        || file == format!("{dir}_Classical_No_Resolve.yaml");
    if !ok {
        return None;
    }
    Some(format!("{}/rule/Surge/{dir}/{dir}.list", &url[..i]))
}

// ---------------------------------------------------------------- regex

/// Converts a simple regular expression to a Surge wildcard pattern
/// (`*`, `?`, `[...]`). Returns the pattern and whether it is exact.
pub fn regex_to_wildcard(re: &str) -> Option<(String, bool)> {
    let mut s = re;
    let mut exact = true;
    if let Some(x) = s.strip_prefix("(?i)") {
        s = x;
    }
    let anchored_start = s.starts_with('^');
    if anchored_start {
        s = &s[1..];
    }
    let anchored_end = s.ends_with('$') && !s.ends_with("\\$");
    if anchored_end {
        s = &s[..s.len() - 1];
    }
    // atoms: (text, can_repeat_exactly)
    let chars: Vec<char> = s.chars().collect();
    let mut atoms: Vec<String> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let atom = match c {
            '\\' => {
                let e = *chars.get(i + 1)?;
                i += 1;
                match e {
                    'd' => "[0-9]".to_string(),
                    'w' => "[A-Za-z0-9_]".to_string(),
                    '.' | '-' | '/' | '_' | ':' | '@' => e.to_string(),
                    _ => return None,
                }
            }
            '.' => "?".to_string(),
            '[' => {
                let end = chars[i..].iter().position(|&x| x == ']')? + i;
                let body: String = chars[i + 1..end].iter().collect();
                if body.starts_with('^') || body.contains('\\') || body.is_empty() {
                    return None;
                }
                i = end;
                format!("[{body}]")
            }
            '(' | ')' | '|' | '*' | '+' | '?' | '{' | '}' | '^' | '$' => return None,
            c if c.is_alphanumeric() || c == '-' || c == '_' || c == '/' || c == ':' => {
                c.to_string()
            }
            _ => return None,
        };
        i += 1;
        // quantifier
        match chars.get(i) {
            Some('*') => {
                i += 1;
                if atom != "?" {
                    exact = false;
                }
                atoms.push("*".into());
            }
            Some('+') => {
                i += 1;
                if atom == "?" {
                    atoms.push("?*".into());
                } else {
                    exact = false;
                    atoms.push(atom);
                    atoms.push("*".into());
                }
            }
            Some('?') => {
                i += 1;
                exact = false;
                atoms.push("*".into());
            }
            Some('{') => {
                let end = chars[i..].iter().position(|&x| x == '}')? + i;
                let body: String = chars[i + 1..end].iter().collect();
                i = end + 1;
                let (lo, hi) = match body.split_once(',') {
                    Some((a, b)) => (a.trim().parse::<usize>().ok()?, b.trim().to_string()),
                    None => {
                        let n = body.trim().parse::<usize>().ok()?;
                        (n, n.to_string())
                    }
                };
                if lo > 32 {
                    return None;
                }
                for _ in 0..lo {
                    atoms.push(atom.clone());
                }
                if hi != lo.to_string() {
                    exact = false;
                    atoms.push("*".into());
                }
            }
            _ => atoms.push(atom),
        }
    }
    let mut out = String::new();
    if !anchored_start {
        out.push('*');
    }
    for a in atoms {
        out.push_str(&a);
    }
    if !anchored_end {
        out.push('*');
    }
    while out.contains("**") {
        out = out.replace("**", "*");
    }
    if out.is_empty() || out == "*" {
        return None;
    }
    Some((out, exact))
}

// ------------------------------------------------------------- renderer

/// A rendered proxy before chain references are resolved.
struct ProxyOut {
    name: String,
    /// Line body after `Name = ` without `underlying-proxy`.
    body: String,
    detour: Option<String>,
    hopping: bool,
}

struct Renderer<'a> {
    cfg: &'a Config,
    opts: &'a ConvertOptions,
    d: &'a mut Diagnostics,
    f: Flavor,
    /// Original proxy/group name to output name.
    names: HashMap<String, String>,
    used_names: HashSet<String>,
    proxies: Vec<ProxyOut>,
    ok_proxies: HashSet<String>,
    group_names: HashSet<String>,
    wg_sections: Vec<String>,
    keystore: Vec<String>,
    ruleset_sections: Vec<(String, Vec<String>)>,
    providers: HashMap<String, Option<SetRef>>,
    /// Feature notes emitted once.
    notes: HashSet<&'static str>,
}

impl<'a> Renderer<'a> {
    fn new(cfg: &'a Config, opts: &'a ConvertOptions, d: &'a mut Diagnostics, f: Flavor) -> Self {
        Renderer {
            cfg,
            opts,
            d,
            f,
            names: HashMap::new(),
            used_names: HashSet::new(),
            proxies: Vec::new(),
            ok_proxies: HashSet::new(),
            group_names: HashSet::new(),
            wg_sections: Vec::new(),
            keystore: Vec::new(),
            ruleset_sections: Vec::new(),
            providers: HashMap::new(),
            notes: HashSet::new(),
        }
    }

    fn note(&mut self, key: &'static str, msg: &str) {
        if self.notes.insert(key) {
            self.d
                .info(Kind::Approximated, self.f.client(), None, msg.to_string());
        }
    }

    /// Registers an output name for a proxy or group.
    fn assign_name(&mut self, orig: &str, loc: String) {
        let mut n = sanitize_name(orig);
        let reserved = |x: &str, f: Flavor| {
            BUILTIN.iter().any(|b| b.eq_ignore_ascii_case(x))
                || (f == Flavor::Surfboard && x == "Global Proxy")
        };
        if reserved(&n, self.f) {
            n.push_str(" (1)");
        }
        let base = n.clone();
        let mut k = 2;
        while self.used_names.contains(&n) {
            n = format!("{base} {k}");
            k += 1;
        }
        if n != orig {
            self.d.warn(
                Kind::Renamed,
                loc,
                None,
                format!(
                    "renamed to {n:?}: {} policy names cannot contain `,`, `=`, `\"` or a comment marker, cannot repeat, and cannot reuse a built-in policy name",
                    self.f.client()
                ),
            );
        }
        self.used_names.insert(n.clone());
        self.names.insert(orig.to_string(), n);
    }

    /// Output name for a policy reference, or None when it does not exist.
    fn policy(&self, name: &str) -> Option<String> {
        let up = name.to_ascii_uppercase();
        match up.as_str() {
            "DIRECT" | "REJECT" | "REJECT-DROP" | "REJECT-TINYGIF" => return Some(up),
            "REJECT-NO-DROP" => return Some(up),
            _ => {}
        }
        if self.ok_proxies.contains(name) || self.group_names.contains(name) {
            return self.names.get(name).cloned();
        }
        None
    }

    fn run(&mut self) -> String {
        let (groups, rules) = crate::output::default_groups(self.cfg, self.opts, self.d);

        // ---- proxies
        for p in &self.cfg.proxies {
            if let Some(o) = self.proxy(p) {
                self.ok_proxies.insert(p.name.clone());
                self.proxies.push(o);
            }
        }
        if !self.cfg.proxy_providers.is_empty() {
            for (name, _) in &self.cfg.proxy_providers {
                self.d.warn(
                    Kind::Unsupported,
                    format!("proxy-provider {name:?}"),
                    None,
                    format!(
                        "{} cannot read Clash proxy providers (`policy-path` expects {} proxy lines); its nodes are not included. Convert the provider URL with submorph and merge it, or use the provider's {} subscription link",
                        self.f.client(),
                        self.f.client(),
                        self.f.client()
                    ),
                );
            }
        }
        let ok: Vec<String> = self.proxies.iter().map(|p| p.name.clone()).collect();
        for n in &ok {
            self.assign_name(n, proxy_loc(n));
        }

        // ---- groups (names first: groups may reference later groups)
        let relay_ok: Vec<&Group> = groups.iter().collect();
        for g in &relay_ok {
            self.group_names.insert(g.name.clone());
        }
        // Relay groups whose members cannot be chained are dropped before
        // anything references them.
        let mut relay_lines: Vec<(String, String)> = Vec::new();
        for g in &relay_ok {
            if g.kind == GroupKind::Relay && !self.check_relay(g) {
                self.group_names.remove(&g.name);
            }
        }
        for g in &groups {
            if self.group_names.contains(&g.name) {
                self.assign_name(&g.name, group_loc(&g.name));
            }
        }
        let mut group_lines: Vec<String> = Vec::new();
        for g in &groups {
            if !self.group_names.contains(&g.name) {
                continue;
            }
            if g.kind == GroupKind::Relay {
                let (clones, line) = self.relay(g);
                relay_lines.extend(clones);
                group_lines.push(line);
            } else {
                group_lines.push(self.group(g));
            }
        }
        // global test URL from the groups' url
        let test_url = self.test_url(&groups);

        // ---- finish proxy lines (chains)
        let mut proxy_lines: Vec<String> = Vec::new();
        let outs = std::mem::take(&mut self.proxies);
        for o in &outs {
            let name = self.names[&o.name].clone();
            let mut body = o.body.clone();
            if let Some(det) = &o.detour {
                match self.policy(det) {
                    Some(t) if det != &o.name && t != "DIRECT" => {
                        if o.hopping {
                            self.d.warn(
                                Kind::FieldDropped,
                                proxy_loc(&o.name),
                                Some("dialer-proxy"),
                                format!("{} cannot combine `port-hopping` with `underlying-proxy`; the chain through {det:?} was dropped and the node connects directly", self.f.client()),
                            );
                        } else {
                            body.push_str(&format!(", {}", kv("underlying-proxy", &t)));
                        }
                    }
                    Some(_) => {}
                    None => self.d.warn(
                        Kind::FieldDropped,
                        proxy_loc(&o.name),
                        Some("dialer-proxy"),
                        format!("chain target {det:?} does not exist or was dropped; the node connects directly"),
                    ),
                }
            }
            proxy_lines.push(format!("{name} = {body}"));
        }
        for (name, body) in relay_lines {
            proxy_lines.push(format!("{name} = {body}"));
        }

        // ---- rule providers
        for p in &self.cfg.rule_providers {
            let r = self.provider(p);
            self.providers.insert(p.name.clone(), r);
        }

        // ---- rules
        let rule_lines = self.rules(&rules);

        // ---- general, DNS, hosts
        let mut general: Vec<String> = Vec::new();
        let mut host: Vec<String> = Vec::new();
        self.general(&mut general, test_url);
        self.dns(&mut general, &mut host);
        self.hosts(&mut host);

        // ---- assemble
        let mut out = String::new();
        out.push_str(&format!(
            "# {} profile generated by submorph\n\n",
            self.f.client()
        ));
        let section = |out: &mut String, title: &str, lines: &[String]| {
            out.push_str(&format!("[{title}]\n"));
            for l in lines {
                out.push_str(l);
                out.push('\n');
            }
            out.push('\n');
        };
        section(&mut out, "General", &general);
        section(&mut out, "Proxy", &proxy_lines);
        section(&mut out, "Proxy Group", &group_lines);
        section(&mut out, "Rule", &rule_lines);
        if !host.is_empty() {
            section(&mut out, "Host", &host);
        }
        for (name, lines) in std::mem::take(&mut self.ruleset_sections) {
            section(&mut out, &format!("Ruleset {name}"), &lines);
        }
        for w in std::mem::take(&mut self.wg_sections) {
            out.push_str(&w);
            out.push('\n');
        }
        if !self.keystore.is_empty() {
            let ks = std::mem::take(&mut self.keystore);
            section(&mut out, "Keystore", &ks);
        }
        while out.ends_with("\n\n") {
            out.pop();
        }
        out
    }

    // ------------------------------------------------------------ general

    fn test_url(&mut self, groups: &[Group]) -> Option<String> {
        let urls: Vec<&str> = groups
            .iter()
            .filter(|g| {
                matches!(
                    g.kind,
                    GroupKind::UrlTest | GroupKind::Fallback | GroupKind::LoadBalance { .. }
                )
            })
            .filter_map(|g| g.url.as_deref())
            .collect();
        let first = *urls.first()?;
        if urls.iter().any(|u| *u != first) {
            self.d.warn(
                Kind::Approximated,
                "proxy-groups",
                Some("url"),
                format!("groups use different test URLs; {} tests every policy with one URL, so {first:?} is used for all", self.f.client()),
            );
        }
        Some(first.to_string())
    }

    fn general(&mut self, out: &mut Vec<String>, test_url: Option<String>) {
        let g = &self.cfg.general;
        if let Some(v) = g.ipv6 {
            out.push(format!("ipv6 = {v}"));
        }
        let lan = g.allow_lan.unwrap_or(false);
        let addr = match &g.bind_address {
            Some(a) if a != "*" && a.parse::<std::net::IpAddr>().is_ok() && lan => a.clone(),
            _ if lan => "0.0.0.0".into(),
            _ => "127.0.0.1".into(),
        };
        let fmt_addr = |a: &str, p: u16| {
            if a.contains(':') {
                format!("[{a}]:{p}")
            } else {
                format!("{a}:{p}")
            }
        };
        let ok_port = |p: u16, f: Flavor| f.is_surge() || p >= 1025;
        let http = g.http_port.or(g.mixed_port);
        let mut listen_dropped = Vec::new();
        if let Some(p) = http {
            if ok_port(p, self.f) {
                out.push(format!("http-listen = {}", fmt_addr(&addr, p)));
            } else {
                listen_dropped.push(p);
            }
        }
        if let Some(p) = g.socks_port {
            if ok_port(p, self.f) {
                out.push(format!("socks5-listen = {}", fmt_addr(&addr, p)));
            } else {
                listen_dropped.push(p);
            }
        }
        if !listen_dropped.is_empty() {
            self.d.warn(
                Kind::FieldDropped,
                "general",
                Some("port"),
                format!("Surfboard listen ports must be 1025-65535; {listen_dropped:?} dropped"),
            );
        }
        if g.mixed_port.is_some() && g.socks_port.is_none() && http.is_some() {
            self.d.info(
                Kind::Approximated,
                "general",
                Some("mixed-port"),
                format!("{} cannot serve HTTP and SOCKS5 on one port; the mixed port is used as the HTTP proxy port (`http-listen`)", self.f.client()),
            );
        }
        if self.f.is_surge() && lan {
            out.push("allow-wifi-access = true".into());
        }
        for (k, v) in [("redir-port", g.redir_port), ("tproxy-port", g.tproxy_port)] {
            if v.is_some() {
                self.d.info(
                    Kind::FieldDropped,
                    "general",
                    Some(k),
                    format!("{} takes over traffic with its own VPN/enhanced mode; transparent-proxy ports do not apply", self.f.client()),
                );
            }
        }
        if let Some(m) = &g.mode
            && !m.eq_ignore_ascii_case("rule")
        {
            self.d.warn(
                Kind::FieldDropped,
                "general",
                Some("mode"),
                format!("{} keeps the outbound mode (rule/global/direct) in the app, not the profile; set it to {m} there", self.f.client()),
            );
        }
        if g.log_level.is_some() {
            self.d.info(
                Kind::FieldDropped,
                "general",
                Some("log-level"),
                format!(
                    "{} sets the log level per device in the app, not in the profile",
                    self.f.client()
                ),
            );
        }
        if g.external_controller.is_some() || g.secret.is_some() {
            self.d.info(
                Kind::FieldDropped,
                "general",
                Some("external-controller"),
                format!("{} has no Clash-compatible controller API; set up its own remote control in the app if needed", self.f.client()),
            );
        }
        for (k, set) in [
            ("find-process-mode", g.find_process_mode.is_some()),
            ("interface-name", g.interface_name.is_some()),
            ("routing-mark", g.routing_mark.is_some()),
        ] {
            if set {
                self.d.info(
                    Kind::FieldDropped,
                    "general",
                    Some(k),
                    format!("no {} equivalent", self.f.client()),
                );
            }
        }
        if let Some(u) = test_url {
            if self.f.is_surge() || u.starts_with("http://") {
                out.push(format!("proxy-test-url = {u}"));
            } else if let Some(rest) = u.strip_prefix("https://") {
                out.push(format!("proxy-test-url = http://{rest}"));
                self.d.info(
                    Kind::Approximated,
                    "general",
                    Some("proxy-test-url"),
                    "Surfboard only accepts http:// test URLs; the https:// URL was changed to http://",
                );
            }
        }
        if let Some(t) = &self.cfg.tun {
            if self.f.is_surge() {
                if !t.route_exclude_address.is_empty() {
                    out.push(format!(
                        "tun-excluded-routes = {}",
                        t.route_exclude_address.join(", ")
                    ));
                }
                if !t.route_address.is_empty() {
                    out.push(format!(
                        "tun-included-routes = {}",
                        t.route_address.join(", ")
                    ));
                }
                let hijack: Vec<String> = t
                    .dns_hijack
                    .iter()
                    .filter_map(|h| {
                        let h = h.trim_start_matches("udp://").trim_start_matches("tcp://");
                        let (host, port) = h.rsplit_once(':').unwrap_or((h, "53"));
                        let host = if host == "any" || host == "0.0.0.0" {
                            "*"
                        } else {
                            host
                        };
                        if host == "*" || host.parse::<std::net::Ipv4Addr>().is_ok() {
                            Some(format!("{host}:{port}"))
                        } else {
                            None
                        }
                    })
                    .collect();
                if !hijack.is_empty() {
                    out.push(format!("hijack-dns = {}", hijack.join(", ")));
                }
            }
            let routes = if !self.f.is_surge()
                && (!t.route_exclude_address.is_empty() || !t.dns_hijack.is_empty())
            {
                " Surfboard also has no TUN route or DNS-hijack settings in the profile."
            } else {
                ""
            };
            let others = t.enable
                || t.stack.is_some()
                || t.auto_route.is_some()
                || t.auto_detect_interface.is_some()
                || t.strict_route.is_some()
                || t.mtu.is_some()
                || t.device.is_some()
                || !t.inet4_address.is_empty()
                || !t.inet6_address.is_empty()
                || !t.extra.is_empty();
            if others || !routes.is_empty() {
                self.d.info(
                    Kind::FieldDropped,
                    "tun",
                    None,
                    format!("{} turns on its VPN/enhanced mode in the app; the other TUN settings (stack, auto-route, mtu...) have no profile equivalent.{routes}", self.f.client()),
                );
            }
        }
        if !self.cfg.extra.is_empty() {
            let keys: Vec<&str> = self.cfg.extra.iter().map(|(k, _)| k.as_str()).collect();
            self.d.info(
                Kind::FieldDropped,
                "general",
                None,
                format!(
                    "settings with no {} equivalent were not carried over: {}",
                    self.f.client(),
                    keys.join(", ")
                ),
            );
        }
        if !self.cfg.sub_rules.is_empty() {
            // expanded into the rules; nothing to emit here
        }
    }

    // ---------------------------------------------------------------- DNS

    /// Splits mihomo DNS server URLs into plain servers and encrypted URLs.
    fn dns_server(&mut self, s: &str, field: &str) -> Option<(bool, String)> {
        let (base, frag) = match s.split_once('#') {
            Some((a, b)) => (a.trim(), Some(b.trim())),
            None => (s.trim(), None),
        };
        let mut h3 = false;
        if let Some(fr) = frag {
            for part in fr.split('&') {
                let (k, v) = part.split_once('=').unwrap_or((part, ""));
                match k {
                    "h3" if v == "true" => h3 = true,
                    "" => {}
                    "ecs" | "ecs-override" | "skip-cert-verify" | "disable-ipv4" | "disable-ipv6"
                    | "disable-qtype-65" => {}
                    _ => self.d.info(
                        Kind::FieldDropped,
                        "dns",
                        Some(field),
                        format!("{base}: per-server option `{part}` (such as a proxy for the query) has no {} equivalent", self.f.client()),
                    ),
                }
            }
        }
        let lower = base.to_ascii_lowercase();
        if lower == "system" || lower.starts_with("dhcp://") {
            return Some((false, "system".into()));
        }
        if let Some(rest) = lower.strip_prefix("udp://") {
            let rest = &base[base.len() - rest.len()..];
            return self.plain_dns(rest, field);
        }
        for scheme in ["https://", "tls://", "quic://", "h3://", "tcp://"] {
            if lower.starts_with(scheme) {
                let url = if h3 && scheme == "https://" {
                    format!("h3://{}", &base[8..])
                } else {
                    base.to_string()
                };
                return Some((true, url));
            }
        }
        if lower.starts_with("rcode://") || lower.starts_with("fakeip") {
            self.d.info(
                Kind::FieldDropped,
                "dns",
                Some(field),
                format!("{base}: no {} equivalent", self.f.client()),
            );
            return None;
        }
        self.plain_dns(base, field)
    }

    fn plain_dns(&mut self, s: &str, field: &str) -> Option<(bool, String)> {
        let host = s
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or(s)
            .to_string();
        let ip_only = s.parse::<std::net::IpAddr>().is_ok()
            || s.parse::<std::net::SocketAddr>().is_ok()
            || host.parse::<std::net::IpAddr>().is_ok()
            || s.rsplit_once(':').is_some_and(|(h, p)| {
                h.parse::<std::net::Ipv4Addr>().is_ok() && p.parse::<u16>().is_ok()
            });
        if ip_only {
            Some((false, s.to_string()))
        } else {
            self.d.warn(
                Kind::FieldDropped,
                "dns",
                Some(field),
                format!(
                    "{s}: {} plain DNS servers must be IP addresses; dropped",
                    self.f.client()
                ),
            );
            None
        }
    }

    fn dns(&mut self, general: &mut Vec<String>, host: &mut Vec<String>) {
        let Some(dns) = self.cfg.dns.clone() else {
            return;
        };
        if !dns.enable {
            general.push("dns-server = system".into());
            self.d.info(
                Kind::Approximated,
                "dns",
                Some("enable"),
                "DNS is disabled in the source (the system resolver is used); dns-server = system",
            );
            return;
        }
        let mut plain: Vec<String> = Vec::new();
        let mut enc: Vec<String> = Vec::new();
        for s in dns.default_nameserver.iter() {
            if let Some((false, v)) = self.dns_server(s, "default-nameserver") {
                if !plain.contains(&v) {
                    plain.push(v);
                }
            }
        }
        let mut plain_main = 0;
        for s in dns.nameserver.iter() {
            match self.dns_server(s, "nameserver") {
                Some((true, v)) => {
                    if !enc.contains(&v) {
                        enc.push(v)
                    }
                }
                Some((false, v)) => {
                    plain_main += 1;
                    if !plain.contains(&v) {
                        plain.push(v)
                    }
                }
                None => {}
            }
        }
        if !enc.is_empty() && plain_main > 0 {
            self.d.info(
                Kind::Approximated,
                "dns",
                Some("nameserver"),
                format!("{} uses plain servers only to resolve the encrypted servers' host names once encrypted DNS is set; the plain nameservers act as bootstrap servers", self.f.client()),
            );
        }
        if !plain.is_empty() {
            general.push(format!("dns-server = {}", plain.join(", ")));
        }
        if !enc.is_empty() {
            if !self.f.is_surge() {
                enc.retain(|u| {
                    ["https://", "h3://", "quic://", "tls://", "tcp://"]
                        .iter()
                        .any(|p| u.starts_with(p))
                });
            }
            general.push(format!("encrypted-dns-server = {}", enc.join(", ")));
        }
        if dns.respect_rules == Some(true) {
            if self.f.is_surge() {
                general.push("encrypted-dns-follow-outbound-mode = true".into());
            } else {
                self.d.info(
                    Kind::FieldDropped,
                    "dns",
                    Some("respect-rules"),
                    "Surfboard always sends DNS queries directly",
                );
            }
        }
        for (k, v) in [
            ("fallback", !dns.fallback.is_empty()),
            (
                "proxy-server-nameserver",
                !dns.proxy_server_nameserver.is_empty(),
            ),
            ("direct-nameserver", !dns.direct_nameserver.is_empty()),
        ] {
            if v {
                self.d.info(
                    Kind::FieldDropped,
                    "dns",
                    Some(k),
                    format!("{} queries all servers at once and has no separate {k} list; these servers are not used", self.f.client()),
                );
            }
        }
        if dns.listen.is_some() || dns.fake_ip_range.is_some() || dns.fake_ip_range6.is_some() {
            self.d.info(
                Kind::FieldDropped,
                "dns",
                Some("listen / fake-ip-range"),
                format!(
                    "{} runs its own DNS responder on a fixed fake-IP range (198.18.0.0/15)",
                    self.f.client()
                ),
            );
        }
        if let Some(m) = &dns.enhanced_mode
            && m != "fake-ip"
        {
            self.d.info(
                Kind::Approximated,
                "dns",
                Some("enhanced-mode"),
                format!("{} always answers with fake IPs in its VPN/enhanced mode; `{m}` cannot be chosen", self.f.client()),
            );
        }
        // fake-ip-filter -> always-real-ip
        let mut real = Vec::new();
        let mut dropped = Vec::new();
        for e in &dns.fake_ip_filter {
            if e.contains(':') && (e.starts_with("geosite:") || e.starts_with("rule-set:")) {
                dropped.push(e.clone());
            } else if let Some(x) = e.strip_prefix("+.") {
                real.push(x.to_string());
                real.push(format!("*.{x}"));
            } else if let Some(x) = e.strip_prefix('.') {
                real.push(format!("*.{x}"));
            } else {
                real.push(e.clone());
            }
        }
        if dns.fake_ip_filter_mode.as_deref() == Some("whitelist") {
            self.d.warn(
                Kind::FieldDropped,
                "dns",
                Some("fake-ip-filter-mode"),
                format!("{} has no whitelist mode; fake-ip-filter is used as the list of domains that get real IPs", self.f.client()),
            );
        }
        if !dropped.is_empty() {
            self.d.warn(
                Kind::FieldDropped,
                "dns",
                Some("fake-ip-filter"),
                format!(
                    "geosite/rule-set entries cannot be used in always-real-ip: {}",
                    dropped.join(", ")
                ),
            );
        }
        if !real.is_empty() {
            general.push(format!("always-real-ip = {}", real.join(", ")));
        }
        // nameserver-policy -> [Host] server:
        // servers Surfboard cannot use in [Host], with the patterns they served
        let mut non_doh: Vec<(String, Vec<String>)> = Vec::new();
        for (pat, servers) in &dns.nameserver_policy {
            let mut vals = Vec::new();
            for s in servers {
                if let Some((enc, v)) = self.dns_server(s, "nameserver-policy") {
                    if !self.f.is_surge() && enc && !v.starts_with("https://") {
                        match non_doh.iter_mut().find(|(x, _)| *x == v) {
                            Some(e) => e.1.push(pat.clone()),
                            None => non_doh.push((v, vec![pat.clone()])),
                        }
                        continue;
                    }
                    vals.push(v);
                }
            }
            if vals.is_empty() {
                continue;
            }
            if vals.len() > 1 && !self.f.is_surge() {
                vals.truncate(1);
                self.d.info(
                    Kind::Approximated,
                    "dns",
                    Some("nameserver-policy"),
                    format!(
                        "{pat}: Surfboard takes one server per [Host] entry; the first is used"
                    ),
                );
            }
            let value = format!("server:{}", vals.join(","));
            for key in pat.split(',').map(str::trim).filter(|k| !k.is_empty()) {
                match self.host_keys(key) {
                    Ok(keys) => {
                        for k in keys {
                            host.push(format!("{k} = {value}"));
                        }
                    }
                    Err(why) => self.d.warn(
                        Kind::FieldDropped,
                        "dns",
                        Some("nameserver-policy"),
                        format!("{key}: {why}"),
                    ),
                }
            }
        }
        for (server, pats) in non_doh {
            let shown: Vec<&str> = pats.iter().take(3).map(String::as_str).collect();
            let more = if pats.len() > 3 {
                format!(" and {} more", pats.len() - 3)
            } else {
                String::new()
            };
            self.d.warn(
                Kind::FieldDropped,
                "dns",
                Some("nameserver-policy"),
                format!(
                    "Surfboard [Host] only takes DoH (https://) servers; {server} was dropped from {} entr{} ({}{more}); those names use the next server listed, or the main DNS servers",
                    pats.len(),
                    if pats.len() == 1 { "y" } else { "ies" },
                    shown.join(", ")
                ),
            );
        }
        if dns.use_hosts == Some(false) || dns.use_system_hosts.is_some() || dns.prefer_h3.is_some()
        {
            self.d.info(
                Kind::FieldDropped,
                "dns",
                Some("use-hosts / use-system-hosts / prefer-h3"),
                format!("no {} profile equivalent", self.f.client()),
            );
        }
        if !dns.extra.is_empty() {
            let keys: Vec<&str> = dns.extra.iter().map(|(k, _)| k.as_str()).collect();
            self.d.info(
                Kind::FieldDropped,
                "dns",
                None,
                format!("not carried over: {}", keys.join(", ")),
            );
        }
    }

    /// `[Host]` keys for a mihomo domain pattern.
    fn host_keys(&mut self, key: &str) -> Result<Vec<String>, String> {
        if let Some(n) = key.strip_prefix("geosite:") {
            let n = n.trim_start_matches('!');
            return match geosite_list(n) {
                Some((SetRef::DomainSet { url, .. }, _)) => Ok(vec![format!("DOMAIN-SET:{url}")]),
                Some((SetRef::RuleSet { url, .. }, _)) => Ok(vec![format!("RULE-SET:{url}")]),
                _ => Err(format!(
                    "no {}-format list is known for geosite {n:?}",
                    self.f.client()
                )),
            };
        }
        if let Some(n) = key.strip_prefix("rule-set:") {
            let p = self
                .cfg
                .rule_providers
                .iter()
                .find(|p| p.name == n)
                .cloned();
            let r = match self.providers.get(n) {
                Some(r) => r.clone(),
                None => p.as_ref().and_then(|p| {
                    let mut sink = Diagnostics::default();
                    let mut tmp = Renderer::new(self.cfg, self.opts, &mut sink, self.f);
                    tmp.provider(p)
                }),
            };
            return match r {
                Some(SetRef::DomainSet { url, .. }) => Ok(vec![format!("DOMAIN-SET:{url}")]),
                Some(SetRef::RuleSet { url, .. }) => Ok(vec![format!("RULE-SET:{url}")]),
                _ => Err("only rule sets that map to a remote list can be used in [Host]".into()),
            };
        }
        if key.starts_with("geoip:") {
            return Err("IP-based keys cannot select a DNS server".into());
        }
        if let Some(x) = key.strip_prefix("+.") {
            return Ok(vec![x.to_string(), format!("*.{x}")]);
        }
        if let Some(x) = key.strip_prefix('.') {
            return Ok(vec![format!("*.{x}")]);
        }
        Ok(vec![key.to_string()])
    }

    fn hosts(&mut self, host: &mut Vec<String>) {
        for (name, addrs) in &self.cfg.hosts {
            let keys = match self.host_keys(name) {
                Ok(k) => k,
                Err(why) => {
                    self.d
                        .warn(Kind::FieldDropped, format!("hosts {name:?}"), None, why);
                    continue;
                }
            };
            let ips: Vec<&String> = addrs
                .iter()
                .filter(|a| a.parse::<std::net::IpAddr>().is_ok())
                .collect();
            let value = if !ips.is_empty() {
                ips.iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            } else if let Some(alias) = addrs.first() {
                alias.clone()
            } else {
                continue;
            };
            if !ips.is_empty() && ips.len() != addrs.len() {
                self.d.info(
                    Kind::FieldDropped,
                    format!("hosts {name:?}"),
                    None,
                    "a [Host] entry is either addresses or one alias; the non-address values were dropped",
                );
            }
            for k in keys {
                host.push(format!("{k} = {value}"));
            }
        }
    }

    // ------------------------------------------------------------ proxies

    fn tls_params(&mut self, p: &Proxy, t: &Tls, quic: bool, out: &mut Vec<String>) {
        let loc = proxy_loc(&p.name);
        if let Some(s) = &t.sni
            && !s.is_empty()
        {
            out.push(kv("sni", s));
        }
        if t.insecure == Some(true) {
            out.push("skip-cert-verify=true".into());
        }
        let is_vless = matches!(p.protocol, Protocol::Vless { .. });
        let is_tuic = matches!(p.protocol, Protocol::Tuic { .. });
        if !t.alpn.is_empty() && !(quic && t.alpn == ["h3"]) {
            if self.f.is_surge() || is_vless || is_tuic {
                out.push(kv("alpn", t.alpn.join(",")));
            } else {
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("alpn"),
                    "Surfboard sets ALPN only for VLESS and TUIC",
                );
            }
        }
        if let Some(fp) = &t.cert_fingerprint {
            let hex: String = fp
                .chars()
                .filter(|c| *c != ':' && !c.is_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                out.push(format!("server-cert-fingerprint-sha256={hex}"));
            } else {
                self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("fingerprint"),
                    "not a SHA-256 certificate fingerprint (64 hex digits); certificate pinning dropped",
                );
            }
        }
        if let Some(u) = &t.utls {
            if !self.f.is_surge() {
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("client-fingerprint"),
                    "Surfboard has no TLS fingerprint option",
                );
            } else if quic {
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("client-fingerprint"),
                    "QUIC-based protocols build their own ClientHello in Surge",
                );
            } else {
                let l = u.to_ascii_lowercase();
                let v = if ["chrome", "edge", "android", "360", "qq"]
                    .iter()
                    .any(|b| l.contains(b))
                {
                    "chromium-155"
                } else if l.contains("safari") || l.contains("ios") {
                    "apple-26"
                } else {
                    self.d.info(
                        Kind::Approximated,
                        &loc,
                        Some("client-fingerprint"),
                        format!("Surge does not imitate `{u}`; uses `auto` (Apple's TLS stack)"),
                    );
                    "auto"
                };
                out.push(format!("client-fingerprint={v}"));
                self.note(
                    "fp",
                    "`client-fingerprint` and `ech-config` need Surge iOS 6.1+ / Mac 6.13+",
                );
            }
        }
        if let Some(e) = &t.ech
            && e.enable
        {
            match (&e.config, self.f.is_surge()) {
                (Some(c), true) => {
                    out.push(kv("ech-config", c));
                    self.note(
                        "fp",
                        "`client-fingerprint` and `ech-config` need Surge iOS 6.1+ / Mac 6.13+",
                    );
                }
                (None, true) => self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("ech-opts"),
                    "Surge does not look up ECH configs in DNS; set `ech-opts.config` to keep ECH. The node connects without ECH",
                ),
                (_, false) => self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("ech-opts"),
                    "Surfboard has no ECH; the node connects without it",
                ),
            }
        }
        if t.client_cert.is_some() || t.client_key.is_some() {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("certificate"),
                format!("{} needs the client certificate as a PKCS#12 keystore item; add it in the app (servers that require it will refuse the connection until then)", self.f.client()),
            );
        }
    }

    fn ws_params(
        &mut self,
        p: &Proxy,
        t: &Transport,
        out: &mut Vec<String>,
        vless: bool,
    ) -> Result<(), String> {
        let loc = proxy_loc(&p.name);
        let (path, host, headers, upgrade) = match t {
            Transport::Ws {
                path,
                host,
                headers,
                max_early_data,
                early_data_header,
            } => {
                if max_early_data.is_some() || early_data_header.is_some() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("ws-opts.max-early-data"),
                        format!("{} does not send WebSocket early data; servers accept the plain handshake", self.f.client()),
                    );
                }
                (path, host, headers, false)
            }
            Transport::HttpUpgrade {
                path,
                host,
                headers,
            } => (path, host, headers, true),
            _ => unreachable!(),
        };
        if upgrade && !self.f.is_surge() && !vless {
            return Err("Surfboard supports HTTPUpgrade only for VLESS".into());
        }
        out.push("ws=true".into());
        if upgrade {
            out.push("ws-http-upgrade=true".into());
        }
        if upgrade && self.f.is_surge() {
            self.note(
                "httpupgrade",
                "`ws-http-upgrade` (HTTPUpgrade transport) needs Surge iOS 6.0+ / Mac 6.12+",
            );
        }
        // Xray's early-data hint in the path is not part of the real path
        let mut path = path.clone();
        if let Some((base, q)) = path.split_once('?') {
            let kept: Vec<&str> = q.split('&').filter(|x| !x.starts_with("ed=")).collect();
            if kept.len() != q.split('&').count() {
                path = if kept.is_empty() {
                    base.to_string()
                } else {
                    format!("{base}?{}", kept.join("&"))
                };
            }
        }
        if path != "/" {
            out.push(kv("ws-path", &path));
        }
        let mut hs: Vec<String> = Vec::new();
        if let Some(h) = host {
            hs.push(format!("Host:{h}"));
        }
        for (k, v) in headers {
            hs.push(format!("{k}:{v}"));
        }
        if !hs.is_empty() {
            out.push(kv("ws-headers", hs.join("|")));
        }
        Ok(())
    }

    fn dial_params(&mut self, p: &Proxy, out: &mut Vec<String>, wireguard: bool) {
        let loc = proxy_loc(&p.name);
        let dl = &p.dial;
        let surge = self.f.is_surge();
        if let Some(i) = &dl.interface {
            if surge && !wireguard {
                out.push(kv("interface", i));
            } else {
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("interface-name"),
                    format!(
                        "{} cannot bind this policy to an interface",
                        self.f.client()
                    ),
                );
            }
        }
        if dl.tfo == Some(true) {
            if surge {
                out.push("tfo=true".into());
            } else {
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("tfo"),
                    "Surfboard has no TCP Fast Open option",
                );
            }
        }
        if let Some(v) = &dl.ip_version {
            let m = match v.as_str() {
                "dual" => Some("dual"),
                "ipv4" => Some("v4-only"),
                "ipv6" => Some("v6-only"),
                "ipv4-prefer" => Some("prefer-v4"),
                "ipv6-prefer" => Some("prefer-v6"),
                _ => None,
            };
            match (m, surge) {
                (Some(m), true) => {
                    if m != "dual" {
                        out.push(format!("ip-version={m}"))
                    }
                }
                _ => self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("ip-version"),
                    format!("`{v}` has no {} equivalent", self.f.client()),
                ),
            }
        }
        if dl.routing_mark.is_some() || dl.mptcp.is_some() {
            self.d.info(
                Kind::FieldDropped,
                &loc,
                Some("routing-mark / mptcp"),
                format!("no {} equivalent", self.f.client()),
            );
        }
    }

    fn udp_relay(&mut self, p: &Proxy, out: &mut Vec<String>, needs_flag: bool) {
        if needs_flag {
            if p.udp == Some(true) {
                out.push("udp-relay=true".into());
            }
        } else if p.udp == Some(false) {
            self.d.info(
                Kind::Approximated,
                proxy_loc(&p.name),
                Some("udp"),
                format!("{} always relays UDP for this protocol", self.f.client()),
            );
        }
    }

    fn drop_node(&mut self, p: &Proxy, why: impl Into<String>) -> Option<ProxyOut> {
        self.d.error(
            Kind::Unsupported,
            proxy_loc(&p.name),
            None,
            format!("node dropped: {}", why.into()),
        );
        None
    }

    fn proxy(&mut self, p: &Proxy) -> Option<ProxyOut> {
        let loc = proxy_loc(&p.name);
        let surge = self.f.is_surge();
        let client = self.f.client();
        let mut a: Vec<String> = Vec::new();
        let host_port = |a: &mut Vec<String>| {
            a.push(quote(&p.server));
            a.push(p.port.to_string());
        };
        let tls_on = p.tls.as_ref().is_some_and(|t| t.enabled);
        let reality = p.tls.as_ref().and_then(|t| t.reality.clone());
        let mut hopping = false;
        // transports: only ws/httpupgrade (and VLESS gRPC/XHTTP) exist
        let transport_name = p.transport.as_ref().map(|t| t.name());
        let is_vless = matches!(p.protocol, Protocol::Vless { .. });
        if let Some(tn) = transport_name
            && !matches!(tn, "ws" | "httpupgrade")
            && !(is_vless && matches!(tn, "grpc" | "xhttp"))
        {
            return self.drop_node(
                p,
                format!(
                    "{client} has no `{tn}` transport for {} (only WebSocket/HTTPUpgrade{})",
                    p.protocol.clash_type(),
                    if is_vless { ", gRPC and XHTTP" } else { "" }
                ),
            );
        }
        if reality.is_some() && !is_vless {
            return self.drop_node(p, format!("{client} supports REALITY only for VLESS"));
        }
        match &p.protocol {
            Protocol::Shadowsocks {
                cipher,
                password,
                plugin,
                udp_over_tcp,
                ..
            } => {
                let c = cipher.to_ascii_lowercase();
                let aead = [
                    "aes-128-gcm",
                    "aes-192-gcm",
                    "aes-256-gcm",
                    "chacha20-ietf-poly1305",
                    "xchacha20-ietf-poly1305",
                    "2022-blake3-aes-128-gcm",
                    "2022-blake3-aes-256-gcm",
                    "none",
                ];
                let stream = [
                    "rc4",
                    "rc4-md5",
                    "aes-128-cfb",
                    "aes-192-cfb",
                    "aes-256-cfb",
                    "aes-128-ctr",
                    "aes-192-ctr",
                    "aes-256-ctr",
                    "salsa20",
                    "chacha20",
                    "chacha20-ietf",
                ];
                let c = if c == "plain" || c == "dummy" {
                    "none".to_string()
                } else {
                    c
                };
                if !aead.contains(&c.as_str()) && !(surge && stream.contains(&c.as_str())) {
                    return self.drop_node(
                        p,
                        format!("{client} does not support the Shadowsocks cipher `{cipher}`"),
                    );
                }
                a.push("ss".into());
                host_port(&mut a);
                a.push(kv("encrypt-method", &c));
                a.push(kv("password", password));
                self.udp_relay(p, &mut a, true);
                if udp_over_tcp == &Some(true) {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("udp-over-tcp"),
                        format!("{client} has no UDP-over-TCP for Shadowsocks; UDP goes over UDP"),
                    );
                }
                match plugin {
                    None => {}
                    Some(SsPlugin::Obfs { mode, host }) => {
                        if mode != "http" && mode != "tls" {
                            return self.drop_node(p, format!("unknown simple-obfs mode `{mode}`"));
                        }
                        a.push(format!("obfs={mode}"));
                        if let Some(h) = host {
                            a.push(kv("obfs-host", h));
                        }
                    }
                    Some(SsPlugin::ShadowTls {
                        host,
                        password,
                        version,
                    }) => {
                        if !surge {
                            return self.drop_node(p, "Surfboard has no Shadow TLS");
                        }
                        if !(2..=3).contains(version) {
                            return self.drop_node(
                                p,
                                format!("Surge supports Shadow TLS v2 and v3, not v{version}"),
                            );
                        }
                        let Some(pw) = password else {
                            return self.drop_node(p, "Shadow TLS without a password");
                        };
                        a.push(kv("shadow-tls-password", pw));
                        a.push(kv("shadow-tls-sni", host));
                        a.push(format!("shadow-tls-version={version}"));
                    }
                    Some(SsPlugin::V2ray { .. }) => {
                        return self.drop_node(p, format!("{client} has no v2ray-plugin"));
                    }
                    Some(SsPlugin::Other { name, .. }) => {
                        return self
                            .drop_node(p, format!("{client} has no Shadowsocks plugin `{name}`"));
                    }
                }
            }
            Protocol::ShadowsocksR { .. } => {
                return self.drop_node(p, format!("{client} has no ShadowsocksR"));
            }
            Protocol::Vmess {
                uuid,
                alter_id,
                security,
                global_padding,
                authenticated_length,
                packet_encoding,
            } => {
                if !crate::input::is_uuid(uuid) {
                    return self
                        .drop_node(p, format!("{client} needs a UUID as the VMess user ID"));
                }
                a.push("vmess".into());
                host_port(&mut a);
                a.push(kv("username", uuid));
                match security.to_ascii_lowercase().as_str() {
                    "chacha20-poly1305" | "chacha20-ietf-poly1305" => {
                        a.push("encrypt-method=chacha20-ietf-poly1305".into())
                    }
                    "aes-128-gcm" | "auto" | "" => {}
                    other => self.d.info(
                        Kind::Approximated,
                        &loc,
                        Some("cipher"),
                        format!("{client} has no VMess `{other}` security; aes-128-gcm is used (the server accepts any client choice)"),
                    ),
                }
                if *alter_id == 0 {
                    if surge {
                        a.push("vmess-aead=true".into());
                    }
                } else {
                    if !surge {
                        a.push("vmess-aead=false".into());
                    }
                    self.d.warn(
                        Kind::Approximated,
                        &loc,
                        Some("alterId"),
                        format!("{client} has no alterId; the legacy (non-AEAD) header is used, which servers that require alterId {alter_id} may refuse"),
                    );
                }
                if global_padding.is_some()
                    || authenticated_length.is_some()
                    || packet_encoding.is_some()
                {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("global-padding / authenticated-length / packet-encoding"),
                        format!("no {client} equivalent"),
                    );
                }
                if tls_on {
                    a.push("tls=true".into());
                }
                if let Some(t) = &p.transport
                    && let Err(e) = self.ws_params(p, t, &mut a, false)
                {
                    return self.drop_node(p, e);
                }
                if tls_on {
                    let t = p.tls.clone().unwrap();
                    self.tls_params(p, &t, false, &mut a);
                }
                self.udp_relay(p, &mut a, !surge);
            }
            Protocol::Vless {
                uuid,
                flow,
                packet_encoding,
                encryption,
            } => {
                a.push("vless".into());
                host_port(&mut a);
                a.push(kv("username", uuid));
                if let Some(fl) = flow
                    && !fl.is_empty()
                {
                    if fl != "xtls-rprx-vision" && fl != "xtls-rprx-vision-udp443" {
                        return self.drop_node(p, format!("{client} has no VLESS flow `{fl}`"));
                    }
                    a.push(format!("flow={fl}"));
                }
                if let Some(e) = encryption {
                    a.push(kv("encryption", e));
                }
                if let Some(pe) = packet_encoding
                    && pe != "xudp"
                {
                    self.d.info(
                        Kind::Approximated,
                        &loc,
                        Some("packet-encoding"),
                        format!("{client} always sends VLESS UDP as XUDP"),
                    );
                }
                if let Some(r) = &reality {
                    a.push(kv("reality-public-key", &r.public_key));
                    if !r.short_id.is_empty() {
                        a.push(kv("reality-short-id", &r.short_id));
                    }
                } else if tls_on {
                    a.push("tls=true".into());
                }
                match &p.transport {
                    None => {}
                    Some(t @ (Transport::Ws { .. } | Transport::HttpUpgrade { .. })) => {
                        if let Err(e) = self.ws_params(p, t, &mut a, true) {
                            return self.drop_node(p, e);
                        }
                    }
                    Some(Transport::Grpc { service_name }) => {
                        if !tls_on {
                            return self.drop_node(
                                p,
                                format!("{client} runs VLESS gRPC only over TLS or REALITY"),
                            );
                        }
                        a.push("grpc=true".into());
                        if !service_name.is_empty() {
                            a.push(kv("grpc-service-name", service_name));
                        }
                    }
                    Some(Transport::Xhttp {
                        path, host, mode, ..
                    }) => {
                        a.push("xhttp=true".into());
                        if path != "/" {
                            a.push(kv("xhttp-path", path));
                        }
                        if let Some(h) = host {
                            a.push(kv("xhttp-host", h));
                        }
                        if let Some(m) = mode {
                            a.push(kv("xhttp-mode", m));
                        }
                        self.d.info(
                            Kind::FieldDropped,
                            &loc,
                            Some("xhttp-opts"),
                            "only path, host and mode were carried over; other XHTTP options (headers, padding, download-settings) are not",
                        );
                    }
                    Some(_) => unreachable!(),
                }
                if tls_on {
                    let t = p.tls.clone().unwrap();
                    self.tls_params(p, &t, false, &mut a);
                }
                if p.udp == Some(false) && !surge {
                    a.push("udp-relay=false".into());
                }
                if surge {
                    self.note(
                        "vless",
                        "VLESS needs Surge iOS 6.0+ / Mac 6.12+; older versions reject the profile",
                    );
                }
            }
            Protocol::Trojan { password } => {
                a.push("trojan".into());
                host_port(&mut a);
                a.push(kv("password", password));
                if let Some(t) = &p.transport
                    && let Err(e) = self.ws_params(p, t, &mut a, false)
                {
                    return self.drop_node(p, e);
                }
                if let Some(t) = p.tls.clone() {
                    self.tls_params(p, &t, false, &mut a);
                }
                self.udp_relay(p, &mut a, !surge);
            }
            Protocol::Hysteria { .. } => {
                return self.drop_node(p, format!("{client} has no Hysteria v1 (Hysteria 2 only)"));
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
                a.push("hysteria2".into());
                host_port(&mut a);
                a.push(kv("password", password));
                if let Some(dn) = down.as_deref().and_then(mbps) {
                    a.push(format!("download-bandwidth={dn}"));
                }
                if up.is_some() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("up"),
                        format!("{client} advertises only the download bandwidth"),
                    );
                }
                if let Some(ps) = ports {
                    let list: Vec<&str> = ps
                        .split([',', '/'])
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .collect();
                    a.push(format!("port-hopping=\"{}\"", list.join(";")));
                    hopping = true;
                    if let Some(i) = hop_interval {
                        a.push(format!("port-hopping-interval={i}"));
                    }
                }
                match obfs.as_deref() {
                    None | Some("") => {}
                    Some("salamander") => a.push(kv(
                        "salamander-password",
                        obfs_password.clone().unwrap_or_default(),
                    )),
                    Some("gecko") => a.push(kv(
                        "gecko-password",
                        obfs_password.clone().unwrap_or_default(),
                    )),
                    Some(o) => {
                        return self.drop_node(p, format!("{client} has no Hysteria 2 obfs `{o}`"));
                    }
                }
                if let Some(t) = p.tls.clone() {
                    self.tls_params(p, &t, true, &mut a);
                }
                self.udp_relay(p, &mut a, false);
            }
            Protocol::Tuic {
                uuid,
                password,
                token,
                congestion_control,
                udp_relay_mode,
                zero_rtt,
                heartbeat,
            } => {
                if let Some(tk) = token {
                    if !surge {
                        return self.drop_node(
                            p,
                            "Surfboard supports TUIC v5 only (this is a v4 token node)",
                        );
                    }
                    a.push("tuic".into());
                    host_port(&mut a);
                    a.push(kv("token", tk));
                } else {
                    a.push("tuic-v5".into());
                    host_port(&mut a);
                    a.push(kv("uuid", uuid.clone().unwrap_or_default()));
                    a.push(kv("password", password.clone().unwrap_or_default()));
                }
                if let Some(t) = p.tls.clone() {
                    self.tls_params(p, &t, true, &mut a);
                }
                if congestion_control.is_some()
                    || udp_relay_mode.is_some()
                    || zero_rtt.is_some()
                    || heartbeat.is_some()
                {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("congestion-controller / udp-relay-mode / reduce-rtt / heartbeat"),
                        format!("{client} chooses these itself"),
                    );
                }
                self.udp_relay(p, &mut a, false);
            }
            Protocol::AnyTls {
                password,
                idle_session_check_interval,
                idle_session_timeout,
                min_idle_session,
            } => {
                a.push("anytls".into());
                host_port(&mut a);
                a.push(kv("password", password));
                if let Some(t) = p.tls.clone() {
                    self.tls_params(p, &t, false, &mut a);
                }
                if idle_session_check_interval.is_some()
                    || idle_session_timeout.is_some()
                    || min_idle_session.is_some()
                {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("idle-session-*"),
                        format!("{client} manages AnyTLS session reuse itself"),
                    );
                }
                self.udp_relay(p, &mut a, false);
            }
            Protocol::WireGuard(wg) => {
                let sec = self.wireguard(p, wg)?;
                a.push("wireguard".into());
                a.push(kv("section-name", &sec));
            }
            Protocol::Ssh {
                user,
                password,
                private_key,
                private_key_passphrase,
                host_key,
                host_key_algorithms,
            } => {
                if !surge {
                    return self.drop_node(p, "Surfboard has no SSH proxy");
                }
                a.push("ssh".into());
                host_port(&mut a);
                a.push(kv("username", user));
                if let Some(pw) = password {
                    a.push(kv("password", pw));
                } else if let Some(k) = private_key {
                    if private_key_passphrase.is_some() {
                        return self.drop_node(p, "Surge keystore cannot hold a passphrase-protected SSH key; remove the passphrase and convert again");
                    }
                    if !k.contains("PRIVATE KEY") {
                        return self.drop_node(p, "the private key is a file path; Surge needs the key itself in its keystore (put the key text in `private-key`)");
                    }
                    use base64::Engine;
                    let id = format!("ssh-key-{}", self.keystore.len() + 1);
                    let b = base64::engine::general_purpose::STANDARD.encode(k.as_bytes());
                    self.keystore
                        .push(format!("{id} = type=openssh-private-key, base64={b}"));
                    a.push(format!("private-key={id}"));
                } else {
                    return self.drop_node(p, "SSH needs a password or a private key");
                }
                if !host_key.is_empty() {
                    a.push(kv("server-fingerprint", host_key.join(",")));
                }
                if !host_key_algorithms.is_empty() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("host-key-algorithms"),
                        "Surge negotiates SSH algorithms itself",
                    );
                }
            }
            Protocol::Socks5 { user, password } => {
                a.push(if tls_on { "socks5-tls" } else { "socks5" }.into());
                host_port(&mut a);
                self.credentials(user, password, &mut a);
                if tls_on {
                    let t = p.tls.clone().unwrap();
                    self.tls_params(p, &t, false, &mut a);
                }
                self.udp_relay(p, &mut a, true);
            }
            Protocol::Http {
                user,
                password,
                headers,
            } => {
                a.push(if tls_on { "https" } else { "http" }.into());
                host_port(&mut a);
                self.credentials(user, password, &mut a);
                if !headers.is_empty() {
                    if surge {
                        let h: Vec<String> =
                            headers.iter().map(|(k, v)| format!("{k}:{v}")).collect();
                        a.push(kv("headers", h.join(";")));
                    } else {
                        self.d.warn(
                            Kind::FieldDropped,
                            &loc,
                            Some("headers"),
                            "Surfboard sends custom headers only for h2-connect proxies",
                        );
                    }
                }
                if tls_on {
                    let t = p.tls.clone().unwrap();
                    self.tls_params(p, &t, false, &mut a);
                }
                if p.udp == Some(true) {
                    self.d.info(
                        Kind::Approximated,
                        &loc,
                        Some("udp"),
                        "HTTP proxies cannot relay UDP",
                    );
                }
            }
            Protocol::Snell {
                psk,
                version,
                obfs_mode,
                obfs_host,
            } => {
                let v = version.unwrap_or(1);
                if !(1..=6).contains(&v) {
                    return self.drop_node(p, format!("Snell version {v} is not supported"));
                }
                a.push("snell".into());
                host_port(&mut a);
                a.push(kv("psk", psk));
                a.push(format!("version={v}"));
                if let Some(m) = obfs_mode
                    && !m.is_empty()
                    && m != "none"
                {
                    let ok = match v {
                        1..=3 => m == "http" || m == "tls",
                        4 | 5 => m == "http",
                        _ => false,
                    };
                    if !ok {
                        return self
                            .drop_node(p, format!("Snell v{v} does not support obfs `{m}`"));
                    }
                    a.push(format!("obfs={m}"));
                    if let Some(h) = obfs_host {
                        a.push(kv("obfs-host", h));
                    }
                }
                if !surge && v >= 3 {
                    self.udp_relay(p, &mut a, true);
                }
            }
            Protocol::Mieru { .. } => {
                return self.drop_node(p, format!("{client} has no mieru"));
            }
            Protocol::Direct => {
                a.push("direct".into());
            }
            Protocol::Other { kind } => {
                return self.drop_node(p, format!("{client} has no `{kind}` proxy type"));
            }
        }
        let wireguard = matches!(p.protocol, Protocol::WireGuard(_));
        if matches!(p.protocol, Protocol::Direct) && !self.f.is_surge() {
            if p.dial.interface.is_some() {
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("interface-name"),
                    "Surfboard direct aliases cannot bind an interface",
                );
            }
        } else {
            self.dial_params(p, &mut a, wireguard);
        }
        // a WireGuard node's `dns` is read into its [WireGuard] section
        let extra: Vec<&(String, crate::value::Value)> = p
            .extra
            .iter()
            .filter(|(k, _)| !(wireguard && k == "dns"))
            .collect();
        if !extra.is_empty() {
            let keys: Vec<&str> = extra.iter().map(|(k, _)| k.as_str()).collect();
            let smux = extra.iter().any(|(k, v)| {
                k == "smux" && v.get("enabled").and_then(|x| x.as_bool()) == Some(true)
            });
            let msg = format!(
                "options with no {client} equivalent were not carried over: {}",
                keys.join(", ")
            );
            if smux {
                self.d.warn(Kind::FieldDropped, &loc, None, msg);
            } else {
                self.d.info(Kind::FieldDropped, &loc, None, msg);
            }
        }
        Some(ProxyOut {
            name: p.name.clone(),
            body: a.join(", "),
            detour: p.dial.detour.clone(),
            hopping,
        })
    }

    fn credentials(&mut self, user: &Option<String>, pass: &Option<String>, a: &mut Vec<String>) {
        if user.is_none() && pass.is_none() {
            return;
        }
        let u = user.clone().unwrap_or_default();
        let pw = pass.clone().unwrap_or_default();
        if self.f.is_surge() {
            // named form: a positional value containing `=` would be read as a parameter
            a.push(kv("username", &u));
            a.push(kv("password", &pw));
        } else {
            let pos = |s: &str| {
                if s.contains('=') {
                    let mut q = String::from("\"");
                    for c in s.chars() {
                        if c == '"' || c == '\\' {
                            q.push('\\');
                        }
                        q.push(c);
                    }
                    q.push('"');
                    q
                } else {
                    quote(s)
                }
            };
            a.push(pos(&u));
            a.push(pos(&pw));
        }
    }

    fn wireguard(&mut self, p: &Proxy, wg: &WireGuard) -> Option<String> {
        let loc = proxy_loc(&p.name);
        let strip = |s: &str| s.split('/').next().unwrap_or(s).trim().to_string();
        let ip4 = wg.ip.as_deref().map(strip);
        let ip6 = wg.ipv6.as_deref().map(strip);
        if ip4.is_none() && ip6.is_none() {
            self.drop_node(p, "WireGuard needs a local tunnel address (`ip`)");
            return None;
        }
        if ip4.is_none() && !self.f.is_surge() {
            self.drop_node(p, "Surfboard WireGuard needs an IPv4 tunnel address");
            return None;
        }
        let sec = format!("wg-{}", self.wg_sections.len() + 1);
        let mut s = format!("[WireGuard {sec}]\n");
        s.push_str(&format!("private-key = {}\n", wg.private_key));
        if let Some(a) = &ip4 {
            s.push_str(&format!("self-ip = {a}\n"));
        }
        if let Some(a) = &ip6 {
            s.push_str(&format!("self-ip-v6 = {a}\n"));
        }
        // DNS inside the tunnel: mihomo `dns` (kept in extra) or a public resolver
        let mut dns: Vec<String> = p
            .extra
            .iter()
            .find(|(k, _)| k == "dns")
            .map(|(_, v)| v.as_str_list())
            .unwrap_or_default()
            .into_iter()
            .filter(|x| x.parse::<std::net::IpAddr>().is_ok())
            .collect();
        let default_route = wg.allowed_ips.is_empty()
            || wg
                .allowed_ips
                .iter()
                .any(|x| x == "0.0.0.0/0" || x == "::/0");
        if dns.is_empty() && default_route {
            dns.push("1.1.1.1".into());
            if ip6.is_some() {
                dns.push("2606:4700:4700::1111".into());
            }
            self.d.warn(
                Kind::Approximated,
                &loc,
                Some("dns"),
                format!("{} resolves names inside a WireGuard tunnel only with a tunnel DNS server; added {} (set `dns` on the node to choose another)", self.f.client(), dns.join(", ")),
            );
        }
        if !dns.is_empty() {
            s.push_str(&format!("dns-server = {}\n", dns.join(", ")));
        }
        if let Some(m) = wg.mtu {
            s.push_str(&format!("mtu = {m}\n"));
        }
        let endpoint = if p.server.contains(':') {
            format!("[{}]:{}", p.server, p.port)
        } else {
            format!("{}:{}", p.server, p.port)
        };
        let ips = if wg.allowed_ips.is_empty() {
            "0.0.0.0/0, ::/0".to_string()
        } else {
            wg.allowed_ips.join(", ")
        };
        let mut peer = vec![
            format!("public-key = {}", wg.public_key),
            format!("allowed-ips = \"{ips}\""),
            format!("endpoint = {endpoint}"),
        ];
        if let Some(k) = &wg.pre_shared_key {
            peer.push(format!("preshared-key = {k}"));
        }
        if let Some(k) = wg.keepalive {
            peer.push(format!("keepalive = {k}"));
        }
        if let Some(r) = &wg.reserved {
            if self.f.is_surge() && r.len() == 3 {
                peer.push(format!("client-id = {}/{}/{}", r[0], r[1], r[2]));
            } else {
                self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("reserved"),
                    format!("{} cannot set these reserved bytes", self.f.client()),
                );
            }
        }
        s.push_str(&format!("peer = ({})\n", peer.join(", ")));
        for (i, extra) in wg.extra_peers.iter().enumerate() {
            let g = |k: &str| extra.get(k).and_then(|v| v.as_string());
            match (
                g("public-key"),
                g("server"),
                extra.get("port").and_then(|v| v.as_u64()),
            ) {
                (Some(pk), Some(srv), Some(port)) => {
                    let ips = extra
                        .get("allowed-ips")
                        .map(|v| v.as_str_list())
                        .unwrap_or_default();
                    let ep = if srv.contains(':') {
                        format!("[{srv}]:{port}")
                    } else {
                        format!("{srv}:{port}")
                    };
                    let mut pr = vec![
                        format!("public-key = {pk}"),
                        format!("allowed-ips = \"{}\"", ips.join(", ")),
                        format!("endpoint = {ep}"),
                    ];
                    if let Some(k) = g("pre-shared-key") {
                        pr.push(format!("preshared-key = {k}"));
                    }
                    s.push_str(&format!("peer = ({})\n", pr.join(", ")));
                }
                _ => self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("peers"),
                    format!("peer #{} lacks public-key/server/port; dropped", i + 2),
                ),
            }
        }
        self.wg_sections.push(s);
        Some(sec)
    }

    // ------------------------------------------------------------- groups

    fn check_relay(&mut self, g: &Group) -> bool {
        for m in &g.members {
            if !self.ok_proxies.contains(m) {
                self.d.error(
                    Kind::Unsupported,
                    group_loc(&g.name),
                    Some("proxies"),
                    format!("relay member {m:?} is not a usable node ({} chains nodes with `underlying-proxy`, which needs plain nodes); group dropped", self.f.client()),
                );
                return false;
            }
        }
        if g.members.is_empty() {
            self.d.error(
                Kind::Invalid,
                group_loc(&g.name),
                None,
                "relay group without members; dropped",
            );
            return false;
        }
        true
    }

    /// A relay A -> B -> C becomes copies of the nodes chained with
    /// `underlying-proxy` and a selector holding the last copy.
    fn relay(&mut self, g: &Group) -> (Vec<(String, String)>, String) {
        let mut lines = Vec::new();
        let mut prev: Option<String> = None;
        let gname = self.names[&g.name].clone();
        for (i, m) in g.members.iter().enumerate() {
            let src = self.proxies.iter().find(|o| &o.name == m).unwrap();
            if src.hopping && prev.is_some() {
                self.d.warn(
                    Kind::Approximated,
                    group_loc(&g.name),
                    None,
                    format!("{m:?} uses port hopping, which cannot be chained; its hop is direct"),
                );
            }
            let mut name = sanitize_name(&format!("{gname} {}·{}", i + 1, self.names[m]));
            while self.used_names.contains(&name) {
                name.push('_');
            }
            self.used_names.insert(name.clone());
            let mut body = src.body.clone();
            if let Some(p) = &prev
                && !src.hopping
            {
                body.push_str(&format!(", {}", kv("underlying-proxy", p)));
            }
            lines.push((name.clone(), body));
            prev = Some(name);
        }
        self.d.info(
            Kind::Approximated,
            group_loc(&g.name),
            Some("type"),
            format!("{} has no relay group; the chain is built from copies of the nodes linked with `underlying-proxy`, behind a select group", self.f.client()),
        );
        (lines, format!("{gname} = select, {}", prev.unwrap()))
    }

    fn group(&mut self, g: &Group) -> String {
        let loc = group_loc(&g.name);
        let client = self.f.client();
        let surge = self.f.is_surge();
        if !g.use_providers.is_empty() || g.include_all_providers {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("use"),
                format!(
                    "{client} cannot read Clash proxy providers; their nodes are not in the group"
                ),
            );
        }
        // members: expand include-all and filters offline (the [Proxy]
        // section is static, so this matches mihomo exactly)
        let mut members: Vec<String> = g.members.clone();
        if g.include_all || g.include_all_proxies {
            for p in &self.cfg.proxies {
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
        let cfg = self.cfg;
        members.retain(|m| {
            let Some(p) = cfg.proxies.iter().find(|p| &p.name == m) else {
                return true;
            };
            (filt.is_empty() || filt.iter().any(|r| r.is_match(&p.name)))
                && !excl.iter().any(|r| r.is_match(&p.name))
                && !excl_types.iter().any(|t| t == p.protocol.clash_type())
        });
        let mut out: Vec<String> = Vec::new();
        let mut missing: Vec<String> = Vec::new();
        for m in &members {
            let up = m.to_ascii_uppercase();
            if up == "PASS" || up == "COMPATIBLE" {
                self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("proxies"),
                    format!("member {m} removed: {client} has no such policy"),
                );
                continue;
            }
            match self.policy(m) {
                Some(n) => {
                    if !out.contains(&n) {
                        out.push(n)
                    }
                }
                None => missing.push(m.clone()),
            }
        }
        if !missing.is_empty() {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("proxies"),
                format!(
                    "members that do not exist or were dropped: {}",
                    missing.join(", ")
                ),
            );
        }
        if out.is_empty() {
            self.d.warn(
                Kind::Approximated,
                &loc,
                None,
                format!("group has no usable members; DIRECT added so {client} loads it"),
            );
            out.push("DIRECT".into());
        }
        let mut params: Vec<String> = Vec::new();
        let test_params = |params: &mut Vec<String>, d: &mut Diagnostics, tol: bool| {
            if let Some(i) = g.interval {
                params.push(format!("interval={i}"));
            }
            if tol && let Some(t) = g.tolerance {
                params.push(format!("tolerance={t}"));
            }
            if let Some(t) = g.timeout {
                // mihomo: test timeout in ms; Surge: latency limit in s
                let s = t.div_ceil(1000).max(1);
                params.push(format!("timeout={s}"));
                if t % 1000 != 0 {
                    d.info(
                        Kind::Approximated,
                        group_loc(&g.name),
                        Some("timeout"),
                        format!("{t} ms rounded up to {s} s"),
                    );
                }
            }
        };
        let kind = match &g.kind {
            GroupKind::Select => "select".to_string(),
            GroupKind::UrlTest => {
                test_params(&mut params, self.d, true);
                "url-test".into()
            }
            GroupKind::Fallback => {
                test_params(&mut params, self.d, false);
                "fallback".into()
            }
            GroupKind::LoadBalance { strategy } => {
                if surge {
                    test_params(&mut params, self.d, false);
                }
                match strategy.as_deref() {
                    Some("consistent-hashing") => params.push("persistent=true".into()),
                    Some("sticky-sessions") => {
                        params.push("persistent=true".into());
                        self.d.info(
                            Kind::Approximated,
                            &loc,
                            Some("strategy"),
                            format!("{client} keeps one node per destination host (`persistent`), not per source and destination"),
                        );
                    }
                    Some("round-robin") => self.d.info(
                        Kind::Approximated,
                        &loc,
                        Some("strategy"),
                        format!("{client} picks a random available node per request instead of round-robin"),
                    ),
                    _ => {}
                }
                "load-balance".into()
            }
            GroupKind::Relay => unreachable!(),
            GroupKind::Other(t) if t.eq_ignore_ascii_case("smart") => {
                if !surge {
                    test_params(&mut params, self.d, true);
                }
                "smart".into()
            }
            GroupKind::Other(t) => {
                self.d.warn(
                    Kind::Approximated,
                    &loc,
                    Some("type"),
                    format!("unknown group type `{t}`; converted to select"),
                );
                "select".into()
            }
        };
        if !surge
            && matches!(g.kind, GroupKind::UrlTest | GroupKind::Fallback)
            && let Some(u) = &g.url
        {
            if u.starts_with("http://") {
                params.push(kv("url", u));
            } else if let Some(r) = u.strip_prefix("https://") {
                params.push(kv("url", format!("http://{r}")));
            }
        }
        if g.lazy == Some(false) {
            self.d.info(
                Kind::FieldDropped,
                &loc,
                Some("lazy"),
                format!("{client} always tests lazily (when the group is used)"),
            );
        }
        if g.hidden == Some(true) {
            params.push("hidden=true".into());
        }
        if let Some(i) = &g.icon {
            if surge {
                params.push(kv("icon-url", i));
            } else {
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("icon"),
                    "Surfboard ignores group icons",
                );
            }
        }
        if !g.extra.is_empty() {
            let keys: Vec<&str> = g.extra.iter().map(|(k, _)| k.as_str()).collect();
            self.d.info(
                Kind::FieldDropped,
                &loc,
                None,
                format!("options with no {client} equivalent: {}", keys.join(", ")),
            );
        }
        let mut parts = vec![kind];
        parts.extend(out);
        parts.extend(params);
        format!("{} = {}", self.names[&g.name], parts.join(", "))
    }

    // ------------------------------------------------------ rule providers

    fn provider(&mut self, p: &RuleProvider) -> Option<SetRef> {
        let loc = format!("rule-provider {:?}", p.name);
        let client = self.f.client();
        if p.proxy.is_some() {
            self.d.info(
                Kind::FieldDropped,
                &loc,
                Some("proxy"),
                format!(
                    "{client} downloads rule sets by its own rules; no per-list download policy"
                ),
            );
        }
        // 1) a payload is known: inline it
        if !p.payload.is_empty() {
            let lines = self.payload_lines(p, &loc);
            if lines.is_empty() {
                self.d.error(
                    Kind::Unsupported,
                    &loc,
                    None,
                    "no entries could be converted; dropped with the rules that use it",
                );
                return None;
            }
            let mut section = sanitize_name(&p.name).replace(['[', ']'], "");
            if matches!(section.to_ascii_uppercase().as_str(), "LAN" | "SYSTEM")
                || section.contains("://")
                || section.contains('/')
            {
                section = format!("ruleset-{}", section.replace('/', "-"));
            }
            while self.ruleset_sections.iter().any(|(n, _)| n == &section) {
                section.push('_');
            }
            if self.f.is_surge() {
                self.ruleset_sections.push((section.clone(), lines.clone()));
            }
            return Some(SetRef::Inline { section, lines });
        }
        let Some(url) = p.url.clone() else {
            self.d.error(
                Kind::Unsupported,
                &loc,
                None,
                format!("a local file ({}) cannot be read on the {client} device; dropped with the rules that use it (supply its content with --provider {}=FILE to inline it)", p.path.as_deref().unwrap_or("no path"), p.name),
            );
            return None;
        };
        if !url.starts_with("http://") && !url.starts_with("https://") {
            self.d.error(
                Kind::Invalid,
                &loc,
                Some("url"),
                "not an http(s) URL; dropped",
            );
            return None;
        }
        let fmt = p
            .format
            .clone()
            .unwrap_or_else(|| {
                if url.ends_with(".mrs") {
                    "mrs".into()
                } else if url.ends_with(".srs") {
                    "srs".into()
                } else if url.ends_with(".yaml") || url.ends_with(".yml") {
                    "yaml".into()
                } else if url.ends_with(".json") {
                    "sing-box-json".into()
                } else {
                    "yaml".into()
                }
            })
            .to_ascii_lowercase();
        // 2) known public lists
        if let Some(s) = bm7_clash_to_surge(&url) {
            self.d.info(
                Kind::Approximated,
                &loc,
                Some("url"),
                format!("uses the {client} build of the same blackmatrix7 list ({s}); its IP rules carry no-resolve"),
            );
            return Some(SetRef::RuleSet {
                url: s,
                interval: p.interval,
            });
        }
        if let Some((kind, name)) = public_geo_list(&url) {
            let r = if kind == "geosite" {
                geosite_list(&name).map(|(r, desc)| (r, Some(desc)))
            } else {
                geoip_ref(&name)
            };
            if let Some((r, desc)) = r {
                let r = with_interval(r, p.interval);
                match desc {
                    Some(desc) => self.d.warn(
                        Kind::Approximated,
                        &loc,
                        Some("url"),
                        format!("{client} cannot read this {kind} list; uses {desc}, a {client}-format list of the same category (contents curated separately)"),
                    ),
                    None => self.d.info(
                        Kind::Approximated,
                        &loc,
                        Some("url"),
                        format!("{kind} list {name:?} is expressed with {client}'s built-in GeoIP/LAN matching"),
                    ),
                }
                return Some(r);
            }
        }
        // 3) remote lists the client can read as they are
        match (fmt.as_str(), p.behavior.as_str()) {
            ("text", "classical") => {
                self.d.info(
                    Kind::Approximated,
                    &loc,
                    None,
                    format!("Clash classical text lists use {client} rule syntax; mihomo-only lines (GEOSITE, DOMAIN-REGEX, PROCESS-PATH...) are skipped by {client}"),
                );
                Some(SetRef::RuleSet {
                    url,
                    interval: p.interval,
                })
            }
            ("text", "domain") => {
                self.d.warn(
                    Kind::Approximated,
                    &loc,
                    None,
                    format!("used as a DOMAIN-SET: plain and `.`-prefixed entries match as in mihomo, but {client} skips `+.`/`*` entries; if the list uses them, supply it with --provider {}=FILE to inline it", p.name),
                );
                Some(SetRef::DomainSet {
                    url,
                    interval: p.interval,
                })
            }
            _ => {
                let why = match fmt.as_str() {
                    "mrs" => "a mihomo binary (.mrs) list".to_string(),
                    "srs" => "a sing-box binary (.srs) list".to_string(),
                    "text" => "a plain IP-CIDR list without rule types".to_string(),
                    f => format!("a Clash {f} list"),
                };
                self.d.error(
                    Kind::Unsupported,
                    &loc,
                    None,
                    format!("dropped with the rules that use it: {client} cannot read {why} and no {client}-format build of it is known; supply its content with --provider {}=FILE to inline it", p.name),
                );
                None
            }
        }
    }

    fn payload_lines(&mut self, p: &RuleProvider, loc: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut dropped = 0usize;
        let mut approx = 0usize;
        for e in &p.payload {
            let e = e.trim().trim_matches('\'').trim_matches('"');
            if e.is_empty() {
                continue;
            }
            match p.behavior.as_str() {
                "domain" => {
                    if let Some(x) = e.strip_prefix("+.") {
                        out.push(format!("DOMAIN-SUFFIX,{x}"));
                    } else if let Some(x) = e.strip_prefix('.') {
                        out.push(format!("DOMAIN-WILDCARD,*.{x}"));
                    } else if e.contains('*') {
                        out.push(format!("DOMAIN-WILDCARD,{e}"));
                        approx += 1;
                    } else {
                        out.push(format!("DOMAIN,{e}"));
                    }
                }
                "ipcidr" => {
                    if e.contains(':') {
                        out.push(format!("IP-CIDR6,{e},no-resolve"));
                    } else {
                        out.push(format!("IP-CIDR,{e},no-resolve"));
                    }
                }
                _ => {
                    // classical lines have no target: put a dummy one before the flags
                    let mut body: &str = e;
                    let mut flags = String::new();
                    for f in [",no-resolve", ",src"] {
                        if let Some(b) = body.strip_suffix(f) {
                            body = b;
                            flags.insert_str(0, f);
                        }
                    }
                    let Ok(r) = crate::input::clash::parse_rule(&format!("{body},X{flags}")) else {
                        dropped += 1;
                        continue;
                    };
                    let mut sink = Diagnostics::default();
                    let res = {
                        let mut ctx = MatchCtx {
                            nested: true,
                            in_set: true,
                            approx: false,
                            sink: &mut sink,
                        };
                        self.matcher(&r.matcher, &mut ctx).map(|v| (v, ctx.approx))
                    };
                    match res {
                        Ok((alts, a)) => {
                            if a {
                                approx += 1;
                            }
                            let suffix = if r.no_resolve && is_ip(&r.matcher) {
                                ",no-resolve"
                            } else {
                                ""
                            };
                            for x in alts {
                                out.push(format!("{x}{suffix}"));
                            }
                        }
                        Err(_) => dropped += 1,
                    }
                }
            }
        }
        if dropped > 0 {
            self.d.warn(
                Kind::FieldDropped,
                loc,
                None,
                format!(
                    "{dropped} of {} entries have no {} equivalent and were dropped",
                    p.payload.len(),
                    self.f.client()
                ),
            );
        }
        if approx > 0 {
            self.d.info(
                Kind::Approximated,
                loc,
                None,
                format!("{approx} wildcard/regex entries match slightly more than in mihomo ({} `*` also crosses dots)", self.f.client()),
            );
        }
        out
    }

    // -------------------------------------------------------------- rules

    fn rules(&mut self, rules: &[Rule]) -> Vec<String> {
        let mut lines = Vec::new();
        let sub: HashMap<&str, &Vec<Rule>> = self
            .cfg
            .sub_rules
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        let mut final_line: Option<String> = None;
        for (i, r) in rules.iter().enumerate() {
            let loc = rule_loc(i, &r.raw);
            if r.matcher == Matcher::Match {
                match self.policy(&r.target) {
                    Some(t) => final_line = Some(format!("FINAL,{}", quote(&t))),
                    None => self.d.error(
                        Kind::Unsupported,
                        &loc,
                        None,
                        format!("final policy {:?} does not exist or was dropped", r.target),
                    ),
                }
                break;
            }
            let expanded: Vec<(Matcher, String, bool)> = match &r.matcher {
                Matcher::SubRule(cond, name) => match sub.get(name.as_str()) {
                    Some(list) => {
                        self.d.info(
                            Kind::Approximated,
                            &loc,
                            None,
                            format!("{} has no sub-rules; each sub-rule became `AND(condition, sub-rule)`", self.f.client()),
                        );
                        list.iter()
                            .map(|sr| {
                                let m = if sr.matcher == Matcher::Match {
                                    (**cond).clone()
                                } else {
                                    Matcher::And(vec![(**cond).clone(), sr.matcher.clone()])
                                };
                                (m, sr.target.clone(), sr.no_resolve)
                            })
                            .collect()
                    }
                    None => {
                        self.d.error(
                            Kind::Invalid,
                            &loc,
                            None,
                            format!("sub-rule {name:?} does not exist"),
                        );
                        continue;
                    }
                },
                m => vec![(m.clone(), r.target.clone(), r.no_resolve)],
            };
            for (m, target, no_resolve) in expanded {
                let up = target.to_ascii_uppercase();
                let Some(t) = self.policy(&target) else {
                    let why = if up == "PASS" {
                        format!("{} has no PASS policy", self.f.client())
                    } else {
                        format!("policy {target:?} does not exist or was dropped")
                    };
                    self.d.error(
                        Kind::Unsupported,
                        &loc,
                        None,
                        format!("rule dropped: {why}"),
                    );
                    continue;
                };
                let m = if r.src {
                    match m {
                        Matcher::IpCidr(x) => Matcher::SrcIpCidr(x),
                        Matcher::Geoip(x) => Matcher::SrcGeoip(x),
                        Matcher::IpAsn(x) => Matcher::SrcIpAsn(x),
                        o => o,
                    }
                } else {
                    m
                };
                let mut sink = Diagnostics::default();
                let res = {
                    let mut ctx = MatchCtx {
                        nested: false,
                        in_set: false,
                        approx: false,
                        sink: &mut sink,
                    };
                    self.matcher(&m, &mut ctx).map(|v| (v, ctx.approx))
                };
                self.d.extend(relocate(sink, &loc));
                match res {
                    Ok((alts, _)) => {
                        let nr = no_resolve && (is_ip(&m) || matches!(m, Matcher::RuleSet(_)));
                        for a in alts {
                            let mut line = format!("{a},{}", quote(&t));
                            let is_set_or_ip = a.starts_with("IP-")
                                || a.starts_with("GEOIP,")
                                || a.starts_with("RULE-SET,")
                                || a.starts_with("DOMAIN-SET,");
                            if nr && is_set_or_ip {
                                line.push_str(",no-resolve");
                            }
                            if let Some(iv) = self.interval_of(&m)
                                && (a.starts_with("RULE-SET,http")
                                    || a.starts_with("DOMAIN-SET,http"))
                            {
                                line.push_str(&format!(",update-interval={iv}"));
                            }
                            lines.push(line);
                        }
                    }
                    Err(why) => self.d.error(
                        Kind::Unsupported,
                        &loc,
                        None,
                        format!("rule dropped: {why}"),
                    ),
                }
            }
        }
        let final_line = final_line.unwrap_or_else(|| {
            self.d.info(
                Kind::Repaired,
                "rules",
                None,
                format!("{} needs a FINAL rule; added `FINAL,DIRECT` (what mihomo does when nothing matches)", self.f.client()),
            );
            "FINAL,DIRECT".into()
        });
        lines.push(final_line);
        lines
    }

    fn interval_of(&self, m: &Matcher) -> Option<u64> {
        if let Matcher::RuleSet(n) = m
            && let Some(Some(SetRef::RuleSet { interval, .. } | SetRef::DomainSet { interval, .. })) =
                self.providers.get(n)
        {
            return *interval;
        }
        None
    }

    fn set_ref_lines(&mut self, r: &SetRef, ctx: &mut MatchCtx) -> Result<Vec<String>, String> {
        let surge = self.f.is_surge();
        match r {
            SetRef::RuleSet { url, .. } | SetRef::DomainSet { url, .. } => {
                if !surge && ctx.nested {
                    return Err("Surfboard does not allow RULE-SET/DOMAIN-SET inside logical rules or rule sets".into());
                }
                if surge && ctx.in_set && matches!(r, SetRef::DomainSet { .. }) {
                    // nested DOMAIN-SET lines are allowed in inline sets (iOS 5.22+/Mac 6.9+)
                }
                let kw = if matches!(r, SetRef::RuleSet { .. }) {
                    "RULE-SET"
                } else {
                    "DOMAIN-SET"
                };
                Ok(vec![format!("{kw},{}", quote(url))])
            }
            SetRef::Inline { section, lines } => {
                if surge {
                    Ok(vec![format!("RULE-SET,{}", quote(section))])
                } else if ctx.nested {
                    if lines.len() > 1 {
                        Ok(vec![format!(
                            "OR,({})",
                            lines
                                .iter()
                                .map(|l| format!("({})", strip_flags(l)))
                                .collect::<Vec<_>>()
                                .join(",")
                        )])
                    } else {
                        Ok(lines.iter().map(|l| strip_flags(l)).collect())
                    }
                } else {
                    Ok(lines.clone())
                }
            }
            SetRef::Lan => {
                if surge {
                    Ok(vec!["RULE-SET,LAN".into()])
                } else if ctx.nested {
                    Ok(vec![format!(
                        "OR,({})",
                        LAN_LINES
                            .iter()
                            .map(|l| format!("({l})"))
                            .collect::<Vec<_>>()
                            .join(",")
                    )])
                } else {
                    Ok(LAN_LINES.iter().map(|s| s.to_string()).collect())
                }
            }
            SetRef::Geoip(c) => Ok(vec![format!("GEOIP,{c}")]),
        }
    }

    /// Surge text for a matcher (without policy). Several entries mean
    /// alternatives: separate rules at top level, OR inside logical rules.
    fn matcher(&mut self, m: &Matcher, ctx: &mut MatchCtx) -> Result<Vec<String>, String> {
        let surge = self.f.is_surge();
        let client = self.f.client();
        let one = |t: &str, v: &str| Ok(vec![format!("{t},{}", quote(v))]);
        match m {
            Matcher::Domain(v) => one("DOMAIN", v),
            Matcher::DomainSuffix(v) => one("DOMAIN-SUFFIX", v.trim_start_matches('.')),
            Matcher::DomainKeyword(v) => one("DOMAIN-KEYWORD", v),
            Matcher::DomainWildcard(v) => one("DOMAIN-WILDCARD", v),
            Matcher::DomainRegex(re) => match regex_to_wildcard(re) {
                Some((w, exact)) => {
                    if !exact {
                        ctx.approx = true;
                        ctx.sink.info(
                            Kind::Approximated,
                            "",
                            None,
                            format!("{client} has no DOMAIN-REGEX; `{re}` became DOMAIN-WILDCARD `{w}`, which matches a little more"),
                        );
                    } else {
                        ctx.sink.info(
                            Kind::Approximated,
                            "",
                            None,
                            format!("DOMAIN-REGEX `{re}` written as the equivalent DOMAIN-WILDCARD `{w}`"),
                        );
                    }
                    one("DOMAIN-WILDCARD", &w)
                }
                None => Err(format!(
                    "{client} has no DOMAIN-REGEX and `{re}` is too complex for a wildcard; rewrite it as DOMAIN-WILDCARD or DOMAIN-SUFFIX rules"
                )),
            },
            Matcher::Geosite(n) => match geosite_list(n) {
                Some((r, desc)) => {
                    ctx.sink.warn(
                        Kind::Approximated,
                        "",
                        None,
                        format!("{client} has no GEOSITE; uses {desc}, a {client}-format list of the same category (contents curated separately)"),
                    );
                    self.set_ref_lines(&r, ctx)
                }
                None => Err(format!(
                    "{client} has no GEOSITE and no {client}-format list is known for {n:?}; use a RULE-SET/DOMAIN-SET list of that category"
                )),
            },
            Matcher::Geoip(c) => match geoip_ref(c) {
                Some((r, desc)) => {
                    if let Some(desc) = desc {
                        ctx.sink.warn(
                            Kind::Approximated,
                            "",
                            None,
                            format!("GEOIP {c:?} is not a country code; uses {desc}"),
                        );
                    }
                    self.set_ref_lines(&r, ctx)
                }
                None => Err(format!(
                    "{client} GEOIP takes country codes; {c:?} is not one and no list is known for it"
                )),
            },
            Matcher::SrcGeoip(_) | Matcher::SrcIpAsn(_) | Matcher::IpSuffix(_) => {
                Err(format!("{client} has no {} rule", matcher_kind(m)))
            }
            Matcher::IpCidr(c) => {
                let t = if c.contains(':') {
                    "IP-CIDR6"
                } else {
                    "IP-CIDR"
                };
                one(t, c)
            }
            Matcher::SrcIpCidr(c) => one("SRC-IP", c),
            Matcher::IpAsn(a) => {
                if surge {
                    one("IP-ASN", a)
                } else {
                    Err("Surfboard has no IP-ASN rule".into())
                }
            }
            Matcher::DstPort(p) => self.ports("DEST-PORT", p, ctx),
            Matcher::SrcPort(p) => self.ports("SRC-PORT", p, ctx),
            Matcher::InPort(p) => self.ports("IN-PORT", p, ctx),
            Matcher::InType(_) | Matcher::InUser(_) | Matcher::InName(_) => Err(format!(
                "{client} has no {} rule (it has no named inbounds)",
                matcher_kind(m)
            )),
            Matcher::ProcessName(n) => {
                if n.contains('*') || n.contains('?') {
                    ctx.approx = true;
                }
                if surge {
                    self.note(
                        "process",
                        "PROCESS-NAME rules work on Surge Mac only; Surge iOS ignores them",
                    );
                } else {
                    self.note(
                        "process",
                        "Surfboard PROCESS-NAME matches Android package names, as mihomo does on Android",
                    );
                }
                one("PROCESS-NAME", n)
            }
            Matcher::ProcessPath(pth) => {
                if surge && pth.starts_with('/') {
                    one("PROCESS-NAME", pth)
                } else if !surge {
                    Err("Surfboard matches Android package names, not process paths".into())
                } else {
                    Err(format!(
                        "{client} matches process paths only as absolute macOS paths"
                    ))
                }
            }
            Matcher::ProcessNameRegex(re) | Matcher::ProcessPathRegex(re) => {
                match regex_to_wildcard(re) {
                    Some((w, exact)) if surge || matches!(m, Matcher::ProcessNameRegex(_)) => {
                        if !exact || re.starts_with("(?i)") {
                            ctx.approx = true;
                        }
                        ctx.sink.info(
                            Kind::Approximated,
                            "",
                            None,
                            format!("process regex `{re}` written as PROCESS-NAME wildcard `{w}` (case-sensitive)"),
                        );
                        one("PROCESS-NAME", &w)
                    }
                    _ => Err(format!(
                        "{client} has no process regex and `{re}` is too complex for a wildcard"
                    )),
                }
            }
            Matcher::Uid(_) | Matcher::Dscp(_) => {
                Err(format!("{client} has no {} rule", matcher_kind(m)))
            }
            Matcher::Network(n) => match n.to_ascii_uppercase().as_str() {
                "TCP" => Ok(vec!["PROTOCOL,TCP".into()]),
                "UDP" => Ok(vec!["PROTOCOL,UDP".into()]),
                _ => Err(format!("unknown NETWORK {n:?}")),
            },
            Matcher::RuleSet(name) => {
                if name.starts_with("http://") || name.starts_with("https://") {
                    // a Surge RULE-SET read back from a Surge profile
                    return self.set_ref_lines(
                        &SetRef::RuleSet {
                            url: name.clone(),
                            interval: None,
                        },
                        ctx,
                    );
                }
                if name.eq_ignore_ascii_case("LAN") && !self.providers.contains_key(name) {
                    return self.set_ref_lines(&SetRef::Lan, ctx);
                }
                match self.providers.get(name).cloned() {
                    Some(Some(r)) => {
                        if ctx.in_set && matches!(r, SetRef::Inline { .. }) && !surge {
                            return Err("nested rule sets".into());
                        }
                        self.set_ref_lines(&r, ctx)
                    }
                    Some(None) => Err(format!("its rule set {name:?} was dropped (see above)")),
                    None => Err(format!("rule set {name:?} does not exist")),
                }
            }
            Matcher::And(v) | Matcher::Or(v) => {
                let kw = if matches!(m, Matcher::And(_)) {
                    "AND"
                } else {
                    "OR"
                };
                if v.is_empty() {
                    return Err("empty logical rule".into());
                }
                let was = ctx.nested;
                ctx.nested = true;
                let mut parts = Vec::new();
                for x in v {
                    let alts = self.matcher(x, ctx)?;
                    parts.push(or_join(alts));
                }
                ctx.nested = was;
                if parts.len() == 1 && kw == "OR" {
                    return Ok(vec![parts.pop().unwrap()]);
                }
                if parts.len() == 1 {
                    // AND of one condition: Surfboard needs two; just the condition
                    return Ok(parts);
                }
                Ok(vec![format!(
                    "{kw},({})",
                    parts
                        .iter()
                        .map(|p| format!("({p})"))
                        .collect::<Vec<_>>()
                        .join(",")
                )])
            }
            Matcher::Not(x) => {
                let was = ctx.nested;
                ctx.nested = true;
                let alts = self.matcher(x, ctx)?;
                ctx.nested = was;
                Ok(vec![format!("NOT,(({}))", or_join(alts))])
            }
            Matcher::SubRule(..) => Err(format!("{client} has no sub-rules inside logical rules")),
            Matcher::Match => Err("MATCH cannot be nested".into()),
            Matcher::Other(t, v) => {
                let surge_types = [
                    "USER-AGENT",
                    "URL-REGEX",
                    "PROTOCOL",
                    "HOSTNAME-TYPE",
                    "SUBNET",
                    "CELLULAR-RADIO",
                    "CELLULAR-CARRIER",
                    "DEVICE-NAME",
                    "MAC-ADDRESS",
                    "DOMAIN-SET",
                    "SCRIPT",
                ];
                let surfboard_types = ["USER-AGENT", "PROTOCOL", "SUBNET", "DOMAIN-SET"];
                let up = t.to_ascii_uppercase();
                let ok = if surge {
                    surge_types.contains(&up.as_str())
                } else {
                    surfboard_types.contains(&up.as_str())
                };
                if ok {
                    if up == "DOMAIN-SET" && !surge && ctx.nested {
                        return Err(
                            "Surfboard does not allow DOMAIN-SET inside logical rules".into()
                        );
                    }
                    one(&up, v)
                } else {
                    Err(format!("{client} has no {t} rule"))
                }
            }
        }
    }

    /// Port rules: mihomo allows `80/443` and `1000-2000` lists.
    fn ports(&mut self, kw: &str, p: &str, _ctx: &mut MatchCtx) -> Result<Vec<String>, String> {
        let items: Vec<&str> = p
            .split(['/', ','])
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .collect();
        if items.is_empty() {
            return Err("empty port".into());
        }
        for i in &items {
            let ok = i
                .trim_start_matches(['<', '>', '='])
                .split('-')
                .all(|x| x.trim().parse::<u16>().is_ok());
            if !ok {
                return Err(format!("port {i:?} is not understood"));
            }
        }
        Ok(items.iter().map(|i| format!("{kw},{i}")).collect())
    }
}

fn with_interval(r: SetRef, iv: Option<u64>) -> SetRef {
    match r {
        SetRef::RuleSet { url, .. } => SetRef::RuleSet { url, interval: iv },
        SetRef::DomainSet { url, .. } => SetRef::DomainSet { url, interval: iv },
        o => o,
    }
}

struct MatchCtx<'s> {
    /// Inside a logical rule (alternatives must be OR-ed).
    nested: bool,
    /// Converting a rule-set entry.
    in_set: bool,
    approx: bool,
    sink: &'s mut Diagnostics,
}

fn or_join(mut alts: Vec<String>) -> String {
    if alts.len() == 1 {
        return alts.pop().unwrap();
    }
    format!(
        "OR,({})",
        alts.iter()
            .map(|a| format!("({a})"))
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// Removes trailing per-line options such as `,no-resolve` (not allowed in
/// logical sub-rules of some clients).
fn strip_flags(l: &str) -> String {
    l.strip_suffix(",no-resolve").unwrap_or(l).to_string()
}

fn is_ip(m: &Matcher) -> bool {
    matches!(
        m,
        Matcher::IpCidr(_) | Matcher::Geoip(_) | Matcher::IpAsn(_) | Matcher::RuleSet(_)
    )
}

fn matcher_kind(m: &Matcher) -> String {
    crate::output::mihomo::matcher_text(m)
        .and_then(|t| t.split(',').next().map(str::to_string))
        .unwrap_or_else(|| "this".into())
}

/// Diagnostics produced while converting one matcher get the rule location.
fn relocate(sink: Diagnostics, loc: &str) -> Diagnostics {
    let mut out = Diagnostics::default();
    for mut x in sink.items {
        if x.location.is_empty() {
            x.location = loc.to_string();
        }
        out.items.push(x);
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_conversion() {
        assert_eq!(
            regex_to_wildcard(r"^ads\d+\.example\.net$"),
            Some(("ads[0-9]*.example.net".into(), false))
        );
        assert_eq!(
            regex_to_wildcard(r"^cdn.\.example\.com$"),
            Some(("cdn?.example.com".into(), true))
        );
        assert_eq!(
            regex_to_wildcard(r"google"),
            Some(("*google*".into(), true))
        );
        assert_eq!(regex_to_wildcard(r"^(a|b)\.com$"), None);
        assert_eq!(
            regex_to_wildcard(r"^a{2}\.com$"),
            Some(("aa.com".into(), true))
        );
    }

    #[test]
    fn quoting() {
        assert_eq!(quote("abc"), "abc");
        assert_eq!(quote("a,b"), "\"a,b\"");
        assert_eq!(quote("x \"y\""), "\"x \\\"y\\\"\"");
        assert_eq!(quote("p #1"), "\"p #1\"");
        assert_eq!(sanitize_name("HK, 01 = x"), "HK， 01 ＝ x");
        assert_eq!(sanitize_name("A #1"), "A ＃1");
    }

    #[test]
    fn bm7_mapping() {
        assert_eq!(
            bm7_clash_to_surge("https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/OpenAI/OpenAI.yaml").as_deref(),
            Some("https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge/OpenAI/OpenAI.list")
        );
        assert_eq!(
            bm7_clash_to_surge("https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/Google/Google_No_Resolve.yaml").as_deref(),
            Some("https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Surge/Google/Google.list")
        );
        assert_eq!(bm7_clash_to_surge("https://example.com/a.yaml"), None);
    }
}

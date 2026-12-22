//! Loon input: a whole Loon configuration (`.conf` / `.lcf`) or a Loon node
//! subscription (bare `[Proxy]` lines, optionally with `[DNS]` / `[Host]`).
//!
//! Follows the official Loon manual (<https://nsloon.app/docs/>) and the
//! official example configuration
//! (<https://github.com/Loon0x00/LoonExampleConfig>). It also accepts the
//! looser forms real subscription generators write: lowercase protocol
//! names, `https` / `socks5` nodes with no or quoted credentials, quoted
//! `sni` / `path` / `host` values, quoted positional values containing `=`
//! and spaces after commas.
//!
//! Mapping to the IR (mihomo semantics):
//! - `[Remote Proxy]` becomes a proxy provider; `[Remote Filter]` becomes a
//!   select group over its subscriptions with the name filter;
//! - `[Proxy Chain]` becomes a copy of the last hop that dials through the
//!   previous hops (`dialer-proxy`);
//! - `[Remote Rule]` becomes a classical text rule provider plus a `RULE-SET`
//!   rule placed after every local rule and before `FINAL`, which is the
//!   order Loon evaluates them in;
//! - Loon's reject variants become `REJECT` (`REJECT-DROP` is kept);
//! - `PROTOCOL` rules become `NETWORK` where the meaning is the same.
//!
//! Rewrites, scripts, plugins and MITM are out of scope and reported.

use crate::diag::{Diagnostics, Kind, group_loc, proxy_loc, rule_loc};
use crate::input::clash::parse_rule;
use crate::model::*;
use crate::value::{Map, Value};

/// Protocol names only Loon writes as `name = type,server,port,...`.
const LOON_ONLY_TYPES: &[&str] = &[
    "shadowsocks",
    "shadowsocksr",
    "vless",
    "anytls",
    "mieru",
    "opensnell",
];

/// Every node parameter this parser understands. A positional slot never
/// takes a token that starts with one of these keys.
const KNOWN_PARAMS: &[&str] = &[
    "transport",
    "path",
    "host",
    "alterid",
    "over-tls",
    "sni",
    "tls-name",
    "skip-cert-verify",
    "tls-profile",
    "tls-cert-sha256",
    "tls-pubkey-sha256",
    "alpn",
    "public-key",
    "short-id",
    "udp",
    "fast-open",
    "tfo",
    "block-quic",
    "ip-mode",
    "server-dns",
    "obfs",
    "obfs-name",
    "obfs-host",
    "obfs-uri",
    "udp-over-tcp",
    "shadow-tls-password",
    "shadow-tls-sni",
    "shadow-tls-version",
    "udp-port",
    "protocol",
    "protocol-param",
    "obfs-param",
    "flow",
    "encryption-mode",
    "encryption-rtt",
    "encryption-public-keys",
    "encryption-padding",
    "grpc-service-name",
    "grpc-mode",
    "grpc-mux-max-streams",
    "xhttp-mode",
    "salamander-password",
    "gecko-password",
    "gecko-password-base64",
    "server-ports",
    "hop-interval",
    "download-bandwidth",
    "idle-session-timeout",
    "max-stream-count",
    "version",
    "psk",
    "traffic-pattern",
    "always-use-connect",
    "ws",
    "ws-path",
    "ws-headers",
    "reuse",
];

fn is_comment(l: &str) -> bool {
    l.is_empty() || l.starts_with('#') || l.starts_with(';') || l.starts_with("//")
}

/// Splits on commas outside double quotes and outside the `[...]` / `{...}`
/// of WireGuard peers. Tokens are trimmed; quotes are kept.
fn split_fields(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut depth = 0i32;
    let mut prev = ' ';
    for c in s.chars() {
        match c {
            '"' => quoted = !quoted,
            '[' | '{' if !quoted && (depth > 0 || prev == '=' || cur.trim().is_empty()) => {
                depth += 1
            }
            ']' | '}' if !quoted && depth > 0 => depth -= 1,
            ',' if !quoted && depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
                prev = c;
                continue;
            }
            _ => {}
        }
        cur.push(c);
        if !c.is_whitespace() {
            prev = c;
        }
    }
    out.push(cur.trim().to_string());
    out
}

/// Removes one pair of surrounding double quotes.
fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// `key=value` with an unquoted key, or None.
fn kv_of(tok: &str) -> Option<(String, String)> {
    if tok.starts_with('"') {
        return None;
    }
    let (k, v) = tok.split_once('=')?;
    let k = k.trim();
    if k.is_empty() || k.contains(' ') {
        return None;
    }
    Some((k.to_ascii_lowercase(), unquote(v)))
}

fn is_known_param(tok: &str) -> bool {
    // Surge spells credentials as keys; they are never positional values.
    const SURGE_KEYS: &[&str] = &["encrypt-method", "password", "username", "psk", "uuid"];
    !tok.starts_with('"')
        && kv_of(tok).is_some_and(|(k, _)| {
            KNOWN_PARAMS.contains(&k.as_str()) || SURGE_KEYS.contains(&k.as_str())
        })
}

fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Node parameters, consumed as they are read so leftovers can be reported.
struct Params(Vec<(String, String)>);

impl Params {
    fn take(&mut self, k: &str) -> Option<String> {
        let i = self.0.iter().position(|(a, _)| a == k)?;
        Some(self.0.remove(i).1)
    }
    fn take_all(&mut self, k: &str) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(v) = self.take(k) {
            out.push(v);
        }
        out
    }
    fn s(&mut self, k: &str) -> Option<String> {
        self.take(k).filter(|v| !v.is_empty())
    }
    fn b(&mut self, k: &str) -> Option<bool> {
        self.take(k).and_then(|v| parse_bool(&v))
    }
    fn n(&mut self, k: &str) -> Option<u64> {
        self.take(k).and_then(|v| v.trim().parse().ok())
    }
}

/// A Loon DNS server in mihomo syntax.
fn dns_to_mihomo(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let lower = s.to_ascii_lowercase();
    if lower == "system" {
        return Ok("system".into());
    }
    if let Some(rest) = lower.strip_prefix("h3://").map(|_| &s[5..]) {
        return Ok(format!("https://{rest}#h3=true"));
    }
    if lower.starts_with("https://") || lower.starts_with("quic://") {
        return Ok(s.to_string());
    }
    let ok = s.parse::<std::net::IpAddr>().is_ok() || s.parse::<std::net::SocketAddr>().is_ok();
    if ok {
        Ok(s.to_string())
    } else {
        Err(format!("{s:?} is not a DNS server address Loon documents"))
    }
}

fn dns_list(v: &str) -> Vec<String> {
    unquote(v)
        .split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

/// Loon `*.x` (any depth) to mihomo `+.x`.
fn loon_pattern(p: &str) -> String {
    match p.strip_prefix("*.") {
        Some(rest) if !rest.contains('*') && !rest.contains('?') => format!("+.{rest}"),
        _ => p.to_string(),
    }
}

/// Loon policy name to the IR's. Returns a note when the meaning changes.
fn policy_name(p: &str) -> (String, Option<String>) {
    let t = unquote(p);
    let up = t.to_ascii_uppercase();
    match up.as_str() {
        "DIRECT" => ("DIRECT".into(), None),
        "REJECT" => ("REJECT".into(), None),
        "REJECT-DROP" => ("REJECT-DROP".into(), None),
        _ if up.starts_with("REJECT-") => (
            "REJECT".into(),
            Some(format!(
                "Loon's {up} (which answers HTTP with a canned body) is written as REJECT"
            )),
        ),
        _ => (t, None),
    }
}

fn new_group(name: String, kind: GroupKind) -> Group {
    Group {
        name,
        kind,
        members: Vec::new(),
        use_providers: Vec::new(),
        url: None,
        interval: None,
        tolerance: None,
        timeout: None,
        lazy: None,
        filter: None,
        exclude_filter: None,
        exclude_type: None,
        include_all: false,
        include_all_proxies: false,
        include_all_providers: false,
        hidden: None,
        icon: None,
        extra: Vec::new(),
    }
}

/// True when the text is a Loon configuration or a Loon node list.
pub fn detect(text: &str) -> bool {
    for raw in text.lines() {
        let l = raw.trim().trim_start_matches('\u{feff}');
        if is_comment(l) {
            continue;
        }
        if l.starts_with('[') && l.ends_with(']') {
            let h = l[1..l.len() - 1].trim().to_ascii_lowercase();
            if matches!(
                h.as_str(),
                "remote proxy"
                    | "remote filter"
                    | "remote rule"
                    | "proxy chain"
                    | "remote script"
                    | "remote rewrite"
            ) {
                return true;
            }
            continue;
        }
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        if matches!(
            key.as_str(),
            "doh-server" | "doq-server" | "doh3-server" | "real-ip" | "bypass-tun" | "ip-mode"
        ) {
            return true;
        }
        let toks = split_fields(v);
        let ty = toks[0].to_ascii_lowercase();
        if toks.len() < 3 || toks[2].trim().parse::<u16>().is_err() {
            if ty == "wireguard" && v.contains("interface-ip") && v.contains("peers=") {
                return true;
            }
            continue;
        }
        if LOON_ONLY_TYPES.contains(&ty.as_str()) {
            return true;
        }
        let fourth = toks.get(3).map(String::as_str).unwrap_or("");
        let positional = !fourth.is_empty() && (fourth.starts_with('"') || !fourth.contains('='));
        if matches!(ty.as_str(), "vmess" | "trojan" | "hysteria2" | "snell") && positional {
            return true;
        }
    }
    false
}

/// A `[Remote Filter]` line: name, type, subscriptions, filter keys, raw.
type Filter = (String, String, Vec<String>, Vec<String>, String);

/// Everything collected while reading, resolved at the end.
#[derive(Default)]
struct State {
    cfg: Config,
    /// `[General]` DNS lists: plain, encrypted.
    plain_dns: Vec<String>,
    enc_dns: Vec<String>,
    /// `[DNS]` (subscription) servers: used for node addresses only.
    sub_dns: Vec<String>,
    /// (owner, server-dns value) for every node and subscription.
    server_dns: Vec<(String, String)>,
    filters: Vec<Filter>,
    chains: Vec<(String, Vec<String>, bool, String)>,
    local_rules: Vec<Rule>,
    final_rule: Option<Rule>,
    remote_rules: Vec<Rule>,
    test_url: Option<String>,
    out_of_scope: Vec<(String, usize)>,
    general_dropped: Vec<String>,
    fake_ip_filter: Vec<String>,
}

/// Parses a Loon configuration or node list.
pub fn parse(text: &str, d: &mut Diagnostics) -> Option<Config> {
    let mut st = State::default();
    st.cfg.source = SourceFormat::Loon;
    let has_sections = text.lines().any(|l| {
        let l = l.trim();
        l.starts_with('[') && l.ends_with(']') && !l.contains('=')
    });
    let mut section = if has_sections {
        String::new()
    } else {
        "proxy".to_string()
    };
    for (i, raw) in text.lines().enumerate() {
        let l = raw.trim().trim_start_matches('\u{feff}').trim();
        let loc = format!("input line {}", i + 1);
        if is_comment(l) {
            continue;
        }
        if l.starts_with('[') && l.ends_with(']') && !l.contains('=') {
            section = l[1..l.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        match section.as_str() {
            "general" => general_line(&mut st, l, d),
            "dns" => {
                if let Some((k, v)) = l.split_once('=') {
                    let k = k.trim().to_ascii_lowercase();
                    if matches!(
                        k.as_str(),
                        "dns-server" | "doh-server" | "doq-server" | "doh3-server"
                    ) {
                        st.sub_dns.extend(dns_list(v));
                    }
                }
            }
            "proxy" => proxy_line(&mut st, l, &loc, d),
            "remote proxy" => remote_proxy_line(&mut st, l, &loc, d),
            "remote filter" => filter_line(&mut st, l, &loc, d),
            "proxy group" => group_line(&mut st, l, &loc, d),
            "proxy chain" => {
                let Some((name, rest)) = l.split_once('=') else {
                    d.error(
                        Kind::Invalid,
                        loc,
                        None,
                        "proxy chain line without `name =`",
                    );
                    continue;
                };
                let mut hops = Vec::new();
                let mut udp = false;
                for t in split_fields(rest) {
                    match kv_of(&t) {
                        Some((k, v)) if k == "udp" => udp = parse_bool(&v).unwrap_or(false),
                        Some((k, _)) => d.info(
                            Kind::FieldDropped,
                            group_loc(name.trim()),
                            Some(&k),
                            "unknown proxy chain parameter; ignored",
                        ),
                        None if !t.is_empty() => hops.push(unquote(&t)),
                        None => {}
                    }
                }
                st.chains.push((unquote(name), hops, udp, l.to_string()));
            }
            "rule" => rule_line(&mut st, l, d),
            "remote rule" => remote_rule_line(&mut st, l, &loc, d),
            "host" => host_line(&mut st, l, d),
            "" => d.info(
                Kind::Invalid,
                loc,
                None,
                "line before the first section header; ignored",
            ),
            other => match st.out_of_scope.iter_mut().find(|(s, _)| s == other) {
                Some((_, n)) => *n += 1,
                None => st.out_of_scope.push((other.to_string(), 1)),
            },
        }
    }
    finish(st, d)
}

// ---------------------------------------------------------------- general

fn general_line(st: &mut State, l: &str, d: &mut Diagnostics) {
    let Some((k, v)) = l.split_once('=') else {
        return;
    };
    let k = k.trim().to_ascii_lowercase();
    let v = v.trim();
    let g = &mut st.cfg.general;
    match k.as_str() {
        "dns-server" => st.plain_dns.extend(dns_list(v)),
        "doh-server" | "doq-server" | "doh3-server" => st.enc_dns.extend(dns_list(v)),
        "ip-mode" => match v.to_ascii_lowercase().as_str() {
            "v4-only" => g.ipv6 = Some(false),
            "dual" | "prefer-v4" | "prefer-v6" | "v6-only" => g.ipv6 = Some(true),
            _ => st.general_dropped.push(k),
        },
        "ipv6" => g.ipv6 = parse_bool(v),
        "allow-wifi-access" => g.allow_lan = parse_bool(v),
        "wifi-access-http-port" => g.http_port = v.parse().ok(),
        "wifi-access-socks5-port" => g.socks_port = v.parse().ok(),
        "proxy-test-url" => st.test_url = Some(v.to_string()).filter(|s| !s.is_empty()),
        "real-ip" => st
            .fake_ip_filter
            .extend(dns_list(v).iter().map(|p| loon_pattern(p))),
        "hijack-dns" => {
            let t = st.cfg.tun.get_or_insert_with(Tun::default);
            for h in dns_list(v) {
                let h = match h.strip_prefix("*:") {
                    Some(p) => format!("any:{p}"),
                    None => h,
                };
                if !t.dns_hijack.contains(&h) {
                    t.dns_hijack.push(h);
                }
            }
        }
        "bypass-tun" => {
            let t = st.cfg.tun.get_or_insert_with(Tun::default);
            t.route_exclude_address.extend(dns_list(v));
        }
        _ => {
            let _ = d;
            st.general_dropped.push(k)
        }
    }
}

// ---------------------------------------------------------------- proxies

fn proxy_line(st: &mut State, l: &str, loc: &str, d: &mut Diagnostics) {
    if crate::input::links::link_scheme(l).is_some() {
        match crate::input::links::parse_link(l, d) {
            Ok(p) => st.cfg.proxies.push(p),
            Err(e) => d.error(Kind::Invalid, loc, None, format!("share link skipped: {e}")),
        }
        return;
    }
    let Some((name, body)) = l.split_once('=') else {
        d.error(
            Kind::Invalid,
            loc,
            None,
            "node line without `name =`; skipped",
        );
        return;
    };
    let name = unquote(name);
    match parse_node(&name, body, d) {
        Ok((p, sd)) => {
            if let Some(sd) = sd {
                st.server_dns.push((p.name.clone(), sd));
            }
            st.cfg.proxies.push(p);
        }
        Err(e) => {
            let ty = body.split(',').next().unwrap_or("").trim();
            d.error(
                Kind::Invalid,
                proxy_loc(&name),
                None,
                format!("{ty} node skipped: {e}"),
            );
        }
    }
}

fn base_proxy(name: &str, server: String, port: u16, protocol: Protocol) -> Proxy {
    Proxy {
        name: name.to_string(),
        server,
        port,
        protocol,
        transport: None,
        tls: None,
        udp: None,
        dial: Dial::default(),
        extra: Vec::new(),
        variants: None,
    }
}

fn strip_brackets(h: &str) -> String {
    h.trim()
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(h.trim())
        .to_string()
}

/// `host:port` / `[v6]:port`.
fn endpoint(ep: &str) -> Option<(String, u16)> {
    let ep = ep.trim();
    if let Some(rest) = ep.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        return Some((h.to_string(), p.parse().ok()?));
    }
    let (h, p) = ep.rsplit_once(':')?;
    if h.contains(':') {
        return None;
    }
    Some((h.to_string(), p.parse().ok()?))
}

/// Parses one `[Proxy]` line body (after `name =`). Returns the node and
/// its `server-dns` value.
fn parse_node(
    name: &str,
    body: &str,
    d: &mut Diagnostics,
) -> Result<(Proxy, Option<String>), String> {
    let loc = proxy_loc(name);
    let toks = split_fields(body);
    let ty = unquote(&toks[0]).to_ascii_lowercase();
    if matches!(ty.as_str(), "tailscale" | "custom") {
        return Err(format!(
            "Loon's {ty} node has no equivalent in other clients"
        ));
    }
    let (server, port, rest) = if ty == "wireguard" {
        (String::new(), 0u16, &toks[1..])
    } else {
        if toks.len() < 3 {
            return Err("needs at least a server and a port".into());
        }
        let port: u16 = unquote(&toks[2])
            .parse()
            .map_err(|_| format!("port {:?} is not a number", toks[2]))?;
        (strip_brackets(&unquote(&toks[1])), port, &toks[3..])
    };
    if ty != "wireguard" && server.is_empty() {
        return Err("empty server".into());
    }
    // positional values
    let (fixed, optional) = match ty.as_str() {
        "shadowsocks" | "ss" | "shadowsocksr" | "ssr" | "vmess" | "mieru" => (2, 0),
        "vless" | "trojan" | "hysteria2" | "hy2" | "anytls" => (1, 0),
        "snell" | "opensnell" => (0, 1),
        "http" | "https" | "socks5" | "socks5-tls" => (0, 2),
        "wireguard" => (0, 0),
        other => return Err(format!("unknown Loon protocol {other:?}")),
    };
    let mut pos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < rest.len() && pos.len() < fixed {
        if is_known_param(&rest[i]) {
            break;
        }
        pos.push(unquote(&rest[i]));
        i += 1;
    }
    if pos.len() < fixed {
        return Err(format!(
            "expected {fixed} value(s) after the port (cipher, password or UUID)"
        ));
    }
    let mut opt_n = 0;
    while i < rest.len() && opt_n < optional {
        let t = &rest[i];
        if t.is_empty() || is_known_param(t) || (!t.starts_with('"') && kv_of(t).is_some()) {
            break;
        }
        pos.push(unquote(t));
        i += 1;
        opt_n += 1;
    }
    let mut kv = Vec::new();
    let mut stray = Vec::new();
    for t in &rest[i..] {
        match kv_of(t) {
            Some(p) => kv.push(p),
            None if t.is_empty() => {}
            None => stray.push(unquote(t)),
        }
    }
    if !stray.is_empty() {
        d.warn(
            Kind::Invalid,
            &loc,
            None,
            format!("{} unexpected value(s) ignored", stray.len()),
        );
    }
    let mut p = Params(kv);
    let mut dropped: Vec<String> = Vec::new();

    // TLS parameters (read for every protocol, applied where TLS exists)
    let sni = p.s("sni").or_else(|| p.s("tls-name"));
    let insecure = p.b("skip-cert-verify");
    let alpn: Vec<String> = p
        .s("alpn")
        .map(|a| {
            a.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let utls = match p.s("tls-profile") {
        None => None,
        Some(t) => match t.to_ascii_lowercase().as_str() {
            "chrome" | "chrome147" => Some("chrome".to_string()),
            "safari-ios18" | "safari-ios-26" => Some("safari".to_string()),
            "default" | "global" => None,
            _ => {
                d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some("tls-profile"),
                    format!("{t:?} is not a known Loon TLS profile; ignored"),
                );
                None
            }
        },
    };
    let cert_fp = p.s("tls-cert-sha256");
    if p.take("tls-pubkey-sha256").is_some() {
        d.warn(
            Kind::FieldDropped,
            &loc,
            Some("tls-pubkey-sha256"),
            "public-key pinning has no mihomo/sing-box equivalent; the node is written without it (use tls-cert-sha256 instead)",
        );
    }
    let reality = p.s("public-key").map(|k| Reality {
        public_key: k,
        short_id: p.take("short-id").unwrap_or_default(),
    });
    let over_tls = p.b("over-tls");
    let tls_params = sni.is_some()
        || insecure.is_some()
        || !alpn.is_empty()
        || utls.is_some()
        || cert_fp.is_some()
        || reality.is_some();
    let make_tls = |enabled: bool| Tls {
        enabled,
        sni: sni.clone(),
        insecure,
        alpn: alpn.clone(),
        utls: utls.clone(),
        cert_fingerprint: cert_fp.clone(),
        reality: reality.clone(),
        ..Default::default()
    };
    let mut tls: Option<Tls> = None;
    let mut transport: Option<Transport> = None;

    let mut proxy = match ty.as_str() {
        "shadowsocks" | "ss" => {
            let mode = p.s("obfs-name").or_else(|| p.s("obfs"));
            let obfs_host = p.s("obfs-host");
            if p.take("obfs-uri").is_some() {
                dropped.push("obfs-uri".into());
            }
            let stls_pw = p.s("shadow-tls-password");
            let stls_sni = p.s("shadow-tls-sni");
            let stls_ver = p.n("shadow-tls-version");
            if p.take("udp-port").is_some() {
                dropped.push("udp-port".into());
            }
            let plugin = match (mode.as_deref().map(str::to_ascii_lowercase), &stls_sni) {
                (Some(m), _) if m == "http" || m == "tls" => Some(SsPlugin::Obfs {
                    mode: m,
                    host: obfs_host,
                }),
                (Some(m), _) if m != "none" => {
                    return Err(format!("simple-obfs mode {m:?} is not supported"));
                }
                (_, Some(h)) => Some(SsPlugin::ShadowTls {
                    host: h.clone(),
                    password: stls_pw,
                    version: stls_ver.unwrap_or(3) as u8,
                }),
                _ => None,
            };
            base_proxy(
                name,
                server,
                port,
                Protocol::Shadowsocks {
                    cipher: pos[0].to_ascii_lowercase(),
                    password: pos[1].clone(),
                    plugin,
                    udp_over_tcp: p.b("udp-over-tcp").filter(|b| *b),
                    udp_over_tcp_version: None,
                },
            )
        }
        "shadowsocksr" | "ssr" => {
            if p.take("shadow-tls-sni").is_some() {
                p.take("shadow-tls-password");
                p.take("shadow-tls-version");
                d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("shadow-tls"),
                    "ShadowTLS around ShadowsocksR has no mihomo/sing-box equivalent; the node is written without it and will only work if the server also accepts plain SSR",
                );
            }
            base_proxy(
                name,
                server,
                port,
                Protocol::ShadowsocksR {
                    cipher: pos[0].clone(),
                    password: pos[1].clone(),
                    protocol: p.s("protocol").unwrap_or_else(|| "origin".into()),
                    protocol_param: p.s("protocol-param"),
                    obfs: p.s("obfs").unwrap_or_else(|| "plain".into()),
                    obfs_param: p.s("obfs-param"),
                },
            )
        }
        "vmess" => {
            transport = node_transport(&mut p, &loc, false, d)?;
            if over_tls == Some(true) || reality.is_some() {
                tls = Some(make_tls(true));
            }
            base_proxy(
                name,
                server,
                port,
                Protocol::Vmess {
                    uuid: pos[1].clone(),
                    alter_id: p.n("alterid").unwrap_or(0) as u32,
                    // VMess has one ChaCha20 method; some converters write
                    // the Shadowsocks spelling
                    security: match pos[0].to_ascii_lowercase().as_str() {
                        "chacha20-ietf-poly1305" => "chacha20-poly1305".into(),
                        other => other.to_string(),
                    },
                    global_padding: None,
                    authenticated_length: None,
                    packet_encoding: None,
                },
            )
        }
        "vless" => {
            transport = node_transport(&mut p, &loc, false, d)?;
            if over_tls == Some(true) || reality.is_some() {
                tls = Some(make_tls(true));
            }
            let flow = p.s("flow").map(|f| {
                let f = f.to_ascii_lowercase();
                f.strip_suffix("-udp443").map(str::to_string).unwrap_or(f)
            });
            let mode = p.s("encryption-mode");
            let rtt = p.s("encryption-rtt");
            let keys = p.s("encryption-public-keys");
            let pad = p.s("encryption-padding");
            let encryption = match mode.as_deref() {
                None | Some("none") => None,
                Some(m) => {
                    let Some(k) = keys else {
                        return Err(
                            "VLESS Encryption is on but encryption-public-keys is missing".into(),
                        );
                    };
                    let mut e = format!(
                        "mlkem768x25519plus.{m}.{}",
                        rtt.as_deref().unwrap_or("0rtt")
                    );
                    if let Some(pd) = pad {
                        e.push('.');
                        e.push_str(&pd);
                    }
                    e.push('.');
                    e.push_str(&k);
                    Some(e)
                }
            };
            base_proxy(
                name,
                server,
                port,
                Protocol::Vless {
                    uuid: pos[0].clone(),
                    flow,
                    packet_encoding: None,
                    encryption,
                },
            )
        }
        "trojan" => {
            transport = node_transport(&mut p, &loc, true, d)?;
            tls = Some(make_tls(over_tls != Some(false)));
            base_proxy(
                name,
                server,
                port,
                Protocol::Trojan {
                    password: pos[0].clone(),
                },
            )
        }
        "hysteria2" | "hy2" => {
            tls = Some(make_tls(true));
            let (obfs, obfs_password) = if let Some(pw) = p.take("salamander-password") {
                (Some("salamander".to_string()), Some(pw))
            } else if let Some(pw) = p.take("gecko-password") {
                (Some("gecko".to_string()), Some(pw))
            } else if let Some(b) = p.take("gecko-password-base64") {
                use base64::Engine;
                let pw = base64::engine::general_purpose::STANDARD
                    .decode(b.trim())
                    .ok()
                    .and_then(|x| String::from_utf8(x).ok())
                    .ok_or("gecko-password-base64 is not valid Base64 UTF-8")?;
                (Some("gecko".to_string()), Some(pw))
            } else {
                (None, None)
            };
            base_proxy(
                name,
                server,
                port,
                Protocol::Hysteria2 {
                    password: pos[0].clone(),
                    ports: p
                        .s("server-ports")
                        .map(|s| s.replace(':', "-").replace(' ', "")),
                    hop_interval: p.n("hop-interval"),
                    obfs,
                    obfs_password,
                    up: None,
                    down: p.n("download-bandwidth").map(|n| format!("{n} Mbps")),
                },
            )
        }
        "anytls" => {
            tls = Some(make_tls(true));
            if p.take("max-stream-count").is_some() {
                dropped.push("max-stream-count".into());
            }
            base_proxy(
                name,
                server,
                port,
                Protocol::AnyTls {
                    password: pos[0].clone(),
                    idle_session_check_interval: None,
                    idle_session_timeout: p.n("idle-session-timeout"),
                    min_idle_session: None,
                },
            )
        }
        "snell" | "opensnell" => {
            let psk = pos
                .first()
                .cloned()
                .or_else(|| p.s("psk"))
                .ok_or("missing PSK")?;
            let obfs_mode = p
                .s("obfs")
                .or_else(|| p.s("obfs-name"))
                .filter(|m| !m.eq_ignore_ascii_case("none"));
            if p.take("obfs-uri").is_some() {
                dropped.push("obfs-uri".into());
            }
            let reuse = p.b("reuse");
            let mut proxy = base_proxy(
                name,
                server,
                port,
                Protocol::Snell {
                    psk,
                    version: Some(p.n("version").unwrap_or(4) as u8),
                    obfs_mode,
                    obfs_host: p.s("obfs-host"),
                },
            );
            // kept under mihomo's key, which the sing-box and mihomo targets read
            if reuse == Some(true) {
                proxy.extra.push(("reuse".into(), Value::bool(true)));
            }
            proxy
        }
        "mieru" => {
            if p.take("traffic-pattern").is_some() {
                d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("traffic-pattern"),
                    "Mieru traffic patterns have no mihomo/sing-box equivalent; the default pattern is used and must match the server",
                );
            }
            base_proxy(
                name,
                server,
                port,
                Protocol::Mieru {
                    user: pos[0].clone(),
                    password: pos[1].clone(),
                    transport: Some("TCP".into()),
                    port_range: None,
                    multiplexing: None,
                },
            )
        }
        "http" | "https" => {
            let https = ty == "https" || over_tls == Some(true);
            if https {
                tls = Some(make_tls(true));
            }
            if p.take("always-use-connect").is_some() {
                dropped.push("always-use-connect".into());
            }
            base_proxy(
                name,
                server,
                port,
                Protocol::Http {
                    user: pos.first().cloned().filter(|s| !s.is_empty()),
                    password: pos.get(1).cloned().filter(|s| !s.is_empty()),
                    headers: Vec::new(),
                },
            )
        }
        "socks5" | "socks5-tls" => {
            if ty == "socks5-tls" || over_tls == Some(true) {
                tls = Some(make_tls(true));
            }
            base_proxy(
                name,
                server,
                port,
                Protocol::Socks5 {
                    user: pos.first().cloned().filter(|s| !s.is_empty()),
                    password: pos.get(1).cloned().filter(|s| !s.is_empty()),
                },
            )
        }
        "wireguard" => parse_wireguard(name, &mut p, &loc, d)?,
        _ => unreachable!(),
    };
    let tls_ok = matches!(
        proxy.protocol,
        Protocol::Vmess { .. }
            | Protocol::Vless { .. }
            | Protocol::Trojan { .. }
            | Protocol::Hysteria2 { .. }
            | Protocol::AnyTls { .. }
            | Protocol::Http { .. }
            | Protocol::Socks5 { .. }
    );
    if tls.is_none() && tls_params && tls_ok {
        // TLS options without TLS: keep them so a later enable is faithful
        tls = Some(make_tls(false));
    } else if tls_params && !tls_ok {
        d.info(
            Kind::FieldDropped,
            &loc,
            None,
            "TLS parameters are ignored for this protocol",
        );
    }
    proxy.tls = tls;
    proxy.transport = transport;
    proxy.udp = p.b("udp");
    proxy.dial.tfo = p.b("fast-open").or_else(|| p.b("tfo"));
    if let Some(m) = p.s("ip-mode") {
        proxy.dial.ip_version = match m.to_ascii_lowercase().as_str() {
            "v4-only" => Some("ipv4".into()),
            "v6-only" => Some("ipv6".into()),
            "prefer-v4" => Some("ipv4-prefer".into()),
            "prefer-v6" => Some("ipv6-prefer".into()),
            "dual" => Some("dual".into()),
            _ => None,
        };
    }
    if p.take("block-quic").is_some() {
        dropped.push("block-quic".into());
    }
    let server_dns = p.s("server-dns");
    dropped.extend(p.0.iter().map(|(k, _)| k.clone()));
    if !dropped.is_empty() {
        d.info(
            Kind::FieldDropped,
            &loc,
            None,
            format!(
                "no equivalent outside Loon, not carried over: {}",
                dropped.join(", ")
            ),
        );
    }
    Ok((proxy, server_dns))
}

/// `transport=` and its options for VMess, VLESS and Trojan.
fn node_transport(
    p: &mut Params,
    loc: &str,
    trojan: bool,
    d: &mut Diagnostics,
) -> Result<Option<Transport>, String> {
    let legacy_ws = p.b("ws") == Some(true);
    let ws_path = p.s("ws-path");
    let ws_host = p.s("ws-headers").and_then(|h| {
        h.split('|').find_map(|kv| {
            let (k, v) = kv.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("host")
                .then(|| v.trim().to_string())
        })
    });
    let mut t = p
        .s("transport")
        .map(|t| t.to_ascii_lowercase())
        .unwrap_or_else(|| {
            if legacy_ws || ws_path.is_some() {
                "ws".into()
            } else {
                "tcp".into()
            }
        });
    if trojan && t == "http" {
        t = "ws".into();
    }
    let path = p.s("path").or(ws_path);
    let host = p.s("host").or(ws_host);
    Ok(match t.as_str() {
        "tcp" => {
            if path.is_some() || host.is_some() {
                d.info(
                    Kind::FieldDropped,
                    loc,
                    Some("path"),
                    "path/host are ignored on a plain TCP transport",
                );
            }
            None
        }
        "ws" => Some(Transport::Ws {
            path: path.unwrap_or_else(|| "/".into()),
            host,
            headers: Vec::new(),
            max_early_data: None,
            early_data_header: None,
        }),
        "http" => Some(Transport::Http {
            method: None,
            paths: vec![path.unwrap_or_else(|| "/".into())],
            hosts: host.into_iter().collect(),
            headers: Vec::new(),
        }),
        "grpc" => {
            let svc = p.take("grpc-service-name").unwrap_or_default();
            if svc.contains('/') || svc.contains('|') {
                d.warn(
                    Kind::Approximated,
                    loc,
                    Some("grpc-service-name"),
                    format!("{svc:?} is a custom gRPC method path; other clients take a service name only, so it is kept as written and may not match the server"),
                );
            }
            if let Some(m) = p.s("grpc-mode")
                && m.eq_ignore_ascii_case("multi")
            {
                d.warn(
                    Kind::FieldDropped,
                    loc,
                    Some("grpc-mode"),
                    "gRPC multi mode is not supported outside Loon; gun mode is used",
                );
            }
            let mut extra = Vec::new();
            if p.take("grpc-mux-max-streams").is_some() {
                extra.push("grpc-mux-max-streams");
            }
            if host.is_some() {
                extra.push("host");
            }
            if path.is_some() {
                extra.push("path");
            }
            if !extra.is_empty() {
                d.info(
                    Kind::FieldDropped,
                    loc,
                    None,
                    format!(
                        "not configurable for gRPC outside Loon: {}",
                        extra.join(", ")
                    ),
                );
            }
            Some(Transport::Grpc { service_name: svc })
        }
        "xhttp" => {
            let path = path.unwrap_or_else(|| "/".into());
            let mode = p.s("xhttp-mode");
            let mut raw: Map = vec![("path".into(), Value::str(path.clone()))];
            if let Some(h) = &host {
                raw.push(("host".into(), Value::str(h.clone())));
            }
            if let Some(m) = &mode {
                raw.push(("mode".into(), Value::str(m.clone())));
            }
            xhttp_raw(p, &mut raw);
            Some(Transport::Xhttp {
                path,
                host,
                mode,
                raw: Value::Map(raw),
            })
        }
        other => return Err(format!("transport {other:?} is not supported")),
    })
}

/// A scalar in the type mihomo expects: numbers and booleans plain.
fn scalar(v: &str) -> Value {
    if v.parse::<i64>().is_ok() || parse_bool(v).is_some() {
        Value::plain(v)
    } else {
        Value::str(v)
    }
}

/// Loon `xhttp-*` parameters back to mihomo `xhttp-opts` keys.
fn xhttp_raw(p: &mut Params, raw: &mut Map) {
    use crate::output::loon::{XHTTP_MAIN, XHTTP_XMUX};
    for (mk, lk, _) in XHTTP_MAIN {
        if let Some(v) = p.take(lk) {
            raw.push((mk.to_string(), scalar(&v)));
        }
    }
    let headers: Map = p
        .take_all("xhttp-header")
        .iter()
        .filter_map(|h| h.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), Value::str(v.trim())))
        .collect();
    if !headers.is_empty() {
        raw.push(("headers".into(), Value::Map(headers)));
    }
    let mut reuse: Map = Vec::new();
    for (mk, lk) in XHTTP_XMUX {
        if let Some(v) = p.take(&format!("xhttp-xmux-{lk}")) {
            reuse.push((mk.to_string(), scalar(&v)));
        }
    }
    if !reuse.is_empty() {
        raw.push(("reuse-settings".into(), Value::Map(reuse)));
    }
    // independent download direction
    let mut dl: Map = Vec::new();
    let simple: &[(&str, &str)] = &[
        ("server", "xhttp-download-server"),
        ("port", "xhttp-download-port"),
        ("path", "xhttp-download-path"),
        ("host", "xhttp-download-host"),
        ("servername", "xhttp-download-sni"),
        ("tls", "xhttp-download-over-tls"),
        ("skip-cert-verify", "xhttp-download-skip-cert-verify"),
        ("fingerprint", "xhttp-download-tls-cert-sha256"),
        ("session-placement", "xhttp-download-session-id-placement"),
        ("session-key", "xhttp-download-session-id-key"),
        ("x-padding-bytes", "xhttp-download-padding-bytes"),
        ("x-padding-obfs-mode", "xhttp-download-padding-obfs-mode"),
        ("x-padding-placement", "xhttp-download-padding-placement"),
        ("x-padding-key", "xhttp-download-padding-key"),
        ("x-padding-header", "xhttp-download-padding-header"),
        ("x-padding-method", "xhttp-download-padding-method"),
    ];
    for (mk, lk) in simple {
        if let Some(v) = p.take(lk) {
            dl.push((mk.to_string(), scalar(&v)));
        }
    }
    if let Some(a) = p.take("xhttp-download-alpn") {
        dl.push(("alpn".into(), Value::seq_str(a.split(',').map(str::trim))));
    }
    if let Some(t) = p.take("xhttp-download-tls-profile") {
        let fp = match t.to_ascii_lowercase().as_str() {
            "chrome" | "chrome147" => Some("chrome"),
            "safari-ios18" | "safari-ios-26" => Some("safari"),
            _ => None,
        };
        if let Some(fp) = fp {
            dl.push(("client-fingerprint".into(), Value::str(fp)));
        }
    }
    if let Some(pk) = p.take("xhttp-download-public-key") {
        let mut r: Map = vec![("public-key".into(), Value::str(pk))];
        if let Some(sid) = p.take("xhttp-download-short-id") {
            r.push(("short-id".into(), Value::str(sid)));
        }
        dl.push(("reality-opts".into(), Value::Map(r)));
    }
    let dh: Map = p
        .take_all("xhttp-download-header")
        .iter()
        .filter_map(|h| h.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), Value::str(v.trim())))
        .collect();
    if !dh.is_empty() {
        dl.push(("headers".into(), Value::Map(dh)));
    }
    let mut dreuse: Map = Vec::new();
    for (mk, lk) in XHTTP_XMUX {
        if let Some(v) = p.take(&format!("xhttp-download-xmux-{lk}")) {
            dreuse.push((mk.to_string(), scalar(&v)));
        }
    }
    if !dreuse.is_empty() {
        dl.push(("reuse-settings".into(), Value::Map(dreuse)));
    }
    if !dl.is_empty() {
        raw.push(("download-settings".into(), Value::Map(dl)));
    }
}

fn parse_wireguard(
    name: &str,
    p: &mut Params,
    loc: &str,
    d: &mut Diagnostics,
) -> Result<Proxy, String> {
    let private_key = p.s("private-key").ok_or("missing private-key")?;
    let peers_raw = p.s("peers").ok_or("missing peers")?;
    let inner = peers_raw
        .trim()
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .ok_or("peers must be a [ ... ] list")?;
    let mut peers: Vec<Params> = Vec::new();
    for t in split_fields(inner) {
        let body = t
            .trim()
            .strip_prefix('{')
            .and_then(|x| x.strip_suffix('}'))
            .ok_or("each peer must be a { ... } object")?;
        peers.push(Params(
            split_fields(body).iter().filter_map(|x| kv_of(x)).collect(),
        ));
    }
    if peers.is_empty() {
        return Err("no peers".into());
    }
    let reserved = |v: Option<String>| -> Option<Vec<u8>> {
        let v = v?;
        let v = v.trim().trim_start_matches('[').trim_end_matches(']');
        v.split(',').map(|x| x.trim().parse().ok()).collect()
    };
    let ips = |v: Option<String>| -> Vec<String> {
        v.map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default()
    };
    let mut first = peers.remove(0);
    let (server, port) = first
        .s("endpoint")
        .as_deref()
        .and_then(endpoint)
        .ok_or("the first peer has no valid endpoint (host:port)")?;
    let mut wg = WireGuard {
        private_key,
        public_key: first.s("public-key").ok_or("peer without public-key")?,
        pre_shared_key: first.s("preshared-key"),
        ip: p.s("interface-ip"),
        ipv6: p.s("interface-ipv6"),
        allowed_ips: ips(first.s("allowed-ips")),
        reserved: reserved(first.s("reserved")),
        mtu: p.n("mtu").map(|n| n as u32),
        keepalive: p.n("keepalive").map(|n| n as u32),
        extra_peers: Vec::new(),
    };
    for (i, mut pe) in peers.into_iter().enumerate() {
        let Some((h, port)) = pe.s("endpoint").as_deref().and_then(endpoint) else {
            d.warn(
                Kind::FieldDropped,
                loc,
                Some("peers"),
                format!("peer #{} dropped: no valid endpoint", i + 2),
            );
            continue;
        };
        let Some(pk) = pe.s("public-key") else {
            d.warn(
                Kind::FieldDropped,
                loc,
                Some("peers"),
                format!("peer #{} dropped: no public-key", i + 2),
            );
            continue;
        };
        let mut m: Map = vec![
            ("server".into(), Value::str(h)),
            ("port".into(), Value::int(port as i64)),
            ("public-key".into(), Value::str(pk)),
        ];
        if let Some(k) = pe.s("preshared-key") {
            m.push(("pre-shared-key".into(), Value::str(k)));
        }
        let a = ips(pe.s("allowed-ips"));
        if !a.is_empty() {
            m.push(("allowed-ips".into(), Value::seq_str(a)));
        }
        if let Some(r) = reserved(pe.s("reserved")) {
            m.push((
                "reserved".into(),
                Value::Seq(r.into_iter().map(|x| Value::int(x as i64)).collect()),
            ));
        }
        wg.extra_peers.push(Value::Map(m));
    }
    if wg.ip.is_none() && wg.ipv6.is_none() {
        return Err("missing interface-ip / interface-ipv6".into());
    }
    let mut proxy = base_proxy(name, server, port, Protocol::WireGuard(wg));
    let dns: Vec<String> = [p.s("dns"), p.s("dnsv6")].into_iter().flatten().collect();
    if !dns.is_empty() {
        proxy.extra.push(("dns".into(), Value::seq_str(dns)));
    }
    Ok(proxy)
}

// ---------------------------------------------------------------- remote proxy / filter

fn remote_proxy_line(st: &mut State, l: &str, loc: &str, d: &mut Diagnostics) {
    let Some((name, rest)) = l.split_once('=') else {
        d.error(
            Kind::Invalid,
            loc,
            None,
            "subscription line without `name =`; skipped",
        );
        return;
    };
    let name = unquote(name);
    let ploc = format!("proxy-provider {name:?}");
    let toks = split_fields(rest);
    let url = unquote(&toks[0]);
    if !url.starts_with("http://") && !url.starts_with("https://") {
        d.error(
            Kind::Unsupported,
            &ploc,
            Some("url"),
            "dropped: only HTTP(S) subscriptions can be converted",
        );
        return;
    }
    if st.cfg.proxy_providers.iter().any(|(k, _)| *k == name) {
        d.warn(
            Kind::Invalid,
            &ploc,
            None,
            "duplicate subscription name; the later one was skipped",
        );
        return;
    }
    let mut p = Params(toks[1..].iter().filter_map(|t| kv_of(t)).collect());
    let mut m: Map = vec![
        ("type".into(), Value::str("http")),
        ("url".into(), Value::str(url)),
        ("interval".into(), Value::int(86400)),
    ];
    let mut ov: Map = Vec::new();
    for (lk, mk) in [
        ("udp", "udp"),
        ("fast-open", "tfo"),
        ("skip-cert-verify", "skip-cert-verify"),
    ] {
        if let Some(b) = p.take(lk).and_then(|v| parse_bool(&v)) {
            ov.push((mk.to_string(), Value::bool(b)));
        }
    }
    if !ov.is_empty() {
        m.push(("override".into(), Value::Map(ov)));
    }
    if let Some(sd) = p.s("server-dns") {
        st.server_dns.push((format!("subscription {name:?}"), sd));
    }
    if p.b("enabled") == Some(false) {
        d.warn(
            Kind::Approximated,
            &ploc,
            Some("enabled"),
            "this subscription is disabled in Loon but is converted as an active provider",
        );
    }
    if p.b("parser-enabled").or_else(|| p.b("parser-enable")) == Some(true)
        || p.take("parser-plugin").is_some()
    {
        d.warn(
            Kind::FieldDropped,
            &ploc,
            Some("parser-enabled"),
            "Loon resource parsers cannot run in other clients; the subscription is fetched as it is",
        );
    }
    p.take("argument");
    p.take("arguments");
    p.take("img-url");
    let rest: Vec<String> =
        p.0.iter()
            .filter(|(_, v)| !v.eq_ignore_ascii_case("default"))
            .map(|(k, _)| k.clone())
            .collect();
    if !rest.is_empty() {
        d.info(
            Kind::FieldDropped,
            &ploc,
            None,
            format!(
                "subscription options with no equivalent, not carried over: {}",
                rest.join(", ")
            ),
        );
    }
    d.info(
        Kind::Approximated,
        &ploc,
        Some("url"),
        "written as a proxy provider: the client downloads this URL itself, so it must serve a format that client reads (a Loon-only subscription will not load; providers often pick the format by User-Agent or a URL parameter)",
    );
    st.cfg.proxy_providers.push((name, Value::Map(m)));
}

fn filter_line(st: &mut State, l: &str, loc: &str, d: &mut Diagnostics) {
    let Some((name, rest)) = l.split_once('=') else {
        d.error(
            Kind::Invalid,
            loc,
            None,
            "filter line without `name =`; skipped",
        );
        return;
    };
    let name = unquote(name);
    let toks = split_fields(rest);
    let kind = unquote(&toks[0]);
    let mut subs = Vec::new();
    let mut keys = Vec::new();
    for t in &toks[1..] {
        match kv_of(t) {
            Some((k, v)) if k == "filterkey" => keys.push(v),
            Some((k, _)) => d.info(
                Kind::FieldDropped,
                group_loc(&name),
                Some(&k),
                "unknown filter parameter; ignored",
            ),
            None if !t.is_empty() => subs.push(unquote(t)),
            None => {}
        }
    }
    st.filters.push((name, kind, subs, keys, l.to_string()));
}

// ---------------------------------------------------------------- groups

fn group_line(st: &mut State, l: &str, loc: &str, d: &mut Diagnostics) {
    let Some((name, rest)) = l.split_once('=') else {
        d.error(
            Kind::Invalid,
            loc,
            None,
            "group line without `name =`; skipped",
        );
        return;
    };
    let name = unquote(name);
    let gloc = group_loc(&name);
    if st.cfg.groups.iter().any(|g| g.name == name) {
        d.warn(
            Kind::Invalid,
            &gloc,
            None,
            "duplicate group name; the later one was skipped",
        );
        return;
    }
    let toks = split_fields(rest);
    let ty = unquote(&toks[0]).to_ascii_lowercase();
    let mut members: Vec<String> = Vec::new();
    let mut params = Params(Vec::new());
    if ty == "ssid" {
        for t in &toks[1..] {
            if let Some((_, v)) = t.rsplit_once('=') {
                let v = unquote(v);
                if !members.contains(&v) {
                    members.push(v);
                }
            }
        }
    } else {
        for t in &toks[1..] {
            match kv_of(t) {
                Some(kv) => params.0.push(kv),
                None if !t.is_empty() => members.push(unquote(t)),
                None => {}
            }
        }
    }
    let kind = match ty.as_str() {
        "select" => GroupKind::Select,
        "url-test" => GroupKind::UrlTest,
        "fallback" => GroupKind::Fallback,
        "load-balance" => {
            let alg = params.s("algorithm").map(|a| a.to_ascii_lowercase());
            let strategy = match alg.as_deref() {
                None | Some("pcc") => "consistent-hashing",
                Some("round-robin") => "round-robin",
                Some(a) => {
                    d.info(
                        Kind::Approximated,
                        &gloc,
                        Some("algorithm"),
                        format!("{a:?} has no exact equivalent; written as round-robin"),
                    );
                    "round-robin"
                }
            };
            GroupKind::LoadBalance {
                strategy: Some(strategy.into()),
            }
        }
        "ssid" => {
            d.warn(
                Kind::Approximated,
                &gloc,
                Some("type"),
                "Loon's SSID group switches by Wi-Fi network; written as a select group of the same policies (default first)",
            );
            GroupKind::Select
        }
        other => {
            d.warn(
                Kind::Approximated,
                &gloc,
                Some("type"),
                format!("unknown Loon group type {other:?}; written as select"),
            );
            GroupKind::Select
        }
    };
    let mut g = new_group(name, kind);
    for m in members {
        let (pn, note) = policy_name(&m);
        if let Some(n) = note {
            d.info(Kind::Approximated, &gloc, Some("proxies"), n);
        }
        if !g.members.contains(&pn) {
            g.members.push(pn);
        }
    }
    if !matches!(g.kind, GroupKind::Select) {
        g.url = params.s("url");
        g.interval = params.n("interval");
        g.tolerance = params.n("tolerance");
        g.timeout = params.n("max-timeout").or_else(|| params.n("timeout"));
    }
    g.icon = params.s("img-url");
    let rest: Vec<String> = params.0.iter().map(|(k, _)| k.clone()).collect();
    if !rest.is_empty() {
        d.info(
            Kind::FieldDropped,
            &gloc,
            None,
            format!("no equivalent, not carried over: {}", rest.join(", ")),
        );
    }
    st.cfg.groups.push(g);
}

// ---------------------------------------------------------------- rules

/// Maps a parsed matcher to what other clients understand. Err names why
/// the rule cannot be carried over.
fn map_matcher(m: Matcher, notes: &mut Vec<String>) -> Result<Matcher, String> {
    use crate::output::loon::LAN_CIDRS;
    Ok(match m {
        Matcher::Other(t, v) => match t.as_str() {
            "PROTOCOL" => match v.to_ascii_uppercase().as_str() {
                "TCP" => Matcher::Network("tcp".into()),
                "UDP" => Matcher::Network("udp".into()),
                "QUIC" => {
                    notes.push("PROTOCOL,QUIC written as UDP to port 443 (QUIC is not detected outside Loon)".into());
                    Matcher::And(vec![
                        Matcher::Network("udp".into()),
                        Matcher::DstPort("443".into()),
                    ])
                }
                p => {
                    return Err(format!(
                        "PROTOCOL,{p} cannot be expressed outside Loon (only TCP, UDP and QUIC map to NETWORK rules)"
                    ));
                }
            },
            "URL-REGEX" | "USER-AGENT" => {
                return Err(format!(
                    "{t} needs Loon's HTTP inspection, which mihomo and sing-box do not have"
                ));
            }
            _ => return Err(format!("Loon rule type {t} is not supported")),
        },
        Matcher::Or(v) => {
            // the renderer's spellings of NETWORK and GEOIP,LAN
            let protos: Option<Vec<String>> = v
                .iter()
                .map(|x| match x {
                    Matcher::Other(t, p) if t == "PROTOCOL" => Some(p.to_ascii_uppercase()),
                    _ => None,
                })
                .collect();
            if let Some(ps) = &protos {
                let mut s = ps.clone();
                s.sort();
                if s == ["HTTP", "HTTPS", "TCP"] {
                    return Ok(Matcher::Network("tcp".into()));
                }
                if s == ["QUIC", "STUN", "UDP"] {
                    return Ok(Matcher::Network("udp".into()));
                }
            }
            let cidrs: Option<Vec<&str>> = v
                .iter()
                .map(|x| match x {
                    Matcher::IpCidr(c) => Some(c.as_str()),
                    _ => None,
                })
                .collect();
            if cidrs.is_some_and(|c| {
                c.len() == LAN_CIDRS.len() && LAN_CIDRS.iter().all(|l| c.contains(l))
            }) {
                return Ok(Matcher::Geoip("LAN".into()));
            }
            Matcher::Or(
                v.into_iter()
                    .map(|x| map_matcher(x, notes))
                    .collect::<Result<_, _>>()?,
            )
        }
        Matcher::And(v) => Matcher::And(
            v.into_iter()
                .map(|x| map_matcher(x, notes))
                .collect::<Result<_, _>>()?,
        ),
        Matcher::Not(x) => Matcher::Not(Box::new(map_matcher(*x, notes)?)),
        Matcher::RuleSet(_) | Matcher::Geosite(_) | Matcher::SubRule(..) => {
            return Err("not a Loon rule type".into());
        }
        other => other,
    })
}

fn rule_line(st: &mut State, l: &str, d: &mut Diagnostics) {
    let idx = st.local_rules.len() + st.final_rule.is_some() as usize;
    let up = l.to_ascii_uppercase();
    let text = if up.starts_with("AND,") || up.starts_with("OR,") || up.starts_with("NOT,") {
        l.replace('"', "")
    } else {
        split_fields(l)
            .iter()
            .map(|t| unquote(t))
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut r = match parse_rule(&text) {
        Ok(r) => r,
        Err(e) => {
            d.error(
                Kind::Invalid,
                rule_loc(idx, l),
                None,
                format!("rule skipped: {e}"),
            );
            return;
        }
    };
    r.raw = l.to_string();
    let (pn, note) = policy_name(&r.target);
    if let Some(n) = note {
        d.info(Kind::Approximated, rule_loc(idx, l), None, n);
    }
    r.target = pn;
    if r.matcher == Matcher::Match {
        if st.final_rule.is_some() {
            d.warn(
                Kind::Invalid,
                rule_loc(idx, l),
                None,
                "a second FINAL rule was ignored",
            );
        } else {
            st.final_rule = Some(r);
        }
        return;
    }
    if st.final_rule.is_some() {
        d.info(
            Kind::Repaired,
            rule_loc(idx, l),
            None,
            "rule after FINAL kept before it (Loon requires FINAL last)",
        );
    }
    let mut notes = Vec::new();
    match map_matcher(r.matcher.clone(), &mut notes) {
        Ok(m) => {
            for n in notes {
                d.info(Kind::Approximated, rule_loc(idx, l), None, n);
            }
            r.matcher = m;
            st.local_rules.push(r);
        }
        Err(e) => d.error(
            Kind::Unsupported,
            rule_loc(idx, l),
            None,
            format!("rule dropped: {e}"),
        ),
    }
}

fn remote_rule_line(st: &mut State, l: &str, loc: &str, d: &mut Diagnostics) {
    let toks = split_fields(l);
    let url = unquote(&toks[0]);
    let mut p = Params(toks[1..].iter().filter_map(|t| kv_of(t)).collect());
    let policy = p.s("policy");
    let tag = p.s("tag");
    let enabled = p.b("enabled");
    let rloc = format!("remote rule {}", tag.as_deref().unwrap_or(&url));
    if !url.starts_with("http://") && !url.starts_with("https://") {
        d.error(
            Kind::Unsupported,
            &rloc,
            None,
            "dropped: only HTTP(S) rule lists can be converted (local files are not available)",
        );
        return;
    }
    let Some(policy) = policy else {
        d.error(Kind::Invalid, &rloc, Some("policy"), "dropped: no policy");
        return;
    };
    if enabled == Some(false) {
        d.info(
            Kind::FieldDropped,
            &rloc,
            Some("enabled"),
            "disabled in Loon; not converted",
        );
        return;
    }
    let rest: Vec<String> = p.0.iter().map(|(k, _)| k.clone()).collect();
    if !rest.is_empty() {
        d.info(
            Kind::FieldDropped,
            &rloc,
            None,
            format!("no equivalent, not carried over: {}", rest.join(", ")),
        );
    }
    // provider name: the tag, else the file name
    let base = tag.clone().unwrap_or_else(|| {
        url.split(['?', '#'])
            .next()
            .unwrap_or(&url)
            .rsplit('/')
            .next()
            .unwrap_or("remote")
            .split('.')
            .next()
            .unwrap_or("remote")
            .to_string()
    });
    let base = if base.is_empty() {
        "remote".to_string()
    } else {
        base
    };
    let mut name = base.clone();
    let mut k = 2;
    while st.cfg.rule_providers.iter().any(|r| r.name == name) {
        name = format!("{base} {k}");
        k += 1;
    }
    let _ = loc;
    st.cfg.rule_providers.push(RuleProvider {
        name: name.clone(),
        kind: "http".into(),
        behavior: "classical".into(),
        format: Some("text".into()),
        url: Some(url),
        path: None,
        interval: Some(86400),
        proxy: None,
        payload: Vec::new(),
        extra: Vec::new(),
    });
    let (pn, note) = policy_name(&policy);
    if let Some(n) = note {
        d.info(Kind::Approximated, &rloc, Some("policy"), n);
    }
    st.remote_rules.push(Rule {
        matcher: Matcher::RuleSet(name),
        target: pn,
        no_resolve: false,
        src: false,
        raw: l.to_string(),
    });
}

// ---------------------------------------------------------------- host

fn host_line(st: &mut State, l: &str, d: &mut Diagnostics) {
    let Some((k, v)) = l.split_once('=') else {
        return;
    };
    let key = k.trim().to_string();
    let v = v.trim();
    let hloc = "hosts";
    if key.to_ascii_lowercase().starts_with("ssid:") {
        d.info(
            Kind::FieldDropped,
            hloc,
            Some(&key),
            "per-Wi-Fi DNS servers have no equivalent; not converted",
        );
        return;
    }
    if let Some(list) = v.strip_prefix("server:") {
        let mut out = Vec::new();
        for s in dns_list(list) {
            match dns_to_mihomo(&s) {
                Ok(x) => out.push(x),
                Err(e) => d.warn(
                    Kind::FieldDropped,
                    "dns",
                    Some("nameserver-policy"),
                    format!("{key}: {e}"),
                ),
            }
        }
        if !out.is_empty() {
            st.cfg
                .dns
                .get_or_insert_with(Dns::default)
                .nameserver_policy
                .push((loon_pattern(&key), out));
        }
        return;
    }
    if v.starts_with("ip-mode:") {
        d.info(
            Kind::FieldDropped,
            hloc,
            Some(&key),
            "per-domain IP mode has no equivalent; not converted",
        );
        return;
    }
    let toks = split_fields(v);
    let addrs: Vec<String> = unquote(&toks[0])
        .split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect();
    if toks.len() > 1 {
        d.info(
            Kind::FieldDropped,
            hloc,
            Some(&key),
            format!(
                "options not carried over: {}",
                toks[1..]
                    .iter()
                    .map(|t| t.split('=').next().unwrap_or(""))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
    if addrs.is_empty() {
        return;
    }
    st.cfg.hosts.push((key, addrs));
}

// ---------------------------------------------------------------- resolve

fn finish(mut st: State, d: &mut Diagnostics) -> Option<Config> {
    crate::names::rename_duplicates(&mut st.cfg.proxies, d);
    // DNS
    let convert = |list: &[String], field: &str, d: &mut Diagnostics| -> Vec<String> {
        let mut out = Vec::new();
        for s in list {
            match dns_to_mihomo(s) {
                Ok(x) if !out.contains(&x) => out.push(x),
                Ok(_) => {}
                Err(e) => d.warn(
                    Kind::FieldDropped,
                    "dns",
                    Some(field),
                    format!("server dropped: {e}"),
                ),
            }
        }
        out
    };
    let plain = convert(&st.plain_dns, "dns-server", d);
    let enc = convert(&st.enc_dns, "doh-server", d);
    if !plain.is_empty() || !enc.is_empty() || !st.fake_ip_filter.is_empty() {
        let dns = st.cfg.dns.get_or_insert_with(Dns::default);
        dns.enable = true;
        dns.enhanced_mode = Some("fake-ip".into());
        if enc.is_empty() {
            dns.nameserver = plain;
        } else {
            dns.nameserver = enc;
            dns.default_nameserver = plain.into_iter().filter(|s| s != "system").collect();
            d.info(
                Kind::Approximated,
                "dns",
                None,
                "Loon prefers its encrypted servers and falls back to the plain ones; the encrypted servers are the nameservers and the plain IPs bootstrap them",
            );
        }
        dns.fake_ip_filter = std::mem::take(&mut st.fake_ip_filter);
    } else if let Some(dns) = &mut st.cfg.dns {
        dns.enable = true;
    }
    // node DNS (server-dns, subscription [DNS])
    let mut node_dns: Vec<Vec<String>> = Vec::new();
    for (_, v) in &st.server_dns {
        let l = convert(&dns_list(v), "server-dns", d);
        if !l.is_empty() && !node_dns.contains(&l) {
            node_dns.push(l);
        }
    }
    let sub = convert(&st.sub_dns, "[DNS]", d);
    if !sub.is_empty() && !node_dns.contains(&sub) {
        node_dns.push(sub);
    }
    match node_dns.len() {
        0 => {}
        1 => {
            let total = st.cfg.proxies.len() + st.cfg.proxy_providers.len();
            let with = st.server_dns.len();
            let dns = st.cfg.dns.get_or_insert_with(|| Dns {
                enable: true,
                ..Default::default()
            });
            dns.proxy_server_nameserver = node_dns.remove(0);
            if with != total && !st.server_dns.is_empty() {
                d.info(
                    Kind::Approximated,
                    "dns",
                    Some("proxy-server-nameserver"),
                    format!("server-dns was set on {with} of {total} nodes/subscriptions; it now resolves every node address"),
                );
            }
        }
        n => d.warn(
            Kind::FieldDropped,
            "dns",
            Some("server-dns"),
            format!("nodes use {n} different server-dns lists; other clients take one list for all node addresses, so none was carried over"),
        ),
    }
    // hosts: `x` + `*.x` with the same addresses is mihomo's `+.x`
    let hosts = std::mem::take(&mut st.cfg.hosts);
    let mut merged: Vec<(String, Vec<String>)> = Vec::new();
    for (k, v) in &hosts {
        if let Some(rest) = k.strip_prefix("*.")
            && hosts.iter().any(|(a, b)| a == rest && b == v)
        {
            continue;
        }
        if hosts.iter().any(|(a, b)| a == &format!("*.{k}") && b == v) {
            merged.push((format!("+.{k}"), v.clone()));
        } else {
            merged.push((k.clone(), v.clone()));
        }
    }
    st.cfg.hosts = merged;
    if let Some(dns) = &mut st.cfg.dns {
        let fp = std::mem::take(&mut dns.fake_ip_filter);
        for p in fp {
            if !dns.fake_ip_filter.contains(&p) {
                dns.fake_ip_filter.push(p);
            }
        }
        let pol = std::mem::take(&mut dns.nameserver_policy);
        for (k, v) in pol {
            if !dns
                .nameserver_policy
                .iter()
                .any(|(a, b)| a == &k && b == &v)
            {
                dns.nameserver_policy.push((k, v));
            }
        }
    }
    if !st.general_dropped.is_empty() {
        d.info(
            Kind::FieldDropped,
            "general",
            None,
            format!(
                "Loon app settings with no equivalent, not carried over: {}",
                st.general_dropped.join(", ")
            ),
        );
    }
    if st.cfg.tun.is_some() {
        d.info(
            Kind::Approximated,
            "tun",
            None,
            "Loon always runs as a TUN; its hijack-dns / bypass-tun settings are kept but TUN is left off (turn it on in the target client if wanted)",
        );
    }
    for (sec, n) in &st.out_of_scope {
        d.warn(
            Kind::Unsupported,
            format!("[{sec}]"),
            None,
            format!("{n} line(s) not converted: Loon rewrites, scripts, plugins and MITM are out of scope"),
        );
    }

    let providers: Vec<String> = st
        .cfg
        .proxy_providers
        .iter()
        .map(|(k, _)| k.clone())
        .collect();
    let is_node = |n: &str, cfg: &Config| cfg.proxies.iter().any(|p| p.name == n);

    // proxy chains -> a copy of the last hop dialing through the earlier ones
    for (name, hops, udp, raw) in std::mem::take(&mut st.chains) {
        let gloc = group_loc(&name);
        if hops.len() < 2 {
            d.error(
                Kind::Invalid,
                &gloc,
                None,
                format!("proxy chain dropped: needs two or more nodes ({raw})"),
            );
            continue;
        }
        if let Some(bad) = hops.iter().find(|h| !is_node(h, &st.cfg)) {
            d.error(
                Kind::Unsupported,
                &gloc,
                None,
                format!("proxy chain dropped: {bad:?} is not a node (only nodes can be chained)"),
            );
            continue;
        }
        if is_node(&name, &st.cfg) || st.cfg.groups.iter().any(|g| g.name == name) {
            d.error(
                Kind::Invalid,
                &gloc,
                None,
                "proxy chain dropped: its name is already used",
            );
            continue;
        }
        // the hops in between get free names, so the chain stays linked
        let mut names = crate::names::Names::new(
            st.cfg
                .proxies
                .iter()
                .map(|p| p.name.as_str())
                .chain(st.cfg.groups.iter().map(|g| g.name.as_str()))
                .chain([name.as_str()]),
        );
        let mut prev = hops[0].clone();
        for (k, h) in hops.iter().enumerate().skip(1) {
            let mut copy = st
                .cfg
                .proxies
                .iter()
                .find(|p| &p.name == h)
                .cloned()
                .unwrap();
            copy.name = if k + 1 == hops.len() {
                name.clone()
            } else {
                names.claim(&format!("{name} ({})", k + 1))
            };
            copy.dial.detour = Some(prev.clone());
            if !udp {
                copy.udp = Some(false);
            }
            prev = copy.name.clone();
            st.cfg.proxies.push(copy);
        }
        d.info(
            Kind::Approximated,
            &gloc,
            None,
            format!(
                "proxy chain written as node {name:?}: a copy of {:?} that dials through {}",
                hops.last().unwrap(),
                hops[..hops.len() - 1].join(" -> ")
            ),
        );
    }

    // remote filters -> select groups over their subscriptions
    for (name, kind, subs, keys, _raw) in std::mem::take(&mut st.filters) {
        let gloc = group_loc(&name);
        if st.cfg.groups.iter().any(|g| g.name == name) || is_node(&name, &st.cfg) {
            d.warn(
                Kind::Invalid,
                &gloc,
                None,
                "filter name already used; the filter was skipped",
            );
            continue;
        }
        let mut g = new_group(name.clone(), GroupKind::Select);
        for s in &subs {
            if providers.contains(s) {
                g.use_providers.push(s.clone());
            } else if is_node(s, &st.cfg) {
                g.members.push(s.clone());
            } else {
                d.warn(
                    Kind::FieldDropped,
                    &gloc,
                    Some("use"),
                    format!("{s:?} is not a subscription or node; ignored"),
                );
            }
        }
        if subs.is_empty() {
            g.include_all = true;
        }
        let k = kind.to_ascii_lowercase();
        match k.as_str() {
            "nameregex" => {
                if !keys.is_empty() {
                    g.filter = Some(keys.join("|"));
                }
            }
            "namekeyword" => {
                let alts: Vec<String> = keys
                    .iter()
                    .flat_map(|k| k.split(','))
                    .map(str::trim)
                    .filter(|k| !k.is_empty())
                    .map(regex::escape)
                    .collect();
                if !alts.is_empty() {
                    g.filter = Some(alts.join("|"));
                }
            }
            "nodeselect" => d.warn(
                Kind::Approximated,
                &gloc,
                None,
                "Loon's NodeSelect filter keeps nodes picked in the app, which the file does not record; written as a select group of every node in the subscription",
            ),
            other => d.warn(
                Kind::Approximated,
                &gloc,
                None,
                format!("unknown filter type {other:?}; written as a select group of every node in the subscription"),
            ),
        }
        if g.members.is_empty() && g.use_providers.is_empty() && !g.include_all {
            d.error(
                Kind::Unsupported,
                &gloc,
                None,
                "filter dropped: none of its subscriptions exist",
            );
            continue;
        }
        st.cfg.groups.push(g);
    }

    // group members that name a subscription become `use`
    let test_url = st.test_url.clone();
    for g in &mut st.cfg.groups {
        let mut keep = Vec::new();
        for m in std::mem::take(&mut g.members) {
            if providers.contains(&m) && !g.use_providers.contains(&m) {
                g.use_providers.push(m);
            } else {
                keep.push(m);
            }
        }
        g.members = keep;
        if !matches!(g.kind, GroupKind::Select) && g.url.is_none() {
            g.url = test_url.clone();
        }
    }

    // rules: local, then remote (Loon's order), then FINAL
    st.cfg.rules = std::mem::take(&mut st.local_rules);
    st.cfg.rules.append(&mut st.remote_rules);
    if let Some(f) = st.final_rule.take() {
        st.cfg.rules.push(f);
    }

    // Loon's built-in PROXY policy picks an available node
    let names_proxy = |n: &str| n == "PROXY";
    let uses_proxy = st
        .cfg
        .groups
        .iter()
        .any(|g| g.members.iter().any(|m| names_proxy(m)))
        || st.cfg.rules.iter().any(|r| names_proxy(&r.target));
    let defined = st.cfg.groups.iter().any(|g| g.name == "PROXY") || is_node("PROXY", &st.cfg);
    if uses_proxy && !defined {
        let mut g = new_group("PROXY".into(), GroupKind::Select);
        g.include_all = true;
        st.cfg.groups.push(g);
        d.info(
            Kind::Approximated,
            group_loc("PROXY"),
            None,
            "Loon's built-in PROXY policy is written as a select group of every node and subscription",
        );
    }

    let c = st.cfg;
    if c.proxies.is_empty()
        && c.groups.is_empty()
        && c.proxy_providers.is_empty()
        && c.rules.is_empty()
    {
        return None;
    }
    Some(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_quotes_and_peers() {
        assert_eq!(
            split_fields(r#"a, "b,c", d="e=f", peers=[{x=1,y="2,3"},{z=[1,2]}]"#),
            vec![
                "a",
                "\"b,c\"",
                "d=\"e=f\"",
                "peers=[{x=1,y=\"2,3\"},{z=[1,2]}]"
            ]
        );
    }

    #[test]
    fn lowercase_and_loose_forms() {
        let mut d = Diagnostics::default();
        let (p, _) = parse_node(
            "a",
            r#"shadowsocks, 1.2.3.4, 8388, aes-128-gcm, "pa=ss", fast-open=false, udp=true"#,
            &mut d,
        )
        .unwrap();
        assert!(
            matches!(p.protocol, Protocol::Shadowsocks { ref password, .. } if password == "pa=ss")
        );
        assert_eq!(p.udp, Some(true));
        let (p, _) = parse_node(
            "b",
            "https,h.example,443,over-tls=true,sni=\"h.example\"",
            &mut d,
        )
        .unwrap();
        assert!(matches!(
            p.protocol,
            Protocol::Http {
                user: None,
                password: None,
                ..
            }
        ));
        assert_eq!(p.tls.unwrap().sni.as_deref(), Some("h.example"));
        let (p, _) = parse_node("c", r#"socks5,h,1080,"u","p",udp=true"#, &mut d).unwrap();
        assert!(matches!(p.protocol, Protocol::Socks5 { user: Some(ref u), .. } if u == "u"));
    }

    #[test]
    fn protocol_rules() {
        let mut n = Vec::new();
        assert_eq!(
            map_matcher(Matcher::Other("PROTOCOL".into(), "udp".into()), &mut n).unwrap(),
            Matcher::Network("udp".into())
        );
        assert!(map_matcher(Matcher::Other("URL-REGEX".into(), "x".into()), &mut n).is_err());
        assert!(map_matcher(Matcher::Other("PROTOCOL".into(), "STUN".into()), &mut n).is_err());
    }

    #[test]
    fn detects() {
        assert!(detect("[Remote Proxy]\na = https://x\n"));
        assert!(detect("a = shadowsocks,1.2.3.4,1,aes-128-gcm,\"p\"\n"));
        assert!(!detect(
            "a = ss, 1.2.3.4, 1, encrypt-method=aes-128-gcm, password=p\n"
        ));
        assert!(!detect("proxies:\n  - name: a\n"));
        assert!(!detect(
            "shadowsocks=1.2.3.4:443, method=aes-128-gcm, password=p, tag=a\n"
        ));
    }
}

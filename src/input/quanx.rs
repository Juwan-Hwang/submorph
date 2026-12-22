//! Quantumult X input: `[server_local]`-style node lines on their own (a QX
//! node subscription) or a whole configuration file.
//!
//! Follows the official sample configuration by crossutility
//! (<https://github.com/crossutility/Quantumult-X/blob/master/sample.conf>).
//! Sections that are out of scope (rewrite, scripts, MitM, HTTP backend) are
//! reported, not converted.

use crate::diag::{Diagnostics, Kind, group_loc, proxy_loc};
use crate::model::*;
use crate::value::{Map, Value};

const NODE_TYPES: &[&str] = &[
    "shadowsocks",
    "vmess",
    "vless",
    "trojan",
    "http",
    "socks5",
    "anytls",
    "hysteria2",
    "mieru",
];

const SECTIONS: &[&str] = &[
    "[general]",
    "[dns]",
    "[policy]",
    "[server_local]",
    "[server_remote]",
    "[filter_local]",
    "[filter_remote]",
    "[rewrite_local]",
    "[rewrite_remote]",
    "[task_local]",
    "[http_backend]",
    "[mitm]",
];

fn is_comment(l: &str) -> bool {
    l.is_empty() || l.starts_with(';') || l.starts_with('#') || l.starts_with("//")
}

/// True when a line looks like a QX node: `type=host:port, ..., tag=name`.
pub fn is_server_line(line: &str) -> bool {
    let Some((ty, rest)) = line.split_once('=') else {
        return false;
    };
    let ty = ty.trim().to_ascii_lowercase();
    if !NODE_TYPES.contains(&ty.as_str()) {
        return false;
    }
    let Some((hp, more)) = rest.split_once(',') else {
        return false;
    };
    let hp = hp.trim();
    hp.rsplit_once(':')
        .is_some_and(|(h, p)| !h.is_empty() && p.trim().parse::<u16>().is_ok())
        && more.contains('=')
}

/// True when the text is a Quantumult X config or node list. Section names
/// are lowercase with underscores, unlike Surge and Loon.
pub fn detect(text: &str) -> bool {
    let mut servers = 0usize;
    let mut other = 0usize;
    for l in text.lines().map(str::trim) {
        if is_comment(l) {
            continue;
        }
        if [
            "[server_local]",
            "[server_remote]",
            "[filter_local]",
            "[filter_remote]",
        ]
        .contains(&l)
        {
            return true;
        }
        if is_server_line(l) {
            servers += 1;
        } else if !l.starts_with('[') {
            other += 1;
        }
    }
    servers > 0 && servers >= other
}

/// Splits a line into trimmed `key=value` pairs (keys lowercased). A token
/// without `=` continues the previous value (`require-devices=ID1, ID2`,
/// `port-hopping=443, 20000-50000`).
fn kv_pairs(s: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for tok in s.split(',') {
        let tok = tok.trim();
        if tok.is_empty() {
            continue;
        }
        match tok.split_once('=') {
            Some((k, v)) => out.push((k.trim().to_ascii_lowercase(), v.trim().to_string())),
            None => match out.last_mut() {
                Some((_, v)) => {
                    v.push(',');
                    v.push_str(tok);
                }
                None => out.push((tok.to_ascii_lowercase(), String::new())),
            },
        }
    }
    out
}

struct Kv(Vec<(String, String)>);

impl Kv {
    fn take(&mut self, k: &str) -> Option<String> {
        let i = self.0.iter().position(|(x, _)| x == k)?;
        Some(self.0.remove(i).1)
    }
    fn flag(&mut self, k: &str) -> Option<bool> {
        self.take(k).map(|v| v.eq_ignore_ascii_case("true"))
    }
}

/// Decodes `tls-alpn` (hex ALPN extension body, `:` separators allowed).
pub fn alpn_from_hex(h: &str) -> Option<Vec<String>> {
    let h: String = h
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    // Slicing below assumes one byte per character.
    if h.len() % 2 != 0 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).ok())
        .collect();
    let bytes = bytes?;
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let n = bytes[i] as usize;
        let s = bytes.get(i + 1..i + 1 + n)?;
        out.push(String::from_utf8(s.to_vec()).ok()?);
        i += 1 + n;
    }
    Some(out)
}

/// Parses one `[server_local]` line.
pub fn parse_server_line(line: &str, d: &mut Diagnostics) -> Result<Proxy, String> {
    let mut pairs = kv_pairs(line);
    if pairs.is_empty() {
        return Err("empty line".into());
    }
    let (ty, hp) = pairs.remove(0);
    let (host, port) = hp
        .rsplit_once(':')
        .ok_or_else(|| format!("{hp:?} is not host:port"))?;
    let port: u16 = port
        .trim()
        .parse()
        .map_err(|_| format!("bad port in {hp:?}"))?;
    let server = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if server.is_empty() {
        return Err("no server address".into());
    }
    let mut kv = Kv(pairs);
    let name = kv
        .take("tag")
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| format!("{ty} {hp}"));
    let loc = proxy_loc(&name);
    let tfo = kv.flag("fast-open");
    let udp = kv.flag("udp-relay");
    let obfs = kv.take("obfs").map(|o| o.to_ascii_lowercase());
    let obfs_host = kv.take("obfs-host");
    let obfs_uri = kv.take("obfs-uri");
    let over_tls = kv.flag("over-tls") == Some(true);
    let tls_host = kv.take("tls-host");
    // providers also write the SNI as tls-host next to obfs=over-tls/wss
    let obfs_sni = obfs_host.clone().or_else(|| tls_host.clone());

    // TLS settings, read once and used when the node runs TLS
    let verify = kv.take("tls-verification");
    let insecure = match verify.as_deref() {
        None => Some(true),
        Some(v) if v.eq_ignore_ascii_case("false") => Some(true),
        Some(v) if v.eq_ignore_ascii_case("true") => Some(false),
        Some(v) => {
            d.info(
                Kind::FieldDropped,
                &loc,
                Some("tls-verification"),
                format!("verification against the name {v:?} is kept as plain verification"),
            );
            Some(false)
        }
    };
    let cert_fp = kv.take("tls-cert-sha256");
    if kv.take("tls-pubkey-sha256").is_some() {
        d.warn(
            Kind::FieldDropped,
            &loc,
            Some("tls-pubkey-sha256"),
            "public-key pinning has no equivalent in the IR; the certificate chain is checked instead",
        );
    }
    let alpn = match kv.take("tls-alpn") {
        Some(h) => alpn_from_hex(&h).unwrap_or_else(|| {
            d.warn(
                Kind::FieldDropped,
                &loc,
                Some("tls-alpn"),
                "not a valid hex ALPN list; dropped",
            );
            Vec::new()
        }),
        None => Vec::new(),
    };
    let reality = kv.take("reality-base64-pubkey").map(|public_key| Reality {
        public_key,
        short_id: kv.take("reality-hex-shortid").unwrap_or_default(),
    });
    kv.take("reality-hex-shortid");
    let make_tls = |sni: Option<String>| Tls {
        enabled: true,
        sni,
        insecure: if cert_fp.is_some() || reality.is_some() {
            None
        } else {
            insecure
        },
        alpn: alpn.clone(),
        cert_fingerprint: cert_fp.clone(),
        reality: reality.clone(),
        ..Default::default()
    };
    let ws = |path: &Option<String>, host: &Option<String>| Transport::Ws {
        path: path.clone().unwrap_or_else(|| "/".into()),
        host: host.clone(),
        headers: Vec::new(),
        max_early_data: None,
        early_data_header: None,
    };

    let mut tls: Option<Tls> = None;
    let mut transport: Option<Transport> = None;
    let protocol = match ty.as_str() {
        "shadowsocks" => {
            let cipher = kv.take("method").ok_or("missing method")?;
            let password = kv.take("password").ok_or("missing password")?;
            if let Some(proto) = kv.take("ssr-protocol") {
                Protocol::ShadowsocksR {
                    cipher,
                    password,
                    obfs: obfs.clone().unwrap_or_else(|| "plain".into()),
                    obfs_param: obfs_host.clone(),
                    protocol: proto,
                    protocol_param: kv.take("ssr-protocol-param"),
                }
            } else {
                let plugin = match obfs.as_deref() {
                    None => None,
                    Some(m @ ("http" | "tls")) => {
                        if obfs_uri.is_some() {
                            d.info(
                                Kind::FieldDropped,
                                &loc,
                                Some("obfs-uri"),
                                "simple-obfs has no request path in the IR; dropped",
                            );
                        }
                        Some(SsPlugin::Obfs {
                            mode: m.to_string(),
                            host: obfs_host.clone(),
                        })
                    }
                    Some(m @ ("ws" | "wss")) => Some(SsPlugin::V2ray {
                        mode: "websocket".into(),
                        tls: m == "wss",
                        host: obfs_host.clone(),
                        path: obfs_uri.clone(),
                        mux: None,
                        skip_cert_verify: if m == "wss" { insecure } else { None },
                    }),
                    Some("over-tls") => {
                        d.warn(
                            Kind::Approximated,
                            &loc,
                            Some("obfs"),
                            "shadowsocks over TLS is kept, but only Quantumult X output can express it",
                        );
                        tls = Some(make_tls(obfs_sni.clone()));
                        None
                    }
                    Some(o) => return Err(format!("shadowsocks obfs {o:?} is not supported")),
                };
                let (uot, uot_v) = match kv.take("udp-over-tcp").as_deref() {
                    None | Some("false") => (None, None),
                    Some("sp.v1") => (Some(true), Some(1)),
                    Some("sp.v2") => (Some(true), Some(2)),
                    Some(v) => {
                        d.warn(
                            Kind::FieldDropped,
                            &loc,
                            Some("udp-over-tcp"),
                            format!("{v:?} is the ShadowsocksR-python UDP-over-TCP, which other clients do not speak; dropped"),
                        );
                        (None, None)
                    }
                };
                Protocol::Shadowsocks {
                    cipher,
                    password,
                    plugin,
                    udp_over_tcp: uot,
                    udp_over_tcp_version: uot_v,
                }
            }
        }
        "vmess" | "vless" => {
            let method = kv.take("method").unwrap_or_else(|| "none".into());
            let uuid = kv.take("password").ok_or("missing password (UUID)")?;
            match obfs.as_deref() {
                None => {}
                Some("over-tls") => tls = Some(make_tls(obfs_sni.clone())),
                Some("ws") => transport = Some(ws(&obfs_uri, &obfs_host)),
                Some("wss") => {
                    transport = Some(ws(&obfs_uri, &obfs_host));
                    tls = Some(make_tls(obfs_sni.clone()));
                }
                Some("http") => {
                    transport = Some(Transport::Http {
                        method: None,
                        paths: obfs_uri.iter().cloned().collect(),
                        hosts: obfs_host.iter().cloned().collect(),
                        headers: Vec::new(),
                    })
                }
                Some(o) => return Err(format!("{ty} obfs {o:?} is not supported")),
            }
            if ty == "vmess" {
                let aead = kv.flag("aead");
                if aead == Some(false) {
                    d.info(
                        Kind::Approximated,
                        &loc,
                        Some("aead"),
                        "aead=false written as legacy VMess (alterId 1)",
                    );
                }
                let security = match method.to_ascii_lowercase().as_str() {
                    "chacha20-ietf-poly1305" => "chacha20-poly1305".to_string(),
                    m => m.to_string(),
                };
                Protocol::Vmess {
                    uuid,
                    alter_id: if aead == Some(false) { 1 } else { 0 },
                    security,
                    global_padding: None,
                    authenticated_length: None,
                    packet_encoding: None,
                }
            } else {
                Protocol::Vless {
                    uuid,
                    flow: kv.take("vless-flow"),
                    packet_encoding: None,
                    encryption: None,
                }
            }
        }
        "trojan" => {
            let password = kv.take("password").ok_or("missing password")?;
            match obfs.as_deref() {
                Some("wss") => {
                    transport = Some(ws(&obfs_uri, &obfs_host));
                    tls = Some(make_tls(obfs_sni.clone()));
                }
                None => {
                    if !over_tls {
                        d.warn(
                            Kind::Repaired,
                            &loc,
                            Some("over-tls"),
                            "trojan without over-tls; TLS enabled, as every other client requires",
                        );
                    }
                    tls = Some(make_tls(tls_host.clone()));
                }
                Some(o) => return Err(format!("trojan obfs {o:?} is not supported")),
            }
            Protocol::Trojan { password }
        }
        "http" | "socks5" => {
            if over_tls {
                tls = Some(make_tls(tls_host.clone()));
            }
            let user = kv.take("username");
            let password = kv.take("password");
            if ty == "http" {
                Protocol::Http {
                    user,
                    password,
                    headers: Vec::new(),
                }
            } else {
                Protocol::Socks5 { user, password }
            }
        }
        "anytls" => {
            tls = Some(make_tls(tls_host.clone()));
            Protocol::AnyTls {
                password: kv.take("password").ok_or("missing password")?,
                idle_session_check_interval: None,
                idle_session_timeout: None,
                min_idle_session: None,
            }
        }
        "hysteria2" => {
            if kv.take("gecko-password").is_some() {
                return Err(
                    "Gecko obfuscation is specific to Quantumult X; no other client can connect"
                        .into(),
                );
            }
            tls = Some(make_tls(tls_host.clone()));
            let salamander = kv.take("salamander-password");
            Protocol::Hysteria2 {
                password: kv.take("password").ok_or("missing password")?,
                ports: kv.take("port-hopping").map(|p| p.replace(' ', "")),
                hop_interval: kv
                    .take("port-hopping-interval")
                    .and_then(|v| v.parse().ok()),
                obfs: salamander.as_ref().map(|_| "salamander".to_string()),
                obfs_password: salamander,
                up: None,
                down: kv.take("download-bandwidth").map(|b| format!("{b} Mbps")),
            }
        }
        "mieru" => {
            if over_tls {
                tls = Some(make_tls(tls_host.clone()));
            }
            kv.take("udp-over-tcp");
            Protocol::Mieru {
                user: kv.take("username").ok_or("missing username")?,
                password: kv.take("password").ok_or("missing password")?,
                transport: Some("TCP".into()),
                port_range: None,
                multiplexing: None,
            }
        }
        other => return Err(format!("unknown node type {other:?}")),
    };
    // deprecated or local-only keys: no meaning to carry
    kv.take("tls13");
    let mut dropped: Vec<String> = Vec::new();
    for (k, _) in kv.0.drain(..) {
        dropped.push(k);
    }
    if !dropped.is_empty() {
        d.info(
            Kind::FieldDropped,
            &loc,
            None,
            format!("no equivalent in the IR: {}", dropped.join(", ")),
        );
    }
    Ok(Proxy {
        name,
        server,
        port,
        protocol,
        transport,
        tls,
        udp,
        dial: Dial {
            tfo,
            ..Default::default()
        },
        extra: Vec::new(),
        variants: None,
    })
}

/// Maps a QX policy name to the IR form.
fn policy_name(p: &str) -> String {
    match p.trim().to_ascii_lowercase().as_str() {
        "direct" => "DIRECT".into(),
        "reject" | "reject-200" | "reject-img" | "reject-dict" | "reject-array"
        | "reject-no-drop" => "REJECT".into(),
        _ => p.trim().to_string(),
    }
}

/// Name of the group standing in for QX's built-in `proxy` policy.
const BUILTIN_PROXY: &str = "proxy";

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

fn parse_policy(line: &str, d: &mut Diagnostics) -> Result<Group, String> {
    let (kind, rest) = line.split_once('=').ok_or("no `type =`")?;
    let kind = kind.trim().to_ascii_lowercase();
    let mut toks = rest.split(',').map(str::trim).filter(|t| !t.is_empty());
    let name = toks.next().ok_or("no policy name")?.to_string();
    let loc = group_loc(&name);
    let gk = match kind.as_str() {
        "static" => GroupKind::Select,
        "available" => GroupKind::Fallback,
        "round-robin" => GroupKind::LoadBalance {
            strategy: Some("round-robin".into()),
        },
        "dest-hash" => GroupKind::LoadBalance {
            strategy: Some("consistent-hashing".into()),
        },
        "url-latency-benchmark" => GroupKind::UrlTest,
        "ssid" => {
            d.warn(
                Kind::Approximated,
                &loc,
                Some("type"),
                "ssid (network-dependent) policy written as a manual select of its candidates",
            );
            GroupKind::Select
        }
        other => return Err(format!("unknown policy type {other:?}")),
    };
    let mut g = new_group(name, gk);
    const PARAMS: &[&str] = &[
        "img-url",
        "resource-tag-regex",
        "server-tag-regex",
        "check-interval",
        "alive-checking",
        "tolerance",
    ];
    let mut resource_re: Option<String> = None;
    for t in toks {
        let param = t
            .split_once('=')
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .filter(|(k, _)| PARAMS.contains(&k.as_str()));
        match param {
            Some((k, v)) => match k.as_str() {
                "img-url" => g.icon = Some(v),
                "server-tag-regex" => {
                    g.filter = Some(v);
                    g.include_all_proxies = true;
                }
                "resource-tag-regex" => resource_re = Some(v),
                "check-interval" => g.interval = v.parse().ok(),
                "alive-checking" => g.lazy = Some(!v.eq_ignore_ascii_case("true")),
                "tolerance" => g.tolerance = v.parse().ok(),
                _ => {}
            },
            None => {
                // ssid entries are `SSID:member`
                let m = if kind == "ssid" {
                    t.rsplit_once(':').map(|(_, m)| m).unwrap_or(t)
                } else {
                    t
                };
                let m = policy_name(m);
                if !g.members.contains(&m) {
                    g.members.push(m);
                }
            }
        }
    }
    if let Some(r) = resource_re {
        g.extra.push(("x-resource-tag-regex".into(), Value::str(r)));
    }
    Ok(g)
}

/// Converts a QX filter type and value to a matcher.
fn filter_matcher(ty: &str, v: &str) -> Result<Matcher, String> {
    let v = v.to_string();
    Ok(match ty.to_ascii_lowercase().as_str() {
        "host" | "domain" => Matcher::Domain(v),
        "host-suffix" | "domain-suffix" => Matcher::DomainSuffix(v),
        "host-keyword" | "domain-keyword" => Matcher::DomainKeyword(v),
        "host-wildcard" | "domain-wildcard" => Matcher::DomainWildcard(v),
        "ip-cidr" | "ip6-cidr" | "ip-cidr6" => Matcher::IpCidr(v),
        "geoip" => Matcher::Geoip(v.to_ascii_uppercase()),
        "ip-asn" => Matcher::IpAsn(v),
        "user-agent" => {
            return Err(
                "user-agent rules have no equivalent in mihomo or sing-box; dropped".into(),
            );
        }
        other => return Err(format!("unknown filter type {other:?}")),
    })
}

fn parse_filter_local(line: &str, d: &mut Diagnostics, loc: &str) -> Result<Rule, String> {
    let toks: Vec<&str> = line.split(',').map(str::trim).collect();
    if toks
        .first()
        .is_some_and(|t| t.eq_ignore_ascii_case("final"))
    {
        let target = policy_name(toks.get(1).ok_or("final without a policy")?);
        return Ok(Rule {
            matcher: Matcher::Match,
            raw: format!("MATCH,{target}"),
            target,
            no_resolve: false,
            src: false,
        });
    }
    if toks.len() < 3 {
        return Err("expected `type, value, policy`".into());
    }
    let matcher = filter_matcher(toks[0], toks[1])?;
    let target = policy_name(toks[2]);
    let mut no_resolve = false;
    for opt in &toks[3..] {
        if opt.eq_ignore_ascii_case("no-resolve") {
            no_resolve = true;
        } else if !opt.is_empty() {
            d.info(
                Kind::FieldDropped,
                loc,
                None,
                format!("option {opt:?} (interface selection) has no equivalent; dropped"),
            );
        }
    }
    let mut r = Rule {
        matcher,
        target,
        no_resolve,
        src: false,
        raw: String::new(),
    };
    r.raw = crate::output::mihomo::rule_text(&r);
    Ok(r)
}

/// The Clash build of a blackmatrix7 Quantumult X list (same repository layout).
fn blackmatrix7_clash(url: &str) -> Option<String> {
    if !url.contains("ios_rule_script") {
        return None;
    }
    let i = url.find("/rule/QuantumultX/")?;
    let rest = &url[i + "/rule/QuantumultX/".len()..];
    let (name, file) = rest.split_once('/')?;
    if name.is_empty() || file.is_empty() || file.contains('/') {
        return None;
    }
    Some(format!("{}/rule/Clash/{name}/{name}.list", &url[..i]))
}

/// Parses a Quantumult X config or a bare list of node lines.
pub fn parse(text: &str, d: &mut Diagnostics) -> Option<Config> {
    let mut cfg = Config {
        source: SourceFormat::QuantumultX,
        ..Default::default()
    };
    let has_sections = text.lines().any(|l| SECTIONS.contains(&l.trim()));
    let mut section = if has_sections {
        String::new()
    } else {
        "[server_local]".to_string()
    };
    let mut check_url: Option<String> = None;
    let mut dns: Option<Dns> = None;
    let mut local_rules: Vec<Rule> = Vec::new();
    let mut final_rule: Option<Rule> = None;
    let mut remote_first: Vec<Rule> = Vec::new();
    let mut remote_last: Vec<Rule> = Vec::new();
    let mut out_of_scope: Vec<String> = Vec::new();
    let mut resource_groups: Vec<(String, GroupKind, Option<String>)> = Vec::new();

    for (i, raw) in text.lines().enumerate() {
        let l = raw.trim().trim_start_matches('\u{feff}');
        let loc = format!("input line {}", i + 1);
        if is_comment(l) {
            continue;
        }
        if l.starts_with('[') && l.ends_with(']') {
            section = l.to_ascii_lowercase();
            continue;
        }
        match section.as_str() {
            "[server_local]" => match parse_server_line(l, d) {
                Ok(p) => cfg.proxies.push(p),
                Err(e) => {
                    let ty = l.split('=').next().unwrap_or("").trim();
                    d.error(Kind::Invalid, loc, None, format!("{ty} node skipped: {e}"));
                }
            },
            "[policy]" => match parse_policy(l, d) {
                Ok(g) => {
                    if cfg.groups.iter().any(|x| x.name == g.name) {
                        d.warn(
                            Kind::Invalid,
                            group_loc(&g.name),
                            None,
                            "duplicate policy name; the later one was skipped",
                        );
                    } else {
                        cfg.groups.push(g);
                    }
                }
                Err(e) => d.error(Kind::Invalid, loc, None, format!("policy skipped: {e}")),
            },
            "[general]" => {
                let Some((k, v)) = l.split_once('=') else {
                    continue;
                };
                let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
                match k.as_str() {
                    "server_check_url" => check_url = Some(v.to_string()),
                    "dns_exclusion_list" => {
                        let dn = dns.get_or_insert_with(new_dns);
                        for e in v.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                            dn.fake_ip_filter.push(match e.strip_prefix("*.") {
                                Some(x) => format!("+.{x}"),
                                None => e.to_string(),
                            });
                        }
                    }
                    _ => d.info(
                        Kind::FieldDropped,
                        "general",
                        Some(&k),
                        "Quantumult X app setting with no equivalent; dropped",
                    ),
                }
            }
            "[dns]" => parse_dns_line(l, dns.get_or_insert_with(new_dns), &mut cfg.hosts, d),
            "[server_remote]" => {
                let mut toks = l.splitn(2, ',');
                let url = toks.next().unwrap_or("").trim().to_string();
                let mut kv = Kv(kv_pairs(toks.next().unwrap_or("")));
                if kv.take("enabled").is_some_and(|e| e == "false") {
                    d.info(
                        Kind::Unsupported,
                        &loc,
                        None,
                        "disabled server resource skipped",
                    );
                    continue;
                }
                let tag = kv.take("tag").unwrap_or_else(|| format!("remote{}", i + 1));
                let mut m: Map = vec![
                    ("type".into(), Value::str("http")),
                    ("url".into(), Value::str(url)),
                ];
                if let Some(n) = kv
                    .take("update-interval")
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    m.push(("interval".into(), Value::int(n as i64)));
                }
                d.info(
                    Kind::Approximated,
                    format!("proxy-provider {tag:?}"),
                    None,
                    "server resource kept as a remote provider; mihomo reads Clash YAML and share-link lists, not Quantumult X server lines",
                );
                if let Some(kind) = kv.take("as-policy") {
                    let gk = match kind.as_str() {
                        "available" => GroupKind::Fallback,
                        "round-robin" => GroupKind::LoadBalance {
                            strategy: Some("round-robin".into()),
                        },
                        "url-latency-benchmark" => GroupKind::UrlTest,
                        _ => GroupKind::Select,
                    };
                    resource_groups.push((tag.clone(), gk, kv.take("img-url")));
                }
                cfg.proxy_providers.push((tag, Value::Map(m)));
            }
            "[filter_local]" => match parse_filter_local(l, d, &loc) {
                Ok(r) if r.matcher == Matcher::Match => final_rule = Some(r),
                Ok(r) => local_rules.push(r),
                Err(e) => d.warn(Kind::Unsupported, loc, None, format!("rule skipped: {e}")),
            },
            "[filter_remote]" => {
                let mut toks = l.splitn(2, ',');
                let url = toks.next().unwrap_or("").trim().to_string();
                let mut kv = Kv(kv_pairs(toks.next().unwrap_or("")));
                if kv.take("enabled").is_some_and(|e| e == "false") {
                    d.info(
                        Kind::Unsupported,
                        &loc,
                        None,
                        "disabled filter list skipped",
                    );
                    continue;
                }
                let inserted = kv.flag("inserted-resource") == Some(true);
                let tag = kv.take("tag").unwrap_or_else(|| format!("filter{}", i + 1));
                let Some(policy) = kv.take("force-policy").map(|p| policy_name(&p)) else {
                    d.error(
                        Kind::Unsupported,
                        &loc,
                        None,
                        "filter list without force-policy skipped: its lines name their own policies, which other clients cannot read from a list",
                    );
                    continue;
                };
                let rule = |matcher: Matcher, raw: String| Rule {
                    matcher,
                    target: policy.clone(),
                    no_resolve: false,
                    src: false,
                    raw,
                };
                let r = match url.as_str() {
                    "FILTER_LAN" => {
                        rule(Matcher::Geoip("LAN".into()), format!("GEOIP,LAN,{policy}"))
                    }
                    "FILTER_REGION" => {
                        let cc = if tag.len() == 2 {
                            tag.to_ascii_uppercase()
                        } else {
                            "CN".into()
                        };
                        d.warn(
                            Kind::Approximated,
                            &loc,
                            None,
                            format!("built-in region filter written as GEOIP,{cc}"),
                        );
                        rule(Matcher::Geoip(cc.clone()), format!("GEOIP,{cc},{policy}"))
                    }
                    _ => {
                        let mut name = tag.clone();
                        while cfg.rule_providers.iter().any(|p| p.name == name) {
                            name.push('_');
                        }
                        let src = match blackmatrix7_clash(&url) {
                            Some(c) => {
                                d.info(
                                    Kind::Approximated,
                                    format!("rule-provider {name:?}"),
                                    Some("url"),
                                    format!(
                                        "uses the Clash build of the same blackmatrix7 list: {c}"
                                    ),
                                );
                                c
                            }
                            None => {
                                d.warn(
                                    Kind::Approximated,
                                    format!("rule-provider {name:?}"),
                                    None,
                                    "kept as a classical text list; it is written in Quantumult X syntax (HOST, HOST-SUFFIX...), which mihomo and sing-box do not read",
                                );
                                url.clone()
                            }
                        };
                        cfg.rule_providers.push(RuleProvider {
                            name: name.clone(),
                            kind: "http".into(),
                            behavior: "classical".into(),
                            format: Some("text".into()),
                            url: Some(src),
                            path: None,
                            interval: kv
                                .take("update-interval")
                                .and_then(|v| v.parse::<i64>().ok())
                                .filter(|v| *v > 0)
                                .map(|v| v as u64),
                            proxy: None,
                            payload: Vec::new(),
                            extra: Vec::new(),
                        });
                        rule(
                            Matcher::RuleSet(name.clone()),
                            format!("RULE-SET,{name},{policy}"),
                        )
                    }
                };
                if inserted {
                    remote_first.push(r);
                } else {
                    remote_last.push(r);
                }
            }
            "" => d.info(Kind::Invalid, loc, None, "line before any section skipped"),
            s => {
                if !out_of_scope.contains(&s.to_string()) {
                    out_of_scope.push(s.to_string());
                }
            }
        }
    }
    crate::names::rename_duplicates(&mut cfg.proxies, d);
    for s in out_of_scope {
        d.info(
            Kind::Unsupported,
            s,
            None,
            "rewrite, script, MitM and HTTP-backend sections are out of scope for subscription conversion; not converted",
        );
    }

    // server resources declared with as-policy become groups
    for (tag, kind, icon) in resource_groups {
        if cfg.groups.iter().any(|g| g.name == tag) {
            continue;
        }
        let mut g = new_group(tag.clone(), kind);
        g.use_providers.push(tag);
        g.icon = icon;
        cfg.groups.push(g);
    }
    // resource-tag-regex selects remote resources by tag
    let providers: Vec<String> = cfg.proxy_providers.iter().map(|(k, _)| k.clone()).collect();
    for g in &mut cfg.groups {
        let Some(i) = g
            .extra
            .iter()
            .position(|(k, _)| k == "x-resource-tag-regex")
        else {
            continue;
        };
        let (_, v) = g.extra.remove(i);
        let pat = v.as_string().unwrap_or_default();
        match regex::Regex::new(&pat) {
            Ok(re) => {
                g.use_providers
                    .extend(providers.iter().filter(|p| re.is_match(p)).cloned());
                // server-tag-regex then applies to resource nodes, not local ones
                if g.use_providers.is_empty() {
                    d.warn(
                        Kind::FieldDropped,
                        group_loc(&g.name),
                        Some("resource-tag-regex"),
                        format!("{pat:?} matches no server resource"),
                    );
                } else {
                    g.include_all_proxies = false;
                }
            }
            Err(e) => d.warn(
                Kind::FieldDropped,
                group_loc(&g.name),
                Some("resource-tag-regex"),
                format!("regex not understood ({e}); dropped"),
            ),
        }
    }
    if let Some(u) = check_url {
        for g in &mut cfg.groups {
            if matches!(
                g.kind,
                GroupKind::UrlTest | GroupKind::Fallback | GroupKind::LoadBalance { .. }
            ) && g.url.is_none()
            {
                g.url = Some(u.clone());
            }
        }
    }
    cfg.rules = remote_first;
    cfg.rules.extend(local_rules);
    cfg.rules.extend(remote_last);
    if let Some(f) = final_rule {
        cfg.rules.push(f);
    }
    // the built-in `proxy` policy, when referenced, becomes a selector of everything
    let uses_proxy = cfg.rules.iter().any(|r| r.target == BUILTIN_PROXY)
        || cfg
            .groups
            .iter()
            .any(|g| g.members.iter().any(|m| m == BUILTIN_PROXY));
    if uses_proxy && !cfg.groups.iter().any(|g| g.name == BUILTIN_PROXY) {
        let mut g = new_group(BUILTIN_PROXY.into(), GroupKind::Select);
        g.members = cfg
            .groups
            .iter()
            .map(|g| g.name.clone())
            .chain(cfg.proxies.iter().map(|p| p.name.clone()))
            .collect();
        g.use_providers = providers;
        g.members.push("DIRECT".into());
        d.info(
            Kind::Approximated,
            group_loc(BUILTIN_PROXY),
            None,
            "Quantumult X's built-in `proxy` policy written as a selector of every policy and node",
        );
        cfg.groups.insert(0, g);
    }
    cfg.dns = dns;
    if cfg.proxies.is_empty() && cfg.groups.is_empty() && cfg.proxy_providers.is_empty() {
        return None;
    }
    Some(cfg)
}

fn new_dns() -> Dns {
    Dns {
        enable: true,
        enhanced_mode: Some("fake-ip".into()),
        ..Default::default()
    }
}

/// `/domain/value` of a per-domain DNS line.
fn split_domain(v: &str) -> Option<(String, String)> {
    let rest = v.strip_prefix('/')?;
    let (dom, val) = rest.split_once('/')?;
    let dom = match dom.strip_prefix("*.") {
        Some(x) => format!("+.{x}"),
        None => dom.to_string(),
    };
    Some((dom, val.to_string()))
}

fn parse_dns_line(
    l: &str,
    dns: &mut Dns,
    hosts: &mut Vec<(String, Vec<String>)>,
    d: &mut Diagnostics,
) {
    let (k, v) = match l.split_once('=') {
        Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim()),
        None => (l.trim().to_ascii_lowercase(), ""),
    };
    // trailing `excluded_ssids=` / `included_ssids=` parameters
    let mut vals: Vec<&str> = Vec::new();
    for t in v.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        if t.contains("_ssids=") {
            d.info(
                Kind::FieldDropped,
                "dns",
                Some(&k),
                format!("Wi-Fi condition {t:?} dropped; the server is always used"),
            );
        } else {
            vals.push(t);
        }
    }
    let unbracket = |s: &str| -> String {
        // `[v6]:53` stays as is; a bare `[v6]` loses its brackets
        if s.starts_with('[') && s.ends_with(']') {
            s[1..s.len() - 1].to_string()
        } else {
            s.to_string()
        }
    };
    match k.as_str() {
        "no-ipv6" => dns.ipv6 = Some(false),
        "prefer-doh3" => dns.prefer_h3 = Some(true),
        "server" | "doh-server" | "doq-server" => {
            for s in vals {
                let (dom, val) = match split_domain(s) {
                    Some((dm, vl)) => (Some(dm), vl),
                    None => (None, s.to_string()),
                };
                let server = if val.eq_ignore_ascii_case("system") {
                    "system".to_string()
                } else if k == "server" {
                    unbracket(&val)
                } else {
                    val
                };
                match dom {
                    Some(dm) => match dns.nameserver_policy.iter_mut().find(|(p, _)| *p == dm) {
                        Some((_, list)) => list.push(server),
                        None => dns.nameserver_policy.push((dm, vec![server])),
                    },
                    None => dns.nameserver.push(server),
                }
            }
        }
        "address" | "alias" => {
            for s in vals {
                if let Some((dm, val)) = split_domain(s) {
                    hosts.push((dm, vec![unbracket(&val)]));
                }
            }
        }
        other => d.info(
            Kind::FieldDropped,
            "dns",
            Some(other),
            "no equivalent; dropped",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpn_round_trip() {
        assert_eq!(
            alpn_from_hex("02:68:32:08:68:74:74:70:2f:31:2e:31").unwrap(),
            vec!["h2".to_string(), "http/1.1".to_string()]
        );
        assert!(alpn_from_hex("0568").is_none());
        // non-ASCII must not be sliced inside a character
        assert!(alpn_from_hex("0é6").is_none());
        assert!(alpn_from_hex("+168").is_none());
    }

    #[test]
    fn detects_qx_but_not_surge() {
        assert!(detect(
            "vmess=example.com:443, method=none, password=u, obfs=over-tls, tag=a\n"
        ));
        assert!(detect("[general]\n[server_local]\n"));
        assert!(!detect(
            "[Proxy]\nA = vmess, example.com, 443, username=u\n"
        ));
        assert!(!detect("proxies:\n  - {name: a}\n"));
        assert!(!detect("trojan://pw@example.com:443#a\n"));
    }
}

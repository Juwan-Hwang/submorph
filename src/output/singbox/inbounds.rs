//! sing-box inbounds: mihomo's port settings, `tun`, `listeners` and
//! `tunnels`.
//!
//! A listener or tunnel that names a `proxy` (or a listener that names a
//! sub-rule with `rule`) is bound to it by route rules matching the inbound's
//! tag, which the caller places ahead of every other rule, as mihomo routes
//! such traffic before its rule list.

use super::{DIRECT, obj, opt_b, opt_n, opt_s, strs};
use crate::diag::{Diagnostics, Kind};
use crate::model::*;
use crate::value::{Map, Value, get, take};
use crate::{ConvertOptions, SingBoxVersion};
use serde_json::{Value as J, json};
use std::collections::{HashMap, HashSet};

/// Inbounds and what routing needs to know about them.
#[derive(Default)]
pub(super) struct Inbounds {
    pub list: Vec<J>,
    /// Rules that send an inbound's traffic to its own policy, with the
    /// location to report them under. They match before the rule list.
    pub rules: Vec<(String, Rule)>,
    /// Inbound tags by mihomo inbound type (`MIXED`, `SOCKS5`...), for `IN-TYPE`.
    pub by_type: HashMap<&'static str, Vec<String>>,
    /// `hijack-dns` route rules for TUN listeners bound to a policy, which
    /// go before [`Inbounds::rules`]: mihomo answers a TUN's DNS before the
    /// listener's `proxy` or `rule` sees it.
    pub hijack: Vec<J>,
}

/// mihomo settings outside the typed IR that decide the inbounds.
#[derive(Default)]
pub(super) struct Sources<'a> {
    pub listeners: Option<&'a Value>,
    pub tunnels: Option<&'a Value>,
    /// mihomo `authentication` (`user:pass` strings).
    pub authentication: Option<&'a Value>,
}

/// mihomo listener types that have a sing-box inbound, with the `IN-TYPE`
/// name each one matches.
const LISTENER_TYPES: &[(&str, &str, &str)] = &[
    // (mihomo listener type, sing-box inbound type, IN-TYPE)
    ("mixed", "mixed", "MIXED"),
    ("http", "http", "HTTP"),
    ("socks", "socks", "SOCKS5"),
    ("redir", "redirect", "REDIR"),
    ("tproxy", "tproxy", "TPROXY"),
    ("tun", "tun", "TUN"),
    ("tunnel", "direct", "TUNNEL"),
    ("shadowsocks", "shadowsocks", "SHADOWSOCKS"),
    ("vmess", "vmess", "VMESS"),
    // listener/inbound/naive.go (mihomo v1.19.36); constant/metadata.go:178
    ("naive", "naive", "NAIVE"),
];

/// Methods the sing-box Shadowsocks inbound accepts.
const SS_METHODS: &[&str] = &[
    "none",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

struct Builder<'d> {
    d: &'d mut Diagnostics,
    out: Inbounds,
    tags: HashSet<String>,
    /// Users from `authentication`, for the HTTP/SOCKS/mixed inbounds.
    users: Option<Vec<J>>,
    /// The sing-box release written for.
    version: SingBoxVersion,
}

pub(super) fn build(
    cfg: &Config,
    src: &Sources,
    opts: &ConvertOptions,
    d: &mut Diagnostics,
) -> Inbounds {
    let mut b = Builder {
        d,
        out: Inbounds::default(),
        tags: HashSet::new(),
        users: None,
        version: opts.sing_box_version,
    };
    if let Some(v) = src.authentication {
        b.users = Some(b.authentication(v));
    }
    let g = &cfg.general;
    let listen = if g.allow_lan == Some(true) {
        g.bind_address
            .clone()
            .filter(|b| b != "*")
            .unwrap_or_else(|| "::".into())
    } else {
        "127.0.0.1".into()
    };
    for (ty, tag, in_type, port) in [
        ("mixed", "mixed-in", "MIXED", g.mixed_port),
        ("http", "http-in", "HTTP", g.http_port),
        ("socks", "socks-in", "SOCKS5", g.socks_port),
        ("redirect", "redir-in", "REDIR", g.redir_port),
        ("tproxy", "tproxy-in", "TPROXY", g.tproxy_port),
    ] {
        if let Some(p) = port {
            let tag = b.claim_tag(tag, "inbounds");
            let mut ib = json!({"type": ty, "tag": tag, "listen": listen, "listen_port": p});
            b.add_users(&mut ib, ty, None);
            b.push(in_type, ib);
        }
    }
    if let Some(t) = cfg.tun.as_ref().filter(|t| t.enable) {
        let tag = b.claim_tag("tun-in", "tun");
        b.push("TUN", tun(t, &tag));
    }
    let configured = !b.out.list.is_empty() || src.listeners.is_some() || src.tunnels.is_some();
    if let Some(v) = src.listeners {
        b.listeners(v);
    }
    if let Some(v) = src.tunnels {
        b.tunnels(v);
    }
    if b.out.list.is_empty() && opts.add_defaults {
        let why = if configured {
            "none of the input's listening ports could be converted"
        } else {
            "the input has no listening ports"
        };
        b.d.info(
            Kind::Repaired,
            "inbounds",
            None,
            format!("{why}; added a mixed inbound on 127.0.0.1:7890"),
        );
        let tag = b.claim_tag("mixed-in", "inbounds");
        let mut ib =
            json!({"type": "mixed", "tag": tag, "listen": "127.0.0.1", "listen_port": 7890});
        b.add_users(&mut ib, "mixed", None);
        b.push("MIXED", ib);
    }
    b.out
}

/// The sing-box TUN inbound for mihomo's `tun` settings.
fn tun(t: &Tun, tag: &str) -> J {
    let mut addr: Vec<String> = t
        .inet4_address
        .iter()
        .chain(t.inet6_address.iter())
        .cloned()
        .collect();
    if addr.is_empty() {
        addr = vec!["172.19.0.1/30".into(), "fdfe:dcba:9876::1/126".into()];
    }
    let stack = t.stack.as_deref().map(|s| s.to_ascii_lowercase());
    obj(vec![
        ("type", json!("tun")),
        ("tag", json!(tag)),
        ("interface_name", opt_s(&t.device)),
        ("address", json!(addr)),
        ("mtu", opt_n(t.mtu)),
        ("auto_route", json!(t.auto_route.unwrap_or(true))),
        ("strict_route", opt_b(t.strict_route)),
        ("stack", opt_s(&stack)),
        ("route_address", strs(&t.route_address)),
        ("route_exclude_address", strs(&t.route_exclude_address)),
    ])
}

/// `host:port`, `[v6]:port` or `:port` (all addresses) to its parts.
fn split_host_port(s: &str) -> Option<(String, u16)> {
    let (host, port) = s.trim().rsplit_once(':')?;
    let port = port.parse::<u16>().ok().filter(|&p| p > 0)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host = if host.is_empty() { "::" } else { host };
    Some((host.to_string(), port))
}

/// `[tcp, udp]`, `tcp/udp` or `tcp` to sing-box's `network` (unset for both).
fn network(v: Option<&Value>) -> Result<J, String> {
    let Some(v) = v else { return Ok(J::Null) };
    let list: Vec<String> = match v.as_text() {
        Some(s) => s.split(['/', ',']).map(str::to_string).collect(),
        None => v.as_str_list(),
    };
    let (mut tcp, mut udp) = (false, false);
    for n in &list {
        match n.trim().to_ascii_lowercase().as_str() {
            "tcp" => tcp = true,
            "udp" => udp = true,
            "" => {}
            other => return Err(format!("unknown network {other:?}")),
        }
    }
    Ok(match (tcp, udp) {
        (true, false) => json!("tcp"),
        (false, true) => json!("udp"),
        _ => J::Null,
    })
}

fn str_of(m: &mut Map, k: &str) -> Option<String> {
    take(m, k)
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
}

impl Builder<'_> {
    /// Reserves an inbound tag, renaming it (and reporting at `loc`) when
    /// another inbound already has it.
    fn claim_tag(&mut self, want: &str, loc: &str) -> String {
        let mut tag = want.to_string();
        let mut n = 2;
        while !self.tags.insert(tag.clone()) {
            tag = format!("{want}-{n}");
            n += 1;
        }
        if tag != want {
            self.d.warn(
                Kind::Renamed,
                loc,
                Some("name"),
                format!("another inbound is already named {want:?}; renamed to {tag:?}"),
            );
        }
        tag
    }

    /// Adds an inbound whose tag was claimed with `claim_tag`.
    fn push(&mut self, in_type: &'static str, ib: J) {
        let tag = ib["tag"].as_str().unwrap_or_default().to_string();
        self.out.by_type.entry(in_type).or_default().push(tag);
        self.out.list.push(ib);
    }

    /// mihomo `authentication: ["user:pass", ...]` to sing-box users.
    fn authentication(&mut self, v: &Value) -> Vec<J> {
        let mut users = Vec::new();
        for s in v.as_str_list() {
            match s.split_once(':') {
                Some((u, p)) if !u.is_empty() => {
                    users.push(json!({"username": u, "password": p}));
                }
                _ => self.d.warn(
                    Kind::Invalid,
                    "general",
                    Some("authentication"),
                    format!("entry {s:?} is not user:password; skipped"),
                ),
            }
        }
        users
    }

    /// Sets `users` on an HTTP/SOCKS/mixed inbound: the listener's own
    /// `users` when given (an empty list turns authentication off, as in
    /// mihomo), else the global `authentication`.
    fn add_users(&mut self, ib: &mut J, ty: &str, own: Option<Vec<J>>) {
        if !matches!(ty, "mixed" | "http" | "socks") {
            return;
        }
        let users = own.or_else(|| self.users.clone()).unwrap_or_default();
        if !users.is_empty() {
            ib["users"] = J::Array(users);
        }
    }

    fn tunnels(&mut self, v: &Value) {
        let Some(items) = v.as_seq() else {
            self.d.error(
                Kind::Invalid,
                "tunnels",
                None,
                "`tunnels` is not a list; dropped",
            );
            return;
        };
        for (i, item) in items.iter().enumerate() {
            let loc = format!("tunnels[{i}]");
            let parsed = match item {
                Value::Map(m) => Ok((
                    get(m, "network").cloned(),
                    get(m, "address").and_then(Value::as_string),
                    get(m, "target").and_then(Value::as_string),
                    get(m, "proxy").and_then(Value::as_string),
                )),
                _ => match item.as_text() {
                    // network,address,target[,proxy]
                    Some(s) => {
                        let f: Vec<&str> = s.split(',').map(str::trim).collect();
                        if (3..=4).contains(&f.len()) {
                            Ok((
                                Some(Value::str(f[0])),
                                Some(f[1].to_string()),
                                Some(f[2].to_string()),
                                f.get(3).map(|p| p.to_string()),
                            ))
                        } else {
                            Err("expected network,address,target[,proxy]".to_string())
                        }
                    }
                    None => Err("entry is neither a string nor a mapping".to_string()),
                },
            };
            let built = parsed.and_then(|(net, addr, target, proxy)| {
                let (listen, port) = addr
                    .as_deref()
                    .and_then(split_host_port)
                    .ok_or("`address` is not host:port")?;
                let (to, to_port) = target
                    .as_deref()
                    .and_then(split_host_port)
                    .ok_or("`target` is not host:port")?;
                let ib = obj(vec![
                    ("type", json!("direct")),
                    ("tag", json!("")),
                    ("network", network(net.as_ref())?),
                    ("listen", json!(listen)),
                    ("listen_port", json!(port)),
                    ("override_address", json!(to)),
                    ("override_port", json!(to_port)),
                ]);
                Ok::<_, String>((ib, proxy))
            });
            match built {
                Ok((mut ib, proxy)) => {
                    let tag = self.claim_tag(&format!("tunnel-{}", i + 1), &loc);
                    ib["tag"] = json!(tag);
                    self.push("TUNNEL", ib);
                    // mihomo sends a tunnel without `proxy` through its rules
                    if let Some(p) = proxy {
                        self.bind(&loc, Matcher::InName(tag.clone()), p);
                    }
                }
                Err(e) => self
                    .d
                    .error(Kind::Invalid, loc, None, format!("tunnel dropped: {e}")),
            }
        }
    }

    /// Routes an inbound's traffic matching `m` (which names the inbound) to `target`.
    fn bind(&mut self, loc: &str, m: Matcher, target: String) {
        let raw = match &m {
            Matcher::InName(tag) => format!("IN-NAME,{tag},{target}"),
            Matcher::SubRule(cond, sub) => match &**cond {
                Matcher::InName(tag) => format!("SUB-RULE,(IN-NAME,{tag}),{sub}"),
                _ => String::new(),
            },
            _ => String::new(),
        };
        self.out.rules.push((
            loc.to_string(),
            Rule {
                matcher: m,
                target,
                no_resolve: false,
                src: false,
                raw,
            },
        ));
    }

    fn listeners(&mut self, v: &Value) {
        let Some(items) = v.as_seq() else {
            self.d.error(
                Kind::Invalid,
                "listeners",
                None,
                "`listeners` is not a list; dropped",
            );
            return;
        };
        for (i, item) in items.iter().enumerate() {
            let Some(m) = item.as_map() else {
                self.d.error(
                    Kind::Invalid,
                    format!("listeners[{i}]"),
                    None,
                    "entry is not a mapping; dropped",
                );
                continue;
            };
            self.listener(i, m.clone());
        }
    }

    fn listener(&mut self, i: usize, mut m: Map) {
        let name = str_of(&mut m, "name").unwrap_or_else(|| format!("listener-{}", i + 1));
        let loc = format!("listener {name:?}");
        let ty = str_of(&mut m, "type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let Some(&(_, sb_type, in_type)) = LISTENER_TYPES.iter().find(|(t, ..)| *t == ty) else {
            self.d.error(
                Kind::Unsupported,
                &loc,
                Some("type"),
                format!("dropped: {ty:?} listeners are not converted to sing-box inbounds"),
            );
            return;
        };
        let port = take(&mut m, "port").and_then(|v| v.as_u64());
        let listen = str_of(&mut m, "listen").unwrap_or_else(|| "0.0.0.0".into());
        let proxy = str_of(&mut m, "proxy");
        let rule = str_of(&mut m, "rule");
        let mut dns = Vec::new();
        let ib = if ty == "tun" {
            let (ib, d) = self.tun_listener(
                std::mem::take(&mut m),
                &loc,
                proxy.is_some() || rule.is_some(),
            );
            dns = d;
            Ok(ib)
        } else {
            match port.and_then(|p| u16::try_from(p).ok()).filter(|&p| p > 0) {
                Some(port) => self.port_listener(&ty, sb_type, &listen, port, &mut m, &loc),
                None => Err("`port` is missing or not a port number".to_string()),
            }
        };
        let mut ib = match ib {
            Ok(ib) => ib,
            Err(e) => {
                self.d
                    .error(Kind::Invalid, &loc, None, format!("dropped: {e}"));
                return;
            }
        };
        for (k, _) in &m {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some(k),
                format!("sing-box's {sb_type} inbound has no `{k}` setting"),
            );
        }
        let tag = self.claim_tag(&name, &loc);
        ib["tag"] = json!(tag);
        self.push(in_type, ib);
        for mut r in dns {
            r["inbound"] = json!([tag]);
            self.out.hijack.push(r);
        }
        match (proxy, rule) {
            (Some(p), rule) => {
                if rule.is_some() {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("rule"),
                        "`proxy` is set, so the sub-rule is never used (as in mihomo)",
                    );
                }
                self.bind(&loc, Matcher::InName(tag), p);
            }
            (None, Some(sub)) => {
                // the sub-rule replaces the rule list; whatever it does not
                // match goes DIRECT, as in mihomo
                let cond = Box::new(Matcher::InName(tag.clone()));
                self.bind(&loc, Matcher::SubRule(cond, sub), String::new());
                self.bind(&loc, Matcher::InName(tag), DIRECT.into());
            }
            (None, None) => {}
        }
    }

    /// A listener on a port; its tag is set by the caller.
    fn port_listener(
        &mut self,
        ty: &str,
        sb_type: &str,
        listen: &str,
        port: u16,
        m: &mut Map,
        loc: &str,
    ) -> Result<J, String> {
        let mut ib = json!({"type": sb_type, "tag": "", "listen": listen, "listen_port": port});
        let o = ib.as_object_mut().unwrap();
        let udp = take(m, "udp").and_then(|v| v.as_bool());
        match ty {
            "mixed" | "http" | "socks" => {
                let own = match take(m, "users") {
                    Some(v) => Some(self.listener_users(&v, loc)?),
                    None => None,
                };
                if udp == Some(false) && ty != "http" {
                    self.d.info(
                        Kind::FieldDropped,
                        loc,
                        Some("udp"),
                        "sing-box's SOCKS inbounds always relay UDP",
                    );
                }
                self.add_users(&mut ib, ty, own);
            }
            "tproxy" | "shadowsocks" => {
                if udp == Some(false) {
                    o.insert("network".into(), json!("tcp"));
                }
                if ty == "shadowsocks" {
                    let method = str_of(m, "cipher").ok_or("`cipher` is missing")?;
                    if !SS_METHODS.contains(&method.to_ascii_lowercase().as_str()) {
                        return Err(format!(
                            "sing-box's Shadowsocks inbound has no cipher {method:?}"
                        ));
                    }
                    let password = str_of(m, "password").ok_or("`password` is missing")?;
                    o.insert("method".into(), json!(method.to_ascii_lowercase()));
                    o.insert("password".into(), json!(password));
                }
            }
            "tunnel" => {
                let net = network(take(m, "network").as_ref())?;
                let target = str_of(m, "target").ok_or("`target` is missing")?;
                let (to, to_port) = split_host_port(&target).ok_or("`target` is not host:port")?;
                if !net.is_null() {
                    o.insert("network".into(), net);
                }
                o.insert("override_address".into(), json!(to));
                o.insert("override_port".into(), json!(to_port));
            }
            "vmess" => {
                let users = take(m, "users").ok_or("`users` is missing")?;
                let users = self.vmess_users(&users)?;
                o.insert("users".into(), J::Array(users));
                if let Some(p) = str_of(m, "ws-path") {
                    o.insert("transport".into(), json!({"type": "ws", "path": p}));
                } else if let Some(s) = str_of(m, "grpc-service-name") {
                    o.insert(
                        "transport".into(),
                        json!({"type": "grpc", "service_name": s}),
                    );
                }
            }
            "naive" => self.naive_listener(o, m, loc)?,
            _ => {}
        }
        if udp.is_some() && matches!(ty, "redir" | "tunnel" | "vmess" | "naive") {
            self.d.info(
                Kind::FieldDropped,
                loc,
                Some("udp"),
                format!("sing-box's {sb_type} inbound has no `udp` switch"),
            );
        }
        let tls = self.listener_tls(m, loc)?;
        if ty == "naive"
            && tls.is_none()
            && ib["network"]
                .as_array()
                .is_some_and(|n| n.iter().any(|x| x == "udp"))
        {
            // protocol/naive/inbound.go:73-76 (sing-box), listener/naive/
            // server.go:146-148 (mihomo): QUIC needs TLS in both
            return Err(
                "NaiveProxy over QUIC (`network: udp`) needs `certificate` and `private-key`"
                    .into(),
            );
        }
        if let Some(tls) = tls {
            if matches!(ty, "mixed" | "http" | "socks" | "vmess" | "naive") {
                ib["tls"] = tls;
            } else {
                self.d.warn(
                    Kind::FieldDropped,
                    loc,
                    Some("certificate"),
                    format!("sing-box's {sb_type} inbound has no TLS"),
                );
            }
        }
        Ok(ib)
    }

    /// `certificate` and `private-key` (paths or PEM text) to inbound TLS.
    fn listener_tls(&mut self, m: &mut Map, loc: &str) -> Result<Option<J>, String> {
        let cert = str_of(m, "certificate");
        let key = str_of(m, "private-key");
        let (cert, key) = match (cert, key) {
            (None, None) => return Ok(None),
            (Some(c), Some(k)) => (c, k),
            _ => {
                self.d.warn(
                    Kind::FieldDropped,
                    loc,
                    Some("certificate"),
                    "TLS needs both `certificate` and `private-key`; left out",
                );
                return Ok(None);
            }
        };
        let pem = |s: &str| s.contains("-----BEGIN");
        let mut tls = json!({"enabled": true});
        let (ck, kk) = if pem(&cert) {
            ("certificate", "key")
        } else {
            ("certificate_path", "key_path")
        };
        tls[ck] = json!(cert);
        tls[if pem(&key) { "key" } else { kk }] = json!(key);
        Ok(Some(tls))
    }

    /// A mihomo NaiveProxy listener (listener/inbound/naive.go:13-25,
    /// v1.19.36) as a sing-box `naive` inbound (option/naive.go): the
    /// users, the networks (mihomo listens on TCP alone by default,
    /// listener/naive/server.go:132-134, sing-box on both) and, from 1.13,
    /// the QUIC congestion control. TLS is added by the caller.
    fn naive_listener(
        &mut self,
        o: &mut serde_json::Map<String, J>,
        m: &mut Map,
        loc: &str,
    ) -> Result<(), String> {
        let users = take(m, "users").ok_or("`users` is missing (sing-box needs at least one)")?;
        let users = self.listener_users(&users, loc)?;
        if users.is_empty() {
            return Err("no user has both a username and a password".into());
        }
        o.insert("users".into(), J::Array(users));
        let nets: Vec<String> = match take(m, "network") {
            None => vec!["tcp".into()],
            Some(v) => v
                .as_seq()
                .map(|s| s.iter().filter_map(Value::as_string).collect())
                .or_else(|| v.as_string().map(|s| vec![s]))
                .unwrap_or_default(),
        };
        for n in &nets {
            if n != "tcp" && n != "udp" {
                return Err(format!("unknown `network` {n:?} (tcp or udp)"));
            }
        }
        let nets = if nets.is_empty() {
            vec!["tcp".to_string()]
        } else {
            nets
        };
        o.insert("network".into(), json!(nets));
        if let Some(cc) = str_of(m, "congestion-controller") {
            // transport/tuic/common/congestion.go:20-49 (mihomo) against
            // protocol/naive/quic/inbound_init.go:46-68 (sing-box 1.13+)
            let (sb, exact) = match cc.as_str() {
                "cubic" => ("cubic", true),
                "new_reno" => ("reno", true),
                "bbr" | "bbr_meta_v2" => ("bbr", true),
                "bbr_meta_v1" => ("bbr", false),
                other => return Err(format!("unknown `congestion-controller` {other:?}")),
            };
            if self.version < SingBoxVersion::V1_13 {
                self.d.warn(
                    Kind::FieldDropped,
                    loc,
                    Some("congestion-controller"),
                    format!("sing-box {} has no NaiveProxy QUIC congestion control (it came in 1.13); its default is used", self.version),
                );
            } else {
                if !exact {
                    self.d.info(
                        Kind::Approximated,
                        loc,
                        Some("congestion-controller"),
                        "sing-box has one BBR (mihomo's bbr_meta_v2); bbr_meta_v1 became it",
                    );
                }
                o.insert("quic_congestion_control".into(), json!(sb));
            }
        }
        Ok(())
    }

    /// `users: [{username, password}]` (HTTP/SOCKS/mixed listeners).
    fn listener_users(&mut self, v: &Value, loc: &str) -> Result<Vec<J>, String> {
        let list = v.as_seq().ok_or("`users` is not a list")?;
        let mut users = Vec::new();
        for u in list {
            let user = u.get("username").and_then(Value::as_string);
            let pass = u.get("password").and_then(Value::as_string);
            match (user, pass) {
                (Some(user), Some(pass)) => {
                    users.push(json!({"username": user, "password": pass}));
                }
                _ => self.d.warn(
                    Kind::Invalid,
                    loc,
                    Some("users"),
                    "a user without username or password was skipped",
                ),
            }
        }
        Ok(users)
    }

    /// `users: [{username, uuid, alterId}]` (VMess listeners).
    fn vmess_users(&mut self, v: &Value) -> Result<Vec<J>, String> {
        let list = v.as_seq().ok_or("`users` is not a list")?;
        let mut users = Vec::new();
        for (i, u) in list.iter().enumerate() {
            let uuid = u
                .get("uuid")
                .and_then(Value::as_string)
                .ok_or_else(|| format!("users[{i}] has no `uuid`"))?;
            let name = u
                .get("username")
                .and_then(Value::as_string)
                .unwrap_or_else(|| format!("user-{}", i + 1));
            let alter = u.get("alterId").and_then(Value::as_u64).unwrap_or(0);
            users.push(json!({"name": name, "uuid": uuid, "alterId": alter}));
        }
        if users.is_empty() {
            return Err("`users` is empty".into());
        }
        Ok(users)
    }

    /// A TUN listener: mihomo's `tun` settings under a name. Its tag is set
    /// by the caller.
    /// A TUN listener, and the `hijack-dns` rules (without `inbound`) that
    /// keep its DNS answered locally when it is `bound` to a policy.
    fn tun_listener(&mut self, m: Map, loc: &str, bound: bool) -> (J, Vec<J>) {
        let t = crate::input::clash::parse_tun(Value::Map(m));
        for (k, _) in &t.extra {
            self.d.warn(
                Kind::FieldDropped,
                loc,
                Some(k),
                format!("sing-box's tun inbound has no `{k}` setting"),
            );
        }
        let ib = tun(&t, "");
        if !bound {
            if !t.dns_hijack.is_empty() {
                self.d.info(
                    Kind::Approximated,
                    loc,
                    Some("dns-hijack"),
                    "DNS is hijacked by a route rule for every inbound",
                );
            }
            return (ib, Vec::new());
        }
        let addrs: Vec<String> = ib["address"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| Some(a.as_str()?.to_string()))
            .collect();
        match hijack_rules(&t.dns_hijack, &addrs) {
            Ok(rules) => (ib, rules),
            Err(e) => {
                self.d.warn(Kind::FieldDropped, loc, Some("dns-hijack"), e);
                (ib, hijack_rules(&[], &addrs).unwrap_or_default())
            }
        }
    }
}

/// The DNS a mihomo TUN answers itself (`listener/sing_tun/server.go`
/// `New`, `listener/sing_tun/dns.go` `ShouldHijackDns`, v1.19.35), as
/// sing-box `hijack-dns` rules: each `dns-hijack` address (`any` meaning
/// any address on port 53), and port 53 of the address after each of the
/// TUN's own.
fn hijack_rules(dns_hijack: &[String], tun_addrs: &[impl AsRef<str>]) -> Result<Vec<J>, String> {
    let mut any = false;
    let mut exact: Vec<(std::net::IpAddr, u16)> = Vec::new();
    for raw in dns_hijack {
        let d = raw.split_once("://").map_or(raw.as_str(), |(_, a)| a);
        let d = d.replacen("any", "0.0.0.0", 1);
        let ap: std::net::SocketAddr = d
            .parse()
            .map_err(|_| format!("{raw:?} is not an address and port; not hijacked"))?;
        if ap.ip().is_unspecified() {
            any = true;
        } else {
            exact.push((ap.ip(), ap.port()));
        }
    }
    for a in tun_addrs {
        let ip = a.as_ref().split('/').next().unwrap_or_default();
        let next = match ip.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(v)) => {
                std::net::Ipv4Addr::from(u32::from(v).wrapping_add(1)).into()
            }
            Ok(std::net::IpAddr::V6(v)) => {
                std::net::Ipv6Addr::from(u128::from(v).wrapping_add(1)).into()
            }
            Err(_) => continue,
        };
        exact.push((next, 53));
    }
    let hijack = |m: J| {
        let mut r = m;
        r["action"] = json!("hijack-dns");
        r
    };
    if any {
        exact.retain(|(_, p)| *p != 53);
    }
    let mut out: Vec<J> = Vec::new();
    if any {
        out.push(hijack(json!({"port": 53})));
    }
    let mut ports: Vec<u16> = exact.iter().map(|(_, p)| *p).collect();
    ports.sort_unstable();
    ports.dedup();
    for port in ports {
        let cidrs: Vec<String> = exact
            .iter()
            .filter(|(_, p)| *p == port)
            .map(|(ip, _)| match ip {
                std::net::IpAddr::V4(_) => format!("{ip}/32"),
                std::net::IpAddr::V6(_) => format!("{ip}/128"),
            })
            .collect();
        out.push(hijack(json!({"ip_cidr": cidrs, "port": port})));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_dns_is_hijacked_where_mihomo_hijacks_it() {
        let r = hijack_rules(
            &[
                "any:53".into(),
                "tcp://8.8.8.8:53".into(),
                "1.1.1.1:5353".into(),
            ],
            &["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        )
        .unwrap();
        assert_eq!(
            r,
            [
                json!({"port": 53, "action": "hijack-dns"}),
                json!({"ip_cidr": ["1.1.1.1/32"], "port": 5353, "action": "hijack-dns"}),
            ]
        );
        let r = hijack_rules(&[], &["198.18.0.1/16"]).unwrap();
        assert_eq!(
            r,
            [json!({"ip_cidr": ["198.18.0.2/32"], "port": 53, "action": "hijack-dns"})]
        );
        assert!(hijack_rules(&["nonsense".into()], &[] as &[&str]).is_err());
    }

    #[test]
    fn host_ports_split() {
        assert_eq!(
            split_host_port("127.0.0.1:6553"),
            Some(("127.0.0.1".into(), 6553))
        );
        assert_eq!(split_host_port("[::1]:53"), Some(("::1".into(), 53)));
        assert_eq!(split_host_port(":7777"), Some(("::".into(), 7777)));
        assert_eq!(split_host_port("example.com"), None);
        assert_eq!(split_host_port("example.com:0"), None);
    }

    #[test]
    fn networks_parse() {
        assert_eq!(network(None), Ok(J::Null));
        assert_eq!(network(Some(&Value::str("tcp/udp"))), Ok(J::Null));
        assert_eq!(network(Some(&Value::str("udp"))), Ok(json!("udp")));
        assert_eq!(network(Some(&Value::seq_str(["tcp"]))), Ok(json!("tcp")));
        assert!(network(Some(&Value::str("sctp"))).is_err());
    }
}

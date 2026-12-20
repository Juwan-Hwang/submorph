//! Xray inbounds: mihomo's port settings, `tun`, `listeners` and `tunnels`,
//! with the same semantics as the sing-box target.
//!
//! A listener or tunnel that names a `proxy` (or a listener that names a
//! sub-rule with `rule`) is bound to it by rules matching the inbound's tag,
//! which the caller places ahead of every other rule, as mihomo routes such
//! traffic before its rule list.

use super::{CLIENT, DIRECT, DNS_IN, Map, SS_METHODS, obj, opt_s, strs};
use crate::ConvertOptions;
use crate::diag::{Diagnostics, Kind};
use crate::model::*;
use crate::value::{self, Value, get, take};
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
    /// TUN inbounds whose DNS queries are hijacked to the built-in DNS.
    pub dns_hijack: Vec<String>,
}

/// mihomo settings outside the typed IR that decide the inbounds.
#[derive(Default)]
pub(super) struct Sources<'a> {
    pub listeners: Option<&'a Value>,
    pub tunnels: Option<&'a Value>,
    /// mihomo `authentication` (`user:pass` strings).
    pub authentication: Option<&'a Value>,
}

/// mihomo listener types that have an Xray inbound, with the Xray protocol
/// and the `IN-TYPE` name each one matches.
const LISTENER_TYPES: &[(&str, &str, &str)] = &[
    ("mixed", "mixed", "MIXED"),
    ("http", "http", "HTTP"),
    ("socks", "socks", "SOCKS5"),
    ("redir", "tunnel", "REDIR"),
    ("tproxy", "tunnel", "TPROXY"),
    ("tun", "tun", "TUN"),
    ("tunnel", "tunnel", "TUNNEL"),
    ("shadowsocks", "shadowsocks", "SHADOWSOCKS"),
    ("vmess", "vmess", "VMESS"),
];

struct Builder<'d> {
    d: &'d mut Diagnostics,
    out: Inbounds,
    tags: HashSet<String>,
    /// Users from `authentication`, for the HTTP/SOCKS/mixed inbounds.
    users: Option<Vec<J>>,
    sniffing: J,
}

pub(super) fn build(
    cfg: &Config,
    src: &Sources,
    fakeip: bool,
    opts: &ConvertOptions,
    d: &mut Diagnostics,
) -> Inbounds {
    let sniffing = json!({
        "enabled": true,
        "destOverride": if fakeip { json!(["http", "tls", "quic", "fakedns"]) } else { json!(["http", "tls", "quic"]) },
        "routeOnly": !fakeip,
    });
    let mut b = Builder {
        d,
        out: Inbounds::default(),
        // the built-in DNS routes its queries under this tag
        tags: HashSet::from([DNS_IN.to_string()]),
        users: None,
        sniffing,
    };
    if let Some(v) = src.authentication {
        b.users = Some(b.authentication(v));
    }
    let g = &cfg.general;
    let listen = if g.allow_lan == Some(true) {
        g.bind_address
            .clone()
            .filter(|b| b != "*")
            .unwrap_or_else(|| "0.0.0.0".into())
    } else {
        "127.0.0.1".into()
    };
    for (ty, tag, in_type, port) in [
        ("mixed", "mixed-in", "MIXED", g.mixed_port),
        ("http", "http-in", "HTTP", g.http_port),
        ("socks", "socks-in", "SOCKS5", g.socks_port),
        ("redir", "redir-in", "REDIR", g.redir_port),
        ("tproxy", "tproxy-in", "TPROXY", g.tproxy_port),
    ] {
        if let Some(p) = port {
            let tag = b.claim_tag(tag, "inbounds");
            let ib = b.port_inbound(ty, &tag, &listen, p, None, true);
            b.push(in_type, ib);
        }
    }
    if let Some(t) = cfg.tun.as_ref().filter(|t| t.enable) {
        let tag = b.claim_tag("tun-in", "tun");
        let ib = b.tun(t, &tag, "tun");
        if !t.dns_hijack.is_empty() {
            b.out.dns_hijack.push(tag);
        }
        b.push("TUN", ib);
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
        let ib = b.port_inbound("mixed", &tag, "127.0.0.1", 7890, None, true);
        b.push("MIXED", ib);
    }
    b.out
}

/// `host:port`, `[v6]:port` or `:port` (all addresses) to its parts.
fn split_host_port(s: &str) -> Option<(String, u16)> {
    let (host, port) = s.trim().rsplit_once(':')?;
    let port = port.parse::<u16>().ok().filter(|&p| p > 0)?;
    if host.contains(':') && !host.starts_with('[') {
        return None;
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host = if host.is_empty() { "::" } else { host };
    Some((host.to_string(), port))
}

/// `[tcp, udp]`, `tcp/udp` or `tcp` to Xray's `network` (both when unset).
fn network(v: Option<&Value>) -> Result<&'static str, String> {
    let Some(v) = v else { return Ok("tcp,udp") };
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
        (true, false) => "tcp",
        (false, true) => "udp",
        _ => "tcp,udp",
    })
}

fn str_of(m: &mut value::Map, k: &str) -> Option<String> {
    take(m, k)
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
}

/// A PEM value as Xray takes it inline: one string per line.
fn pem_lines(s: &str) -> J {
    json!(s.lines().map(str::trim_end).collect::<Vec<_>>())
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

    /// mihomo `authentication: ["user:pass", ...]` to Xray accounts.
    fn authentication(&mut self, v: &Value) -> Vec<J> {
        let mut users = Vec::new();
        for s in v.as_str_list() {
            match s.split_once(':') {
                Some((u, p)) if !u.is_empty() => users.push(json!({"user": u, "pass": p})),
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

    /// An inbound for a mihomo port type (`mixed`, `http`, `socks`, `redir`,
    /// `tproxy`). `own` users replace `authentication` (an empty list turns
    /// authentication off, as in mihomo).
    fn port_inbound(
        &self,
        ty: &str,
        tag: &str,
        listen: &str,
        port: u16,
        own: Option<Vec<J>>,
        udp: bool,
    ) -> J {
        let users = own.or_else(|| self.users.clone()).unwrap_or_default();
        let mut settings = Map::new();
        let (protocol, tproxy) = match ty {
            "mixed" | "socks" | "http" => {
                if ty != "http" {
                    settings.insert("udp".into(), json!(udp));
                }
                if !users.is_empty() {
                    if ty != "http" {
                        settings.insert("auth".into(), json!("password"));
                    }
                    settings.insert("accounts".into(), J::Array(users));
                }
                (ty, None)
            }
            "redir" => {
                settings.insert("network".into(), json!("tcp"));
                settings.insert("followRedirect".into(), json!(true));
                ("tunnel", Some("redirect"))
            }
            _ => {
                let net = if udp { "tcp,udp" } else { "tcp" };
                settings.insert("network".into(), json!(net));
                settings.insert("followRedirect".into(), json!(true));
                ("tunnel", Some("tproxy"))
            }
        };
        let mut ib = json!({
            "tag": tag,
            "protocol": protocol,
            "listen": listen,
            "port": port,
            "settings": settings,
            "sniffing": self.sniffing,
        });
        if let Some(mode) = tproxy {
            ib["streamSettings"] = json!({"sockopt": {"tproxy": mode}});
        }
        ib
    }

    /// The Xray TUN inbound for mihomo's `tun` settings.
    fn tun(&mut self, t: &Tun, tag: &str, loc: &str) -> J {
        let routes: Vec<String> = if !t.route_address.is_empty() {
            t.route_address.clone()
        } else if t.auto_route != Some(false) {
            vec!["0.0.0.0/0".into(), "::/0".into()]
        } else {
            Vec::new()
        };
        let mut dropped: Vec<&str> = Vec::new();
        for (k, set) in [
            ("stack", t.stack.is_some()),
            ("strict-route", t.strict_route.is_some()),
            ("route-exclude-address", !t.route_exclude_address.is_empty()),
            ("inet6-address", !t.inet6_address.is_empty()),
        ] {
            if set {
                dropped.push(k);
            }
        }
        dropped.extend(t.extra.iter().map(|(k, _)| k.as_str()));
        if !dropped.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                loc,
                None,
                format!(
                    "{CLIENT} TUN has no equivalent for: {}; dropped",
                    dropped.join(", ")
                ),
            );
        }
        let auto_iface = match t.auto_detect_interface {
            Some(false) => J::Null,
            _ if routes.is_empty() => J::Null,
            _ => json!("auto"),
        };
        json!({
            "tag": tag,
            "protocol": "tun",
            "settings": obj(vec![
                ("name", opt_s(&t.device)),
                ("mtu", t.mtu.map_or(J::Null, |m| json!(m))),
                ("gateway", strs(&t.inet4_address)),
                ("autoSystemRoutingTable", strs(&routes)),
                ("autoOutboundsInterface", auto_iface),
            ]),
            "sniffing": self.sniffing,
        })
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
                let ib = json!({
                    "tag": "",
                    "protocol": "tunnel",
                    "listen": listen,
                    "port": port,
                    "settings": {"address": to, "port": to_port, "network": network(net.as_ref())?},
                });
                Ok::<_, String>((ib, proxy))
            });
            match built {
                Ok((mut ib, proxy)) => {
                    let tag = self.claim_tag(&format!("tunnel-{}", i + 1), &loc);
                    ib["tag"] = json!(tag);
                    self.push("TUNNEL", ib);
                    // mihomo sends a tunnel without `proxy` through its rules
                    if let Some(p) = proxy {
                        self.bind(&loc, Matcher::InName(tag), p);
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

    fn listener(&mut self, i: usize, mut m: value::Map) {
        let name = str_of(&mut m, "name").unwrap_or_else(|| format!("listener-{}", i + 1));
        let loc = format!("listener {name:?}");
        let ty = str_of(&mut m, "type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let Some(&(_, protocol, in_type)) = LISTENER_TYPES.iter().find(|(t, ..)| *t == ty) else {
            self.d.error(
                Kind::Unsupported,
                &loc,
                Some("type"),
                format!("dropped: {ty:?} listeners are not converted to {CLIENT} inbounds"),
            );
            return;
        };
        let port = take(&mut m, "port").and_then(|v| v.as_u64());
        let listen = str_of(&mut m, "listen").unwrap_or_else(|| "0.0.0.0".into());
        let proxy = str_of(&mut m, "proxy");
        let rule = str_of(&mut m, "rule");
        let mut hijack = false;
        let ib = if ty == "tun" {
            // mihomo's `tun` settings under a name
            let t = crate::input::clash::parse_tun(Value::Map(std::mem::take(&mut m)));
            hijack = !t.dns_hijack.is_empty();
            Ok(self.tun(&t, "", &loc))
        } else {
            match port.and_then(|p| u16::try_from(p).ok()).filter(|&p| p > 0) {
                Some(port) => self.port_listener(&ty, &listen, port, &mut m, &loc),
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
                format!("{CLIENT}'s {protocol} inbound has no `{k}` setting"),
            );
        }
        let tag = self.claim_tag(&name, &loc);
        ib["tag"] = json!(tag);
        if hijack {
            self.out.dns_hijack.push(tag.clone());
        }
        self.push(in_type, ib);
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
        listen: &str,
        port: u16,
        m: &mut value::Map,
        loc: &str,
    ) -> Result<J, String> {
        let udp = take(m, "udp").and_then(|v| v.as_bool());
        let mut ib = match ty {
            "mixed" | "http" | "socks" | "redir" | "tproxy" => {
                let own = match take(m, "users") {
                    Some(v) if matches!(ty, "mixed" | "http" | "socks") => {
                        Some(self.listener_users(&v, loc)?)
                    }
                    Some(_) => {
                        self.d.warn(
                            Kind::FieldDropped,
                            loc,
                            Some("users"),
                            format!("{CLIENT}'s {ty} inbound has no users"),
                        );
                        None
                    }
                    None => None,
                };
                self.port_inbound(ty, "", listen, port, own, udp != Some(false))
            }
            "tunnel" => {
                let net = network(take(m, "network").as_ref())?;
                let target = str_of(m, "target").ok_or("`target` is missing")?;
                let (to, to_port) = split_host_port(&target).ok_or("`target` is not host:port")?;
                // mihomo's tunnel listener does not sniff
                json!({
                    "tag": "",
                    "protocol": "tunnel",
                    "listen": listen,
                    "port": port,
                    "settings": {"address": to, "port": to_port, "network": net},
                })
            }
            "shadowsocks" => {
                let method = str_of(m, "cipher").ok_or("`cipher` is missing")?;
                let method = method.to_ascii_lowercase();
                if !SS_METHODS.contains(&method.as_str()) {
                    return Err(format!(
                        "{CLIENT}'s Shadowsocks inbound has no cipher {method:?}"
                    ));
                }
                let password = str_of(m, "password").ok_or("`password` is missing")?;
                let net = if udp == Some(false) { "tcp" } else { "tcp,udp" };
                json!({
                    "tag": "",
                    "protocol": "shadowsocks",
                    "listen": listen,
                    "port": port,
                    "settings": {"method": method, "password": password, "network": net},
                    "sniffing": self.sniffing,
                })
            }
            // vmess
            _ => {
                let users = take(m, "users").ok_or("`users` is missing")?;
                let clients = self.vmess_clients(&users, loc)?;
                let mut ib = json!({
                    "tag": "",
                    "protocol": "vmess",
                    "listen": listen,
                    "port": port,
                    "settings": {"clients": clients},
                    "sniffing": self.sniffing,
                });
                if let Some(p) = str_of(m, "ws-path") {
                    ib["streamSettings"] = json!({"network": "ws", "wsSettings": {"path": p}});
                } else if let Some(s) = str_of(m, "grpc-service-name") {
                    ib["streamSettings"] =
                        json!({"network": "grpc", "grpcSettings": {"serviceName": s}});
                }
                ib
            }
        };
        if udp.is_some() && matches!(ty, "http" | "redir" | "tunnel" | "vmess") {
            self.d.info(
                Kind::FieldDropped,
                loc,
                Some("udp"),
                format!("{CLIENT}'s {ty} inbound has no `udp` switch"),
            );
        }
        if let Some(tls) = self.listener_tls(m, loc) {
            if matches!(ty, "mixed" | "http" | "socks" | "vmess") {
                let stream = ib
                    .as_object_mut()
                    .unwrap()
                    .entry("streamSettings")
                    .or_insert_with(|| json!({}));
                stream["security"] = json!("tls");
                stream["tlsSettings"] = json!({"certificates": [tls]});
            } else {
                self.d.warn(
                    Kind::FieldDropped,
                    loc,
                    Some("certificate"),
                    format!("{CLIENT}'s {ty} inbound has no TLS"),
                );
            }
        }
        Ok(ib)
    }

    /// `certificate` and `private-key` (paths or PEM text) to one Xray
    /// certificate.
    fn listener_tls(&mut self, m: &mut value::Map, loc: &str) -> Option<J> {
        let cert = str_of(m, "certificate");
        let key = str_of(m, "private-key");
        let (cert, key) = match (cert, key) {
            (None, None) => return None,
            (Some(c), Some(k)) => (c, k),
            _ => {
                self.d.warn(
                    Kind::FieldDropped,
                    loc,
                    Some("certificate"),
                    "TLS needs both `certificate` and `private-key`; left out",
                );
                return None;
            }
        };
        let pem = |s: &str| s.contains("-----BEGIN");
        let mut c = Map::new();
        if pem(&cert) {
            c.insert("certificate".into(), pem_lines(&cert));
        } else {
            c.insert("certificateFile".into(), json!(cert));
        }
        if pem(&key) {
            c.insert("key".into(), pem_lines(&key));
        } else {
            c.insert("keyFile".into(), json!(key));
        }
        Some(J::Object(c))
    }

    /// `users: [{username, password}]` (HTTP/SOCKS/mixed listeners).
    fn listener_users(&mut self, v: &Value, loc: &str) -> Result<Vec<J>, String> {
        let list = v.as_seq().ok_or("`users` is not a list")?;
        let mut users = Vec::new();
        for u in list {
            let user = u.get("username").and_then(Value::as_string);
            let pass = u.get("password").and_then(Value::as_string);
            match (user, pass) {
                (Some(user), Some(pass)) => users.push(json!({"user": user, "pass": pass})),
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

    /// `users: [{username, uuid, alterId}]` (VMess listeners) to Xray clients.
    fn vmess_clients(&mut self, v: &Value, loc: &str) -> Result<Vec<J>, String> {
        let list = v.as_seq().ok_or("`users` is not a list")?;
        let mut clients = Vec::new();
        for (i, u) in list.iter().enumerate() {
            let uuid = u
                .get("uuid")
                .and_then(Value::as_string)
                .ok_or_else(|| format!("users[{i}] has no `uuid`"))?;
            if u.get("alterId").and_then(Value::as_u64).unwrap_or(0) > 0 {
                self.d.warn(
                    Kind::FieldDropped,
                    loc,
                    Some("alterId"),
                    format!("{CLIENT} VMess has only AEAD; users[{i}] connects with alterId 0"),
                );
            }
            let email = u
                .get("username")
                .and_then(Value::as_string)
                .unwrap_or_else(|| format!("user-{}", i + 1));
            clients.push(json!({"id": uuid, "email": email}));
        }
        if clients.is_empty() {
            return Err("`users` is empty".into());
        }
        Ok(clients)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_ports_split() {
        assert_eq!(
            split_host_port("127.0.0.1:6553"),
            Some(("127.0.0.1".into(), 6553))
        );
        assert_eq!(split_host_port("[::1]:53"), Some(("::1".into(), 53)));
        assert_eq!(split_host_port(":7777"), Some(("::".into(), 7777)));
        assert_eq!(split_host_port("::1:53"), None);
        assert_eq!(split_host_port("example.com"), None);
        assert_eq!(split_host_port("example.com:0"), None);
    }

    #[test]
    fn networks_parse() {
        assert_eq!(network(None), Ok("tcp,udp"));
        assert_eq!(network(Some(&Value::str("tcp/udp"))), Ok("tcp,udp"));
        assert_eq!(network(Some(&Value::str("udp"))), Ok("udp"));
        assert_eq!(network(Some(&Value::seq_str(["tcp"]))), Ok("tcp"));
        assert!(network(Some(&Value::str("sctp"))).is_err());
    }
}

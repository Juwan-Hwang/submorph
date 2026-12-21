//! Share-link subscriptions.
//!
//! Two targets render the same links:
//! - `uri`: one share link per line, as plain text;
//! - `v2ray`: the same text Base64-encoded, the subscription body v2rayN,
//!   Xray clients, Shadowrocket, NekoBox and most others fetch.
//!
//! Formats followed (each is the de-facto standard for its scheme):
//! - `ss://`: SIP002 (<https://shadowsocks.org/doc/sip002.html>), userinfo
//!   Base64URL-encoded; for 2022 ciphers the userinfo is percent-encoded
//!   plain text as SIP022 implementations expect
//!   (<https://shadowsocks.org/doc/sip022.html>). Plugins use the SIP003
//!   option syntax (<https://shadowsocks.org/doc/sip003.html>).
//! - `ssr://`: the ShadowsocksR link format (`host:port:protocol:method:obfs:base64(pass)/?obfsparam=..&protoparam=..&remarks=..`).
//! - `vmess://`: v2rayN's Base64 JSON, version 2
//!   (<https://github.com/2dust/v2rayN/wiki/Description-of-VMess-share-link>).
//! - `vless://`, `trojan://`: the Xray URI standard
//!   (<https://github.com/XTLS/Xray-core/discussions/716>).
//! - `hysteria://`: <https://v1.hysteria.network/docs/uri-scheme/>.
//! - `hysteria2://`: <https://v2.hysteria.network/docs/developers/URI-Scheme/>.
//! - `tuic://`, `anytls://`, `wireguard://`, `socks://`, `http(s)://`: the
//!   forms v2rayN, NekoBox and sing-box based clients exchange.
//! - `naive+https://`, `naive+quic://`: the NaiveProxy URI form
//!   (<https://github.com/klzgrad/naiveproxy/issues/86>), with the `sni` and
//!   `insecure-concurrency` parameters of v2rayN and NekoBox.
//!
//! A share link carries one node and nothing else. Every node field a link
//! cannot express is reported as `FieldDropped`, every node with no link
//! form as `Unsupported`, and the config-level settings (groups, rules, DNS...)
//! are summarised in one diagnostic.

use crate::ConvertOptions;
use crate::diag::{Diagnostics, Kind, proxy_loc};
use crate::model::*;
use crate::value::Value;
use base64::Engine;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

/// Everything except RFC 3986 unreserved characters is escaped.
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn enc(s: &str) -> String {
    utf8_percent_encode(s, COMPONENT).to_string()
}

fn b64url(s: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
}

fn b64std(s: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

/// `host:port`, with IPv6 literals in brackets.
fn authority(server: &str, port: u16) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:{port}")
    } else {
        format!("{server}:{port}")
    }
}

/// An ordered query string.
#[derive(Default)]
struct Query(Vec<(&'static str, String)>);

impl Query {
    fn set(&mut self, k: &'static str, v: impl Into<String>) {
        self.0.push((k, v.into()));
    }
    fn opt(&mut self, k: &'static str, v: Option<impl Into<String>>) {
        if let Some(v) = v {
            self.set(k, v);
        }
    }
    fn render(&self) -> String {
        if self.0.is_empty() {
            return String::new();
        }
        let parts: Vec<String> = self
            .0
            .iter()
            .map(|(k, v)| format!("{k}={}", enc(v)))
            .collect();
        format!("?{}", parts.join("&"))
    }
}

/// Collects the diagnostics for one node.
struct Node<'a> {
    name: &'a str,
    d: &'a mut Diagnostics,
    /// Non-standard parameters written anyway (read by some clients).
    nonstandard: Vec<&'static str>,
}

impl Node<'_> {
    fn drop(&mut self, field: &str, why: impl Into<String>) {
        self.d.warn(
            Kind::FieldDropped,
            proxy_loc(self.name),
            Some(field),
            why.into(),
        );
    }
    fn finish(self, scheme: &str) {
        if !self.nonstandard.is_empty() {
            self.d.info(
                Kind::Approximated,
                proxy_loc(self.name),
                Some(&self.nonstandard.join(", ")),
                format!(
                    "written as non-standard `{scheme}://` parameter(s); clients that do not read them fall back to their own defaults"
                ),
            );
        }
    }
}

/// Renders every node as a share link, one per line.
pub fn render_uri(cfg: &Config, _opts: &ConvertOptions, d: &mut Diagnostics) -> String {
    let mut out = String::new();
    for l in links(cfg, d) {
        out.push_str(&l);
        out.push('\n');
    }
    out
}

/// Renders the links as a Base64 subscription body.
pub fn render_base64(cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
    let text = render_uri(cfg, opts, d);
    if text.is_empty() {
        return String::new();
    }
    b64std(&text)
}

/// One link per node that has a link form; reports everything else.
pub fn links(cfg: &Config, d: &mut Diagnostics) -> Vec<String> {
    let out: Vec<String> = cfg
        .proxies
        .iter()
        .filter_map(|p| proxy_link(p, d))
        .collect();
    report_config_level(cfg, d);
    out
}

/// Config-level settings a node list cannot carry.
fn report_config_level(cfg: &Config, d: &mut Diagnostics) {
    for (name, _) in &cfg.proxy_providers {
        d.warn(
            Kind::Unsupported,
            format!("proxy-provider {name:?}"),
            None,
            format!("a share-link list cannot reference a remote node list; its nodes are not included ({}, or use the mihomo target)", crate::proxy_providers::FETCH_HINT),
        );
    }
    let mut parts: Vec<String> = Vec::new();
    let mut count = |n: usize, what: &str| {
        if n > 0 {
            parts.push(format!("{n} {what}"));
        }
    };
    count(cfg.groups.len(), "proxy group(s)");
    count(cfg.rules.len(), "rule(s)");
    count(cfg.rule_providers.len(), "rule provider(s)");
    count(cfg.sub_rules.len(), "sub-rule set(s)");
    count(cfg.hosts.len(), "host entr(ies)");
    count(cfg.extra.len(), "other top-level setting(s)");
    if cfg.dns.is_some() {
        parts.push("DNS settings".into());
    }
    if cfg.tun.is_some() {
        parts.push("TUN settings".into());
    }
    let g = &cfg.general;
    let general_set = g.mixed_port.is_some()
        || g.http_port.is_some()
        || g.socks_port.is_some()
        || g.redir_port.is_some()
        || g.tproxy_port.is_some()
        || g.allow_lan.is_some()
        || g.bind_address.is_some()
        || g.mode.is_some()
        || g.log_level.is_some()
        || g.ipv6.is_some()
        || g.external_controller.is_some()
        || g.secret.is_some()
        || g.find_process_mode.is_some()
        || g.interface_name.is_some()
        || g.routing_mark.is_some();
    if general_set {
        parts.push("ports/mode/controller settings".into());
    }
    if !parts.is_empty() {
        d.info(
            Kind::Unsupported,
            "config",
            None,
            format!(
                "a share-link list carries nodes only; not written: {}. Use the mihomo or sing-box target to keep them",
                parts.join(", ")
            ),
        );
    }
}

/// Renders one node, or reports it as unsupported.
pub fn proxy_link(p: &Proxy, d: &mut Diagnostics) -> Option<String> {
    let unsupported = |d: &mut Diagnostics, why: &str| {
        d.error(
            Kind::Unsupported,
            proxy_loc(&p.name),
            None,
            format!("node dropped: {why}; use a target that supports it (e.g. mihomo)"),
        );
        None
    };
    match &p.protocol {
        Protocol::Ssh { .. } => return unsupported(d, "SSH has no share-link format"),
        Protocol::Snell { .. } => return unsupported(d, "Snell has no share-link format"),
        Protocol::Mieru { .. } => return unsupported(d, "Mieru has no share-link format"),
        Protocol::Direct => {
            return unsupported(d, "a direct outbound is not a server and has no share link");
        }
        Protocol::Other { kind } => {
            return unsupported(d, &format!("protocol `{kind}` has no share-link format"));
        }
        Protocol::Tuic {
            uuid: None,
            token: Some(_),
            ..
        } => {
            return unsupported(
                d,
                "TUIC v4 (token authentication) has no share-link format; links describe TUIC v5 only",
            );
        }
        _ => {}
    }
    let mut n = Node {
        name: &p.name,
        d,
        nonstandard: Vec::new(),
    };
    common(p, &mut n);
    let (scheme, link) = match &p.protocol {
        Protocol::Shadowsocks {
            cipher,
            password,
            plugin,
            udp_over_tcp,
            udp_over_tcp_version,
        } => (
            "ss",
            ss(
                p,
                cipher,
                password,
                plugin.as_ref(),
                *udp_over_tcp,
                *udp_over_tcp_version,
                &mut n,
            ),
        ),
        Protocol::ShadowsocksR {
            cipher,
            password,
            obfs,
            obfs_param,
            protocol,
            protocol_param,
        } => {
            no_transport_tls(p, &mut n);
            let mut params = Vec::new();
            if let Some(o) = obfs_param {
                params.push(format!("obfsparam={}", b64url(o)));
            }
            if let Some(pp) = protocol_param {
                params.push(format!("protoparam={}", b64url(pp)));
            }
            params.push(format!("remarks={}", b64url(&p.name)));
            let q = params.join("&");
            let body = format!(
                "{}:{}:{protocol}:{cipher}:{obfs}:{}/?{q}",
                p.server,
                p.port,
                b64url(password)
            );
            ("ssr", format!("ssr://{}", b64url(&body)))
        }
        Protocol::Vmess { .. } => ("vmess", vmess(p, &mut n)),
        Protocol::Vless { .. } | Protocol::Trojan { .. } => {
            let s = if matches!(p.protocol, Protocol::Vless { .. }) {
                "vless"
            } else {
                "trojan"
            };
            (s, v2_style(p, s, &mut n))
        }
        Protocol::Hysteria { .. } => ("hysteria", hysteria(p, &mut n)),
        Protocol::Hysteria2 { .. } => ("hysteria2", hysteria2(p, &mut n)),
        Protocol::Tuic { .. } => ("tuic", tuic(p, &mut n)),
        Protocol::AnyTls { .. } => ("anytls", anytls(p, &mut n)),
        Protocol::Naive { .. } => naive(p, &mut n),
        Protocol::WireGuard(wg) => ("wireguard", wireguard(p, wg, &mut n)),
        Protocol::Socks5 { user, password } => ("socks", socks(p, user, password, &mut n)),
        Protocol::Http {
            user,
            password,
            headers,
        } => ("http", http(p, user, password, headers, &mut n)),
        Protocol::Ssh { .. }
        | Protocol::Snell { .. }
        | Protocol::Mieru { .. }
        | Protocol::Direct
        | Protocol::Other { .. } => unreachable!("handled above"),
    };
    n.finish(scheme);
    Some(link)
}

/// Fields every protocol shares that no link can carry.
fn common(p: &Proxy, n: &mut Node) {
    let dial = &p.dial;
    let why = "share links carry no dialer options; set it in the client";
    if dial.interface.is_some() {
        n.drop("interface-name", why);
    }
    if dial.routing_mark.is_some() {
        n.drop("routing-mark", why);
    }
    if dial.tfo.is_some() {
        n.drop("tfo", why);
    }
    if dial.mptcp.is_some() {
        n.drop("mptcp", why);
    }
    if dial.ip_version.is_some() {
        n.drop("ip-version", why);
    }
    if let Some(det) = &dial.detour {
        n.drop(
            "dialer-proxy",
            format!("share links cannot chain through {det:?}; the node connects directly"),
        );
    }
    if p.udp == Some(false) {
        n.drop(
            "udp",
            "share links have no UDP switch and clients enable UDP by default; turn UDP off in the client if the server does not allow it",
        );
    }
    if !p.extra.is_empty() {
        let keys: Vec<&str> = p.extra.iter().map(|(k, _)| k.as_str()).collect();
        n.drop(
            &keys.join(", "),
            "client-specific options with no share-link parameter",
        );
    }
}

/// Protocols whose links have no stream transport or TLS block.
fn no_transport_tls(p: &Proxy, n: &mut Node) {
    if let Some(t) = &p.transport {
        n.drop(
            "network",
            format!(
                "`{}` transport cannot be expressed for this protocol",
                t.name()
            ),
        );
    }
    if p.tls.as_ref().is_some_and(|t| t.enabled) {
        n.drop("tls", "TLS cannot be expressed for this protocol's link");
    }
}

fn tls_on(p: &Proxy) -> Option<&Tls> {
    p.tls.as_ref().filter(|t| t.enabled)
}

/// TLS fields with no parameter in any scheme.
fn tls_common_drops(t: &Tls, n: &mut Node) {
    if t.client_cert.is_some() || t.client_key.is_some() {
        n.drop(
            "certificate/private-key",
            "client certificates cannot be carried in a share link",
        );
    }
}

fn ech_param(t: &Tls, q: &mut Query, n: &mut Node) {
    match &t.ech {
        Some(EchOpts {
            enable: true,
            config: Some(c),
        }) => q.set("ech", c.clone()),
        Some(EchOpts { enable: true, .. }) => n.drop(
            "ech-opts",
            "ECH without a config (fetched from DNS) has no share-link parameter",
        ),
        _ => {}
    }
}

/// Bool as `1`/`0`.
fn b01(b: bool) -> &'static str {
    if b { "1" } else { "0" }
}

// ---------------------------------------------------------------- ss

/// Escapes a SIP003 option value (`\`, `;`, `=`).
fn sip003_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | ';' | '=') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn ss(
    p: &Proxy,
    cipher: &str,
    password: &str,
    plugin: Option<&SsPlugin>,
    uot: Option<bool>,
    uot_version: Option<u8>,
    n: &mut Node,
) -> String {
    no_transport_tls(p, n);
    let userinfo = if cipher.starts_with("2022-") {
        format!("{}:{}", enc(cipher), enc(password))
    } else {
        b64url(&format!("{cipher}:{password}"))
    };
    let mut q = Query::default();
    if let Some(pl) = plugin {
        let s = match pl {
            SsPlugin::Obfs { mode, host } => {
                let mut s = format!("obfs-local;obfs={}", sip003_escape(mode));
                if let Some(h) = host {
                    s.push_str(&format!(";obfs-host={}", sip003_escape(h)));
                }
                Some(s)
            }
            SsPlugin::V2ray {
                mode,
                tls,
                host,
                path,
                mux,
                skip_cert_verify,
            } => {
                let mut s = format!("v2ray-plugin;mode={}", sip003_escape(mode));
                if *tls {
                    s.push_str(";tls");
                }
                if let Some(h) = host {
                    s.push_str(&format!(";host={}", sip003_escape(h)));
                }
                if let Some(pa) = path {
                    s.push_str(&format!(";path={}", sip003_escape(pa)));
                }
                if let Some(m) = mux {
                    s.push_str(&format!(";mux={}", b01(*m)));
                }
                if skip_cert_verify.is_some() {
                    n.drop(
                        "plugin-opts.skip-cert-verify",
                        "v2ray-plugin has no option to skip certificate verification",
                    );
                }
                Some(s)
            }
            SsPlugin::ShadowTls {
                host,
                password,
                version,
            } => {
                let mut s = format!("shadow-tls;host={}", sip003_escape(host));
                if let Some(pw) = password {
                    s.push_str(&format!(";password={}", sip003_escape(pw)));
                }
                s.push_str(&format!(";version={version}"));
                Some(s)
            }
            SsPlugin::Other { name, opts } => {
                let mut s = sip003_escape(name);
                if let Some(m) = opts.as_map() {
                    for (k, v) in m {
                        match v.as_text() {
                            Some(t) => {
                                s.push_str(&format!(";{}={}", sip003_escape(k), sip003_escape(t)))
                            }
                            None => n.drop(
                                &format!("plugin-opts.{k}"),
                                "nested plugin options have no SIP003 form",
                            ),
                        }
                    }
                } else if !matches!(opts, Value::Null) {
                    n.drop("plugin-opts", "plugin options are not a key/value map");
                }
                Some(s)
            }
        };
        q.opt("plugin", s);
    }
    if let Some(u) = uot {
        q.set("uot", b01(u));
        n.nonstandard.push("uot");
    }
    if let Some(v) = uot_version {
        n.drop(
            "udp-over-tcp-version",
            format!("version {v} has no share-link parameter; clients use their default"),
        );
    }
    let qs = q.render();
    let sep = if qs.is_empty() { "" } else { "/" };
    format!(
        "ss://{userinfo}@{}{sep}{qs}#{}",
        authority(&p.server, p.port),
        enc(&p.name)
    )
}

// ---------------------------------------------------------------- vmess

/// Appends `?ed=N` to a WebSocket path (the Xray convention for early data).
fn ws_path_with_ed(path: &str, ed: Option<u32>, header: Option<&str>, n: &mut Node) -> String {
    let Some(ed) = ed else {
        if header.is_some() {
            n.drop(
                "ws-opts.early-data-header-name",
                "only meaningful with max-early-data",
            );
        }
        return path.to_string();
    };
    if let Some(h) = header
        && !h.eq_ignore_ascii_case("Sec-WebSocket-Protocol")
    {
        n.drop(
            "ws-opts.early-data-header-name",
            format!("links carry early data as `?ed=` in the path, which always uses Sec-WebSocket-Protocol, not {h:?}"),
        );
    }
    let sep = if path.contains('?') { '&' } else { '?' };
    format!("{path}{sep}ed={ed}")
}

/// The Host to write: the explicit field, else a `Host` header.
fn ws_host(host: &Option<String>, headers: &[(String, String)]) -> Option<String> {
    host.clone().or_else(|| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone())
    })
}

/// HTTP-obfuscation hosts: the list, else the `Host` header values.
fn obfs_hosts(hosts: &[String], headers: &[(String, Vec<String>)]) -> Vec<String> {
    if !hosts.is_empty() {
        return hosts.to_vec();
    }
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

fn extra_headers(headers: &[(String, String)], host: Option<&str>, n: &mut Node) {
    let rest: Vec<&str> = headers
        .iter()
        .filter(|(k, v)| !(k.eq_ignore_ascii_case("host") && Some(v.as_str()) == host))
        .map(|(k, _)| k.as_str())
        .collect();
    if !rest.is_empty() {
        n.drop(
            "headers",
            format!(
                "share links carry only the Host header; not written: {}",
                rest.join(", ")
            ),
        );
    }
}

fn xhttp_raw_drops(raw: &Value, n: &mut Node) {
    if let Some(m) = raw.as_map() {
        let rest: Vec<&str> = m
            .iter()
            .map(|(k, _)| k.as_str())
            .filter(|k| !matches!(*k, "path" | "host" | "mode"))
            .collect();
        if !rest.is_empty() {
            n.drop(
                &format!("xhttp-opts.{}", rest.join(", xhttp-opts.")),
                "XHTTP options beyond path, host and mode are not written",
            );
        }
    }
}

fn vmess(p: &Proxy, n: &mut Node) -> String {
    let Protocol::Vmess {
        uuid,
        alter_id,
        security,
        global_padding,
        authenticated_length,
        packet_encoding,
    } = &p.protocol
    else {
        unreachable!()
    };
    if global_padding.is_some() {
        n.drop("global-padding", "the VMess link format has no such field");
    }
    if authenticated_length.is_some() {
        n.drop(
            "authenticated-length",
            "the VMess link format has no such field",
        );
    }
    if packet_encoding.is_some() {
        n.drop("packet-encoding", "the VMess link format has no such field");
    }
    let (mut net, mut ty, mut host, mut path) =
        ("tcp", "none".to_string(), String::new(), String::new());
    let mut mode: Option<String> = None;
    match &p.transport {
        None => {}
        Some(Transport::Ws {
            path: pa,
            host: h,
            headers,
            max_early_data,
            early_data_header,
        }) => {
            net = "ws";
            let h = ws_host(h, headers);
            host = h.clone().unwrap_or_default();
            path = ws_path_with_ed(pa, *max_early_data, early_data_header.as_deref(), n);
            extra_headers(headers, h.as_deref(), n);
        }
        Some(Transport::HttpUpgrade {
            path: pa,
            host: h,
            headers,
        }) => {
            net = "httpupgrade";
            let h = ws_host(h, headers);
            host = h.clone().unwrap_or_default();
            path = pa.clone();
            extra_headers(headers, h.as_deref(), n);
        }
        Some(Transport::Grpc { service_name }) => {
            net = "grpc";
            path = service_name.clone();
        }
        Some(Transport::H2 { hosts, path: pa }) => {
            net = "h2";
            host = hosts.join(",");
            path = pa.clone();
        }
        Some(Transport::Http {
            method,
            paths,
            hosts,
            headers,
        }) => {
            ty = "http".into();
            host = obfs_hosts(hosts, headers).join(",");
            path = paths.join(",");
            http_obfs_drops(method.as_deref(), headers, n);
        }
        Some(Transport::Xhttp {
            path: pa,
            host: h,
            mode: m,
            raw,
        }) => {
            net = "xhttp";
            host = h.clone().unwrap_or_default();
            path = pa.clone();
            if let Some(m) = m {
                ty = m.clone();
                mode = Some(m.clone());
            }
            xhttp_raw_drops(raw, n);
        }
        Some(Transport::Quic) => net = "quic",
    }
    let mut j = serde_json::json!({
        "v": "2",
        "ps": p.name,
        "add": p.server,
        "port": p.port.to_string(),
        "id": uuid,
        "aid": alter_id.to_string(),
        "scy": security,
        "net": net,
        "type": ty,
        "host": host,
        "path": path,
        "tls": "",
    });
    let o = j.as_object_mut().unwrap();
    if let Some(m) = mode {
        o.insert("mode".into(), m.into());
    }
    if let Some(t) = tls_on(p) {
        o.insert("tls".into(), "tls".into());
        o.insert("sni".into(), t.sni.clone().unwrap_or_default().into());
        o.insert("alpn".into(), t.alpn.join(",").into());
        o.insert("fp".into(), t.utls.clone().unwrap_or_default().into());
        if let Some(i) = t.insecure {
            o.insert("allowInsecure".into(), b01(i).into());
            o.insert("insecure".into(), b01(i).into());
        }
        if t.reality.is_some() {
            n.drop(
                "reality-opts",
                "the VMess link format cannot express REALITY",
            );
        }
        if t.cert_fingerprint.is_some() {
            n.drop(
                "fingerprint",
                "the VMess link format has no certificate pin field",
            );
        }
        if t.ech.is_some() {
            n.drop("ech-opts", "the VMess link format has no ECH field");
        }
        tls_common_drops(t, n);
    }
    format!("vmess://{}", b64std(&j.to_string()))
}

fn http_obfs_drops(method: Option<&str>, headers: &[(String, Vec<String>)], n: &mut Node) {
    if let Some(m) = method
        && !m.eq_ignore_ascii_case("GET")
    {
        n.drop(
            "http-opts.method",
            format!("links carry no request method; clients send GET, not {m}"),
        );
    }
    let rest: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
        .map(|(k, _)| k.as_str())
        .collect();
    if !rest.is_empty() {
        n.drop(
            "http-opts.headers",
            format!(
                "links carry only Host for HTTP obfuscation; not written: {}",
                rest.join(", ")
            ),
        );
    }
}

// ---------------------------------------------------------------- vless / trojan

fn v2_style(p: &Proxy, scheme: &str, n: &mut Node) -> String {
    let mut q = Query::default();
    let cred = match &p.protocol {
        Protocol::Vless {
            uuid,
            flow,
            packet_encoding,
            encryption,
        } => {
            q.set(
                "encryption",
                encryption.clone().unwrap_or_else(|| "none".into()),
            );
            q.opt("flow", flow.clone());
            if let Some(pe) = packet_encoding {
                q.set("packetEncoding", pe.clone());
                n.nonstandard.push("packetEncoding");
            }
            uuid.clone()
        }
        Protocol::Trojan { password } => password.clone(),
        _ => unreachable!(),
    };
    match tls_on(p) {
        Some(t) => {
            if let Some(r) = &t.reality {
                q.set("security", "reality");
                q.set("pbk", r.public_key.clone());
                if !r.short_id.is_empty() {
                    q.set("sid", r.short_id.clone());
                }
            } else {
                q.set("security", "tls");
            }
            q.opt("sni", t.sni.clone());
            if !t.alpn.is_empty() {
                q.set("alpn", t.alpn.join(","));
            }
            q.opt("fp", t.utls.clone());
            if let Some(i) = t.insecure {
                q.set("allowInsecure", b01(i));
            }
            if let Some(c) = &t.cert_fingerprint {
                q.set("pcs", c.clone());
            }
            ech_param(t, &mut q, n);
            tls_common_drops(t, n);
        }
        None => q.set("security", "none"),
    }
    let mut typ = "tcp";
    match &p.transport {
        None => {}
        Some(Transport::Ws {
            path,
            host,
            headers,
            max_early_data,
            early_data_header,
        }) => {
            typ = "ws";
            q.set(
                "path",
                ws_path_with_ed(path, *max_early_data, early_data_header.as_deref(), n),
            );
            let host = ws_host(host, headers);
            q.opt("host", host.clone());
            extra_headers(headers, host.as_deref(), n);
        }
        Some(Transport::HttpUpgrade {
            path,
            host,
            headers,
        }) => {
            typ = "httpupgrade";
            q.set("path", path.clone());
            let host = ws_host(host, headers);
            q.opt("host", host.clone());
            extra_headers(headers, host.as_deref(), n);
        }
        Some(Transport::Grpc { service_name }) => {
            typ = "grpc";
            q.set("serviceName", service_name.clone());
        }
        Some(Transport::H2 { hosts, path }) => {
            typ = "http";
            q.set("path", path.clone());
            if !hosts.is_empty() {
                q.set("host", hosts.join(","));
            }
        }
        Some(Transport::Http {
            method,
            paths,
            hosts,
            headers,
        }) => {
            q.set("headerType", "http");
            if !paths.is_empty() {
                q.set("path", paths.join(","));
            }
            let hosts = obfs_hosts(hosts, headers);
            if !hosts.is_empty() {
                q.set("host", hosts.join(","));
            }
            http_obfs_drops(method.as_deref(), headers, n);
        }
        Some(Transport::Xhttp {
            path,
            host,
            mode,
            raw,
        }) => {
            typ = "xhttp";
            q.set("path", path.clone());
            q.opt("host", host.clone());
            q.opt("mode", mode.clone());
            xhttp_raw_drops(raw, n);
        }
        Some(Transport::Quic) => typ = "quic",
    }
    q.0.insert(0, ("type", typ.to_string()));
    format!(
        "{scheme}://{}@{}{}#{}",
        enc(&cred),
        authority(&p.server, p.port),
        q.render(),
        enc(&p.name)
    )
}

// ---------------------------------------------------------------- QUIC family

/// TLS fields QUIC protocols cannot use or links cannot carry.
fn quic_tls(p: &Proxy, n: &mut Node) -> Tls {
    if let Some(tr) = &p.transport {
        n.drop(
            "network",
            format!(
                "`{}` transport cannot be expressed for this protocol",
                tr.name()
            ),
        );
    }
    let t = p.tls.clone().unwrap_or_default();
    if p.tls.as_ref().is_some_and(|t| !t.enabled) {
        n.drop(
            "tls",
            "this protocol always uses TLS; links cannot turn it off",
        );
    }
    if t.reality.is_some() {
        n.drop("reality-opts", "REALITY does not apply to this protocol");
    }
    if t.ech.is_some() {
        n.drop("ech-opts", "this protocol's link has no ECH parameter");
    }
    tls_common_drops(&t, n);
    t
}

/// A mihomo/Hysteria bandwidth (`50`, `50 Mbps`, `1 Gbps`) in whole Mbps.
fn mbps(s: &str) -> Option<u64> {
    let t = s.trim();
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let num: f64 = t[..split].parse().ok()?;
    let unit = t[split..].trim().to_ascii_lowercase();
    let factor = match unit.as_str() {
        "" | "m" | "mbps" | "mb/s" => 1.0,
        "g" | "gbps" | "gb/s" => 1000.0,
        "t" | "tbps" => 1_000_000.0,
        "k" | "kbps" | "kb/s" => 0.001,
        "bps" => 0.000_001,
        _ => return None,
    };
    let v = num * factor;
    (v >= 1.0).then_some(v.round() as u64)
}

fn hysteria(p: &Proxy, n: &mut Node) -> String {
    let Protocol::Hysteria {
        auth,
        up,
        down,
        obfs,
        protocol,
        ports,
        recv_window_conn,
        recv_window,
        disable_mtu_discovery,
    } = &p.protocol
    else {
        unreachable!()
    };
    let t = quic_tls(p, n);
    let mut q = Query::default();
    q.opt("protocol", protocol.clone());
    q.opt("auth", auth.clone());
    q.opt("peer", t.sni.clone());
    if let Some(i) = t.insecure {
        q.set("insecure", b01(i));
    }
    for (key, val, field) in [("upmbps", up, "up"), ("downmbps", down, "down")] {
        if let Some(v) = val {
            match mbps(v) {
                Some(m) => q.set(key, m.to_string()),
                None => n.drop(
                    field,
                    format!("bandwidth {v:?} cannot be converted to whole Mbps"),
                ),
            }
        }
    }
    if !t.alpn.is_empty() {
        q.set("alpn", t.alpn.join(","));
    }
    if let Some(o) = obfs {
        q.set("obfs", "xplus");
        q.set("obfsParam", o.clone());
    }
    q.opt("mport", ports.clone());
    if t.utls.is_some() {
        n.drop("client-fingerprint", "uTLS does not apply to QUIC");
    }
    if t.cert_fingerprint.is_some() {
        n.drop(
            "fingerprint",
            "the Hysteria link format has no certificate pin",
        );
    }
    if recv_window_conn.is_some() {
        n.drop(
            "recv-window-conn",
            "the Hysteria link format has no receive-window field",
        );
    }
    if recv_window.is_some() {
        n.drop(
            "recv-window",
            "the Hysteria link format has no receive-window field",
        );
    }
    if disable_mtu_discovery.is_some() {
        n.drop(
            "disable-mtu-discovery",
            "the Hysteria link format has no such field",
        );
    }
    format!(
        "hysteria://{}{}#{}",
        authority(&p.server, p.port),
        q.render(),
        enc(&p.name)
    )
}

fn hysteria2(p: &Proxy, n: &mut Node) -> String {
    let Protocol::Hysteria2 {
        password,
        ports,
        hop_interval,
        obfs,
        obfs_password,
        up,
        down,
    } = &p.protocol
    else {
        unreachable!()
    };
    let t = quic_tls(p, n);
    let mut q = Query::default();
    q.opt("sni", t.sni.clone());
    if let Some(i) = t.insecure {
        q.set("insecure", b01(i));
    }
    if let Some(o) = obfs {
        q.set("obfs", o.clone());
        q.opt("obfs-password", obfs_password.clone());
    } else if obfs_password.is_some() {
        n.drop("obfs-password", "set without an obfs type");
    }
    q.opt("pinSHA256", t.cert_fingerprint.clone());
    if let Some(ps) = ports {
        q.set("mport", ps.clone());
        n.nonstandard.push("mport");
    }
    if let Some(h) = hop_interval {
        q.set("hop-interval", h.to_string());
        n.nonstandard.push("hop-interval");
    }
    if !t.alpn.is_empty() {
        q.set("alpn", t.alpn.join(","));
        n.nonstandard.push("alpn");
    }
    if let Some(u) = up {
        q.set("up", u.clone());
        n.nonstandard.push("up");
    }
    if let Some(dn) = down {
        q.set("down", dn.clone());
        n.nonstandard.push("down");
    }
    if t.utls.is_some() {
        n.drop("client-fingerprint", "uTLS does not apply to QUIC");
    }
    let user = if password.is_empty() {
        String::new()
    } else {
        format!("{}@", enc(password))
    };
    let qs = q.render();
    let sep = if qs.is_empty() { "" } else { "/" };
    format!(
        "hysteria2://{user}{}{sep}{qs}#{}",
        authority(&p.server, p.port),
        enc(&p.name)
    )
}

fn tuic(p: &Proxy, n: &mut Node) -> String {
    let Protocol::Tuic {
        uuid,
        password,
        token,
        congestion_control,
        udp_relay_mode,
        zero_rtt,
        heartbeat,
    } = &p.protocol
    else {
        unreachable!()
    };
    let t = quic_tls(p, n);
    if token.is_some() {
        n.drop(
            "token",
            "TUIC v4 tokens have no share-link form; the v5 UUID and password are written",
        );
    }
    let mut q = Query::default();
    q.opt("congestion_control", congestion_control.clone());
    q.opt("udp_relay_mode", udp_relay_mode.clone());
    if !t.alpn.is_empty() {
        q.set("alpn", t.alpn.join(","));
    }
    q.opt("sni", t.sni.clone());
    if let Some(i) = t.insecure {
        q.set("allow_insecure", b01(i));
    }
    if let Some(z) = zero_rtt {
        q.set("reduce_rtt", b01(*z));
    }
    if heartbeat.is_some() {
        n.drop(
            "heartbeat-interval",
            "the TUIC link format has no heartbeat field",
        );
    }
    if t.utls.is_some() {
        n.drop("client-fingerprint", "uTLS does not apply to QUIC");
    }
    if t.cert_fingerprint.is_some() {
        n.drop("fingerprint", "the TUIC link format has no certificate pin");
    }
    let user = match password {
        Some(pw) => format!("{}:{}", enc(uuid.as_deref().unwrap_or("")), enc(pw)),
        None => enc(uuid.as_deref().unwrap_or("")),
    };
    format!(
        "tuic://{user}@{}{}#{}",
        authority(&p.server, p.port),
        q.render(),
        enc(&p.name)
    )
}

fn anytls(p: &Proxy, n: &mut Node) -> String {
    let Protocol::AnyTls {
        password,
        idle_session_check_interval,
        idle_session_timeout,
        min_idle_session,
    } = &p.protocol
    else {
        unreachable!()
    };
    let t = quic_tls(p, n);
    let mut q = Query::default();
    q.opt("sni", t.sni.clone());
    if let Some(i) = t.insecure {
        q.set("insecure", b01(i));
    }
    q.opt("fp", t.utls.clone());
    if !t.alpn.is_empty() {
        q.set("alpn", t.alpn.join(","));
    }
    if t.cert_fingerprint.is_some() {
        n.drop(
            "fingerprint",
            "the AnyTLS link format has no certificate pin",
        );
    }
    for (v, f) in [
        (idle_session_check_interval, "idle-session-check-interval"),
        (idle_session_timeout, "idle-session-timeout"),
        (min_idle_session, "min-idle-session"),
    ] {
        if v.is_some() {
            n.drop(f, "session-pool tuning has no AnyTLS link parameter");
        }
    }
    let qs = q.render();
    let sep = if qs.is_empty() { "" } else { "/" };
    format!(
        "anytls://{}@{}{sep}{qs}#{}",
        enc(password),
        authority(&p.server, p.port),
        enc(&p.name)
    )
}

// ---------------------------------------------------------------- naive

fn naive(p: &Proxy, n: &mut Node) -> (&'static str, String) {
    let Protocol::Naive {
        username,
        password,
        extra_headers,
        insecure_concurrency,
        quic,
        quic_congestion_control,
        udp_over_tcp,
        ..
    } = &p.protocol
    else {
        unreachable!()
    };
    let scheme = if *quic { "naive+quic" } else { "naive+https" };
    let mut q = Query::default();
    if let Some(t) = &p.tls {
        if t.sni.is_some() {
            q.opt("sni", t.sni.clone());
            n.nonstandard.push("sni");
        }
        if t.insecure == Some(true) {
            n.drop(
                "skip-cert-verify",
                "NaiveProxy always verifies the server certificate",
            );
        }
        if t.certificate.is_some() {
            n.drop(
                "ca",
                "the NaiveProxy link format has no trusted-certificate parameter",
            );
        }
        let fixed = "NaiveProxy uses Chromium's own TLS handshake; not configurable";
        for (set, field) in [
            (!t.alpn.is_empty(), "alpn"),
            (t.utls.is_some(), "client-fingerprint"),
            (t.cert_fingerprint.is_some(), "fingerprint"),
            (t.reality.is_some(), "reality-opts"),
        ] {
            if set {
                n.drop(field, fixed);
            }
        }
        if t.ech.as_ref().is_some_and(|e| e.enable) {
            n.drop(
                "ech-opts",
                "the NaiveProxy link format has no ECH parameter",
            );
        }
        tls_common_drops(t, n);
    }
    if !extra_headers.is_empty() {
        let lines: Vec<String> = extra_headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        q.set("extra-headers", lines.join("\r\n"));
    }
    if let Some(c) = insecure_concurrency {
        q.set("insecure-concurrency", c.to_string());
        n.nonstandard.push("insecure-concurrency");
    }
    if quic_congestion_control.is_some() {
        n.drop(
            "quic-congestion-control",
            "the NaiveProxy link format has no congestion-control parameter",
        );
    }
    if *udp_over_tcp == Some(true) {
        n.drop(
            "udp-over-tcp",
            "the NaiveProxy link format has no UDP-over-TCP parameter; UDP stays off",
        );
    }
    // `:password@` keeps a password with no username one in every reader
    let cred = match (username, password) {
        (Some(u), Some(pw)) => format!("{}:{}@", enc(u), enc(pw)),
        (Some(u), None) => format!("{}@", enc(u)),
        (None, Some(pw)) => format!(":{}@", enc(pw)),
        (None, None) => String::new(),
    };
    let link = format!(
        "{scheme}://{cred}{}{}#{}",
        authority(&p.server, p.port),
        q.render(),
        enc(&p.name)
    );
    (scheme, link)
}

// ---------------------------------------------------------------- others

fn wireguard(p: &Proxy, wg: &WireGuard, n: &mut Node) -> String {
    no_transport_tls(p, n);
    let mut q = Query::default();
    q.set("publickey", wg.public_key.clone());
    let addrs: Vec<String> = [
        wg.ip.as_ref().map(|a| with_prefix(a, 32)),
        wg.ipv6.as_ref().map(|a| with_prefix(a, 128)),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !addrs.is_empty() {
        q.set("address", addrs.join(","));
    }
    q.opt("presharedkey", wg.pre_shared_key.clone());
    if let Some(r) = &wg.reserved {
        q.set(
            "reserved",
            r.iter().map(u8::to_string).collect::<Vec<_>>().join(","),
        );
    }
    q.opt("mtu", wg.mtu.map(|m| m.to_string()));
    let default_ips = ["0.0.0.0/0", "::/0"];
    if !wg.allowed_ips.is_empty()
        && !(wg.allowed_ips.len() == 2
            && default_ips
                .iter()
                .all(|d| wg.allowed_ips.iter().any(|a| a == d)))
    {
        n.drop(
            "allowed-ips",
            "WireGuard links have no allowed-IPs field; clients route everything (0.0.0.0/0, ::/0)",
        );
    }
    if wg.keepalive.is_some() {
        n.drop(
            "persistent-keepalive",
            "WireGuard links have no keepalive field",
        );
    }
    if !wg.extra_peers.is_empty() {
        n.drop(
            "peers",
            format!(
                "a WireGuard link describes one peer; {} more peer(s) not written",
                wg.extra_peers.len()
            ),
        );
    }
    format!(
        "wireguard://{}@{}/{}#{}",
        enc(&wg.private_key),
        authority(&p.server, p.port),
        q.render(),
        enc(&p.name)
    )
}

/// Adds a prefix length to a bare address (`172.16.0.2` → `172.16.0.2/32`).
fn with_prefix(a: &str, len: u8) -> String {
    if a.contains('/') {
        a.to_string()
    } else {
        format!("{a}/{len}")
    }
}

fn socks(p: &Proxy, user: &Option<String>, password: &Option<String>, n: &mut Node) -> String {
    let mut q = Query::default();
    if let Some(t) = tls_on(p) {
        q.set("tls", "1");
        q.opt("sni", t.sni.clone());
        if let Some(i) = t.insecure {
            q.set("allowInsecure", b01(i));
        }
        n.nonstandard.push("tls");
        tls_extra_drops(t, n);
    }
    if let Some(t) = &p.transport {
        n.drop(
            "network",
            format!("`{}` transport cannot be expressed for SOCKS", t.name()),
        );
    }
    let cred = match (user, password) {
        (Some(u), Some(pw)) => format!("{}@", b64url(&format!("{u}:{pw}"))),
        (Some(u), None) => format!("{}@", b64url(u)),
        (None, Some(_)) => {
            n.drop(
                "password",
                "a password without a username cannot be written",
            );
            String::new()
        }
        (None, None) => String::new(),
    };
    format!(
        "socks://{cred}{}{}#{}",
        authority(&p.server, p.port),
        q.render(),
        enc(&p.name)
    )
}

fn tls_extra_drops(t: &Tls, n: &mut Node) {
    if !t.alpn.is_empty() {
        n.drop("alpn", "this link format has no ALPN parameter");
    }
    if t.utls.is_some() {
        n.drop(
            "client-fingerprint",
            "this link format has no uTLS parameter",
        );
    }
    if t.cert_fingerprint.is_some() {
        n.drop("fingerprint", "this link format has no certificate pin");
    }
    if t.reality.is_some() {
        n.drop("reality-opts", "REALITY does not apply to this protocol");
    }
    if t.ech.is_some() {
        n.drop("ech-opts", "this link format has no ECH parameter");
    }
    tls_common_drops(t, n);
}

fn http(
    p: &Proxy,
    user: &Option<String>,
    password: &Option<String>,
    headers: &[(String, String)],
    n: &mut Node,
) -> String {
    let mut q = Query::default();
    let scheme = match tls_on(p) {
        Some(t) => {
            q.opt("sni", t.sni.clone());
            if let Some(i) = t.insecure {
                q.set("allowInsecure", b01(i));
            }
            if !q.0.is_empty() {
                n.nonstandard.push("sni/allowInsecure");
            }
            tls_extra_drops(t, n);
            "https"
        }
        None => "http",
    };
    if let Some(t) = &p.transport {
        n.drop(
            "network",
            format!("`{}` transport cannot be expressed for HTTP", t.name()),
        );
    }
    if !headers.is_empty() {
        let keys: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
        n.drop(
            "headers",
            format!(
                "HTTP proxy links carry no headers; not written: {}",
                keys.join(", ")
            ),
        );
    }
    let cred = match (user, password) {
        (Some(u), Some(pw)) => format!("{}:{}@", enc(u), enc(pw)),
        (Some(u), None) => format!("{}@", enc(u)),
        (None, Some(_)) => {
            n.drop(
                "password",
                "a password without a username cannot be written",
            );
            String::new()
        }
        (None, None) => String::new(),
    };
    format!(
        "{scheme}://{cred}{}{}#{}",
        authority(&p.server, p.port),
        q.render(),
        enc(&p.name)
    )
}

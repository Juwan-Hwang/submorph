//! Xray-core JSON output, written against the Xray-core v26.11.9 config
//! loader (`infra/conf`): flat outbound settings, `streamSettings` with
//! `rawSettings` / `xhttpSettings` / `hysteriaSettings`, `finalmask` for
//! Hysteria2 obfuscation, port hopping and bandwidth, routing rules with
//! `geosite:` / `geoip:` from Xray's own databases, and balancers fed by an
//! observatory.
//!
//! Xray has no proxy groups. A `select` group becomes its default (first)
//! member; `url-test`, `fallback` and `load-balance` become balancers. A
//! balancer picks its members by tag prefix, so a member whose tag is the
//! start of another tag is renamed. Everything Xray cannot express (the
//! removed HTTP/2 and QUIC transports, `allowInsecure`, DNS over TLS...) is
//! reported.

use crate::ConvertOptions;
use crate::diag::{Diagnostics, Kind, group_loc, proxy_loc, rule_loc};
use crate::model::*;
use crate::output::iosutil::{self, DomainPat};
use crate::output::rulesets::{self, Geo};
use crate::value::Value;
use serde_json::{Value as J, json};
use std::collections::{HashMap, HashSet};

type Map = serde_json::Map<String, J>;

const CLIENT: &str = "Xray";
const DIRECT: &str = "DIRECT";
const REJECT: &str = "REJECT";
const DNS_OUT: &str = "dns-out";
/// Inbound tag of queries the built-in DNS sends through the router.
const DNS_IN: &str = "dns-in";
/// Most DNF terms one rule may expand into before it is reported instead.
const MAX_TERMS: usize = 64;

/// Shadowsocks methods Xray-core accepts (`cipherFromString` and the
/// Shadowsocks 2022 method table).
const SS_METHODS: &[&str] = &[
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-poly1305",
    "chacha20-ietf-poly1305",
    "xchacha20-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

/// Codes in the `geoip-lite` database bundled with Xray-core releases
/// (XTLS/Xray-rules-dat). Any other code needs a full geoip.dat.
const GEOIP_LITE: &[&str] = &[
    "blacklist-ir",
    "blacklist-ru",
    "cloudflare",
    "cloudfront",
    "cn",
    "doh",
    "facebook",
    "fastly",
    "google",
    "in-cn",
    "in-cn@cmcc",
    "in-cn@ctcc",
    "in-cn@cucc",
    "in-ir",
    "in-ru",
    "ir",
    "netflix",
    "private",
    "ru",
    "telegram",
    "tor",
    "twitter",
];

/// uTLS fingerprints Xray-core knows by these names.
const FINGERPRINTS: &[&str] = &[
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
    "randomizednoalpn",
];

/// Renders a config as Xray-core JSON.
pub fn render(cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
    let root = Renderer::new(cfg, d).run(opts);
    let mut s = serde_json::to_string_pretty(&root).unwrap_or_default();
    s.push('\n');
    s
}

/// Where traffic for a policy name goes. Ids are outbound or balancer names
/// before tags are made prefix-free.
#[derive(Debug, Clone, PartialEq)]
enum Route {
    Outbound(String),
    Balancer(String),
}

struct Balancer {
    id: String,
    members: Vec<String>,
    strategy: &'static str,
    url: Option<String>,
    interval: Option<u64>,
}

/// One rule condition: Xray ANDs the fields of a rule and ORs the values
/// inside one field.
type Cond = Vec<(&'static str, Vec<String>)>;

struct UserRules {
    rules: Vec<(Cond, Route)>,
    /// Some rule matches on the destination IP of a domain request.
    resolve_ip: bool,
    /// The rules end with a catch-all (`MATCH`).
    has_final: bool,
}

/// Fields written as one comma-separated string rather than a list.
const STRING_FIELDS: &[&str] = &["port", "sourcePort", "localPort", "network"];

struct Renderer<'a> {
    cfg: &'a Config,
    d: &'a mut Diagnostics,
    /// Outbounds by id, in output order.
    outbounds: Vec<(String, J)>,
    /// Node name to outbound id, for nodes that converted.
    node_ids: HashMap<String, String>,
    /// Ids of outbounds that are nodes (relay hops included).
    nodes: HashSet<String>,
    groups: HashMap<String, Group>,
    /// Group name to its route, once resolved (`None`: unusable).
    group_routes: HashMap<String, Option<Route>>,
    balancers: Vec<Balancer>,
    /// Rule-provider name to its conditions or the reason it has none.
    providers: HashMap<String, Result<Vec<Cond>, String>>,
    /// Final tag of an outbound id, when it differs from the id.
    tags: HashMap<String, String>,
    reject_used: bool,
}

fn obj(pairs: Vec<(&str, J)>) -> J {
    J::Object(
        pairs
            .into_iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}
fn opt_s(v: &Option<String>) -> J {
    v.as_ref().map_or(J::Null, |s| json!(s))
}
fn strs(v: &[String]) -> J {
    if v.is_empty() { J::Null } else { json!(v) }
}

impl<'a> Renderer<'a> {
    fn new(cfg: &'a Config, d: &'a mut Diagnostics) -> Self {
        Renderer {
            cfg,
            d,
            outbounds: Vec::new(),
            node_ids: HashMap::new(),
            nodes: HashSet::new(),
            groups: HashMap::new(),
            group_routes: HashMap::new(),
            balancers: Vec::new(),
            providers: HashMap::new(),
            tags: HashMap::new(),
            reject_used: false,
        }
    }

    fn run(mut self, opts: &ConvertOptions) -> J {
        let cfg = self.cfg;
        let (groups, rules) = crate::output::default_groups(cfg, opts, self.d);
        self.report_general();

        // ---- nodes
        for p in &cfg.proxies {
            if let Some(o) = self.node(p) {
                let mut id = p.name.clone();
                if [DIRECT, REJECT, DNS_OUT].contains(&id.as_str()) {
                    let mut n = 2;
                    while cfg.proxies.iter().any(|q| q.name == format!("{id} {n}")) {
                        n += 1;
                    }
                    id = format!("{id} {n}");
                    self.d.info(
                        Kind::Renamed,
                        proxy_loc(&p.name),
                        Some("name"),
                        format!("renamed to {id:?}: {:?} is a built-in outbound", p.name),
                    );
                }
                self.node_ids.insert(p.name.clone(), id.clone());
                self.nodes.insert(id.clone());
                self.outbounds.push((id, o));
            }
        }

        // providers whose nodes could not be written in (see proxy_providers)
        for (name, _) in &cfg.proxy_providers {
            self.d.warn(
                Kind::Unsupported,
                format!("proxy-provider {name:?}"),
                None,
                format!(
                    "{CLIENT} cannot read proxy providers; its nodes are not included ({})",
                    crate::proxy_providers::FETCH_HINT
                ),
            );
        }

        // ---- groups
        self.groups = groups.iter().map(|g| (g.name.clone(), g.clone())).collect();
        for g in &groups {
            self.resolve(&g.name, &mut Vec::new());
        }
        self.dialer_proxies();

        // ---- rules (before tags are final: they only name ids)
        let mut route_rules: Vec<(Cond, Route)> = Vec::new();
        let tun = cfg.tun.as_ref().filter(|t| t.enable);
        let hijack = tun.is_some_and(|t| !t.dns_hijack.is_empty());
        if hijack {
            route_rules.push((
                vec![
                    ("inboundTag", vec!["tun-in".into()]),
                    ("port", vec!["53".into()]),
                ],
                Route::Outbound(DNS_OUT.into()),
            ));
        }
        let (inbounds, inbound_rules) = self.inbounds(opts);
        route_rules.extend(inbound_rules);
        let (dns, fake_dns, dns_rules) = self.dns();
        route_rules.extend(dns_rules);
        let user = self.rules(&rules);
        route_rules.extend(user.rules);
        self.report_geoip(&route_rules);

        // ---- outbounds and tags
        let direct = (
            DIRECT.to_string(),
            json!({"protocol": "freedom", "tag": DIRECT}),
        );
        if user.has_final {
            self.outbounds.push(direct);
        } else {
            // unmatched traffic takes the first outbound; mihomo sends it DIRECT
            self.outbounds.insert(0, direct);
        }
        if self.reject_used {
            self.outbounds.push((
                REJECT.into(),
                json!({"protocol": "blackhole", "tag": REJECT}),
            ));
        }
        if hijack {
            self.outbounds
                .push((DNS_OUT.into(), json!({"protocol": "dns", "tag": DNS_OUT})));
        }
        self.prefix_free_tags();

        let mut outbounds = Vec::with_capacity(self.outbounds.len());
        for (id, mut o) in std::mem::take(&mut self.outbounds) {
            o["tag"] = json!(self.tag(&id));
            if let Some(det) = o
                .pointer_mut("/streamSettings/sockopt/dialerProxy")
                .and_then(|v| v.as_str().map(str::to_string))
            {
                o["streamSettings"]["sockopt"]["dialerProxy"] = json!(self.tag(&det));
            }
            outbounds.push(o);
        }

        // ---- routing
        let mut routing = Map::new();
        routing.insert(
            "domainStrategy".into(),
            json!(if user.resolve_ip {
                "IPOnDemand"
            } else {
                "AsIs"
            }),
        );
        let rules_json: Vec<J> = route_rules
            .into_iter()
            .map(|(c, r)| self.rule_json(c, &r))
            .collect();
        routing.insert("rules".into(), J::Array(compact(rules_json)));
        let observatory = self.balancers_json(&mut routing);

        // ---- assemble
        let mut root = Map::new();
        let level = match cfg.general.log_level.as_deref().unwrap_or("warning") {
            "silent" => "none",
            "warn" => "warning",
            l => l,
        };
        root.insert("log".into(), json!({"loglevel": level}));
        if let Some(dns) = dns {
            root.insert("dns".into(), dns);
        }
        if let Some(f) = fake_dns {
            root.insert("fakeDns".into(), f);
        }
        if !inbounds.is_empty() {
            root.insert("inbounds".into(), J::Array(inbounds));
        }
        root.insert("outbounds".into(), J::Array(outbounds));
        root.insert("routing".into(), J::Object(routing));
        if let Some(o) = observatory {
            root.insert("observatory".into(), o);
        }
        J::Object(root)
    }

    fn tag(&self, id: &str) -> String {
        self.tags.get(id).cloned().unwrap_or_else(|| id.to_string())
    }

    fn report_general(&mut self) {
        let cfg = self.cfg;
        let g = &cfg.general;
        let mut dropped: Vec<String> = Vec::new();
        for (k, set) in [
            ("external-controller", g.external_controller.is_some()),
            ("secret", g.secret.is_some()),
            ("find-process-mode", g.find_process_mode.is_some()),
            ("interface-name", g.interface_name.is_some()),
            ("routing-mark", g.routing_mark.is_some()),
        ] {
            if set {
                dropped.push(k.into());
            }
        }
        dropped.extend(
            cfg.extra
                .iter()
                .map(|(k, _)| k.clone())
                .filter(|k| k != "listeners" && k != "tunnels"),
        );
        if !dropped.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                "general",
                None,
                format!(
                    "{CLIENT} has no equivalent for: {}; dropped",
                    dropped.join(", ")
                ),
            );
        }
        if let Some(m) = &g.mode
            && !m.eq_ignore_ascii_case("rule")
        {
            self.d.warn(
                Kind::Approximated,
                "general",
                Some("mode"),
                format!("{CLIENT} has no {m:?} mode; rules are written as for rule mode"),
            );
        }
    }

    // ------------------------------------------------------------ nodes

    fn node(&mut self, p: &Proxy) -> Option<J> {
        let loc = proxy_loc(&p.name);
        let drop = |d: &mut Diagnostics, why: String| -> Option<J> {
            d.error(
                Kind::Unsupported,
                &loc,
                None,
                format!("{why}; node dropped"),
            );
            None
        };
        let addr = || json!(p.server);
        let mut stream = Map::new();
        let (protocol, settings) = match &p.protocol {
            Protocol::Shadowsocks {
                cipher,
                password,
                plugin,
                udp_over_tcp,
                ..
            } => {
                if !SS_METHODS.contains(&cipher.to_ascii_lowercase().as_str()) {
                    return drop(
                        self.d,
                        format!("{CLIENT} does not support the Shadowsocks cipher `{cipher}`"),
                    );
                }
                if *udp_over_tcp == Some(true) {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("udp-over-tcp"),
                        format!("{CLIENT} Shadowsocks has no UDP over TCP; UDP is sent as UDP"),
                    );
                }
                match plugin {
                    None => {}
                    Some(SsPlugin::V2ray {
                        mode,
                        tls,
                        host,
                        path,
                        mux,
                        skip_cert_verify,
                    }) => {
                        if mode != "websocket" {
                            return drop(
                                self.d,
                                format!("v2ray-plugin mode `{mode}` has no {CLIENT} equivalent"),
                            );
                        }
                        if *mux == Some(true) {
                            return drop(
                                self.d,
                                format!(
                                    "v2ray-plugin multiplexing carries Shadowsocks inside mux.cool, which {CLIENT} cannot do (its mux runs inside the proxy protocol)"
                                ),
                            );
                        }
                        stream.insert("network".into(), json!("ws"));
                        stream.insert(
                            "wsSettings".into(),
                            obj(vec![
                                ("path", json!(path.as_deref().unwrap_or("/"))),
                                ("host", opt_s(host)),
                            ]),
                        );
                        if *tls {
                            let t = Tls {
                                enabled: true,
                                sni: host.clone(),
                                insecure: *skip_cert_verify,
                                ..Tls::default()
                            };
                            self.tls(&t, p, &mut stream);
                        }
                        self.d.info(
                            Kind::Approximated,
                            &loc,
                            Some("plugin"),
                            "v2ray-plugin written as Shadowsocks over a WebSocket stream, which is what the plugin sends",
                        );
                    }
                    Some(other) => {
                        let name = match other {
                            SsPlugin::Obfs { .. } => "obfs",
                            SsPlugin::ShadowTls { .. } => "shadow-tls",
                            SsPlugin::Other { name, .. } => name,
                            SsPlugin::V2ray { .. } => unreachable!(),
                        };
                        return drop(
                            self.d,
                            format!("{CLIENT} has no Shadowsocks plugins (`{name}`)"),
                        );
                    }
                }
                (
                    "shadowsocks",
                    json!({"address": addr(), "port": p.port, "method": cipher, "password": password}),
                )
            }
            Protocol::Vmess {
                uuid,
                alter_id,
                security,
                global_padding,
                authenticated_length,
                packet_encoding,
            } => {
                if *alter_id > 0 {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("alterId"),
                        format!("{CLIENT} speaks VMess AEAD only; alterId {alter_id} dropped (the server must accept AEAD)"),
                    );
                }
                let sec = security.to_ascii_lowercase();
                let sec = match sec.as_str() {
                    "auto" | "aes-128-gcm" | "chacha20-poly1305" => sec,
                    _ => {
                        self.d.info(
                            Kind::Approximated,
                            &loc,
                            Some("cipher"),
                            format!("{CLIENT} VMess has no `{security}` security; using auto (the server accepts any)"),
                        );
                        "auto".into()
                    }
                };
                if global_padding.is_some() || packet_encoding.is_some() {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        None,
                        format!("{CLIENT} sets VMess padding and UDP packet encoding itself; global-padding / packet-encoding dropped"),
                    );
                }
                let experiments = if *authenticated_length == Some(true) {
                    json!("AuthenticatedLength")
                } else {
                    J::Null
                };
                (
                    "vmess",
                    obj(vec![
                        ("address", addr()),
                        ("port", json!(p.port)),
                        ("id", json!(uuid)),
                        ("security", json!(sec)),
                        ("experiments", experiments),
                    ]),
                )
            }
            Protocol::Vless {
                uuid,
                flow,
                packet_encoding,
                encryption,
            } => {
                let flow = flow.clone().filter(|f| !f.is_empty());
                if let Some(f) = &flow
                    && f != "xtls-rprx-vision"
                    && f != "xtls-rprx-vision-udp443"
                {
                    return drop(
                        self.d,
                        format!("{CLIENT} does not support the VLESS flow `{f}`"),
                    );
                }
                if packet_encoding.as_deref().is_some_and(|e| e != "xudp") {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("packet-encoding"),
                        format!("{CLIENT} VLESS always uses XUDP; packet-encoding dropped"),
                    );
                }
                (
                    "vless",
                    obj(vec![
                        ("address", addr()),
                        ("port", json!(p.port)),
                        ("id", json!(uuid)),
                        (
                            "encryption",
                            json!(
                                encryption
                                    .as_deref()
                                    .filter(|e| !e.is_empty())
                                    .unwrap_or("none")
                            ),
                        ),
                        ("flow", opt_s(&flow)),
                    ]),
                )
            }
            Protocol::Trojan { password } => (
                "trojan",
                json!({"address": addr(), "port": p.port, "password": password}),
            ),
            Protocol::Hysteria2 {
                password,
                ports,
                hop_interval,
                obfs,
                obfs_password,
                up,
                down,
            } => {
                let mut udp_masks: Vec<J> = Vec::new();
                if let Some(ps) = ports {
                    let list = iosutil::port_items(ps).join(",");
                    let mut interval = hop_interval.unwrap_or(30);
                    if interval < 5 {
                        self.d.info(
                            Kind::Approximated,
                            &loc,
                            Some("hop-interval"),
                            format!("{CLIENT} hops ports every 5 seconds at most; {interval}s raised to 5s"),
                        );
                        interval = 5;
                    }
                    udp_masks.push(json!({
                        "type": "udphop",
                        "settings": {"mode": "intervalRemote", "interval": interval, "remotePorts": list}
                    }));
                }
                match obfs.as_deref() {
                    None | Some("") => {}
                    Some("salamander") => udp_masks.push(json!({
                        "type": "salamander",
                        "settings": {"password": obfs_password.as_deref().unwrap_or_default()}
                    })),
                    Some(o) => {
                        return drop(
                            self.d,
                            format!("Hysteria2 obfs `{o}` has no {CLIENT} equivalent"),
                        );
                    }
                }
                let bw = |v: &Option<String>| {
                    iosutil::mbps(v).map_or(J::Null, |n| json!(format!("{n} mbps")))
                };
                let quic = obj(vec![("brutalUp", bw(up)), ("brutalDown", bw(down))]);
                let mut mask = Map::new();
                if !udp_masks.is_empty() {
                    mask.insert("udp".into(), J::Array(udp_masks));
                }
                if quic.as_object().is_some_and(|q| !q.is_empty()) {
                    mask.insert("quicParams".into(), quic);
                }
                stream.insert("network".into(), json!("hysteria"));
                stream.insert(
                    "hysteriaSettings".into(),
                    json!({"version": 2, "auth": password}),
                );
                let mut t = p.tls.clone().unwrap_or_default();
                t.enabled = true;
                if t.alpn.is_empty() {
                    t.alpn = vec!["h3".into()];
                }
                t.utls = None;
                self.tls(&t, p, &mut stream);
                if !mask.is_empty() {
                    stream.insert("finalmask".into(), J::Object(mask));
                }
                (
                    "hysteria",
                    json!({"version": 2, "address": addr(), "port": p.port}),
                )
            }
            Protocol::WireGuard(wg) => ("wireguard", self.wireguard(p, wg)),
            Protocol::Socks5 { user, password } => (
                "socks",
                obj(vec![
                    ("address", addr()),
                    ("port", json!(p.port)),
                    ("user", opt_s(user)),
                    ("pass", opt_s(password)),
                ]),
            ),
            Protocol::Http {
                user,
                password,
                headers,
            } => {
                let h: Map = headers.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
                (
                    "http",
                    obj(vec![
                        ("address", addr()),
                        ("port", json!(p.port)),
                        ("user", opt_s(user)),
                        ("pass", opt_s(password)),
                        ("headers", if h.is_empty() { J::Null } else { J::Object(h) }),
                    ]),
                )
            }
            Protocol::Direct => ("freedom", json!({})),
            Protocol::Hysteria { .. } => {
                return drop(self.d, format!("{CLIENT} supports Hysteria v2 only"));
            }
            other => {
                let name = match other {
                    Protocol::ShadowsocksR { .. } => "ShadowsocksR",
                    Protocol::Tuic { .. } => "TUIC",
                    Protocol::AnyTls { .. } => "AnyTLS",
                    Protocol::Ssh { .. } => "SSH",
                    Protocol::Snell { .. } => "Snell",
                    Protocol::Mieru { .. } => "mieru",
                    Protocol::Other { kind } => kind,
                    _ => unreachable!(),
                };
                return drop(self.d, format!("{CLIENT} does not support {name}"));
            }
        };

        // ---- transport and TLS (V2Ray-family protocols)
        if matches!(
            p.protocol,
            Protocol::Vmess { .. } | Protocol::Vless { .. } | Protocol::Trojan { .. }
        ) && let Some(tr) = &p.transport
            && let Err(why) = self.transport(tr, p, &mut stream)
        {
            return drop(self.d, why);
        }
        if matches!(
            p.protocol,
            Protocol::Vmess { .. }
                | Protocol::Vless { .. }
                | Protocol::Trojan { .. }
                | Protocol::Socks5 { .. }
                | Protocol::Http { .. }
        ) && let Some(t) = p.tls.as_ref().filter(|t| t.enabled)
        {
            if t.reality.is_some()
                && !matches!(
                    stream.get("network").and_then(J::as_str),
                    None | Some("raw" | "xhttp" | "grpc")
                )
            {
                return drop(
                    self.d,
                    format!(
                        "{CLIENT} REALITY works over RAW, XHTTP and gRPC only, not {}",
                        p.transport.as_ref().map_or("tcp", Transport::name)
                    ),
                );
            }
            self.tls(t, p, &mut stream);
        }
        let encrypted = stream.contains_key("security")
            || matches!(&p.protocol, Protocol::Vless { encryption: Some(e), .. } if !e.is_empty() && e != "none");
        if matches!(p.protocol, Protocol::Vless { .. } | Protocol::Trojan { .. })
            && !encrypted
            && !is_private_address(&p.server)
        {
            return drop(
                self.d,
                format!(
                    "{CLIENT} refuses {} without TLS to a public address",
                    if matches!(p.protocol, Protocol::Vless { .. }) {
                        "VLESS"
                    } else {
                        "Trojan"
                    }
                ),
            );
        }

        // ---- dialer
        let mut sockopt = Map::new();
        let dl = &p.dial;
        if let Some(i) = &dl.interface {
            sockopt.insert("interface".into(), json!(i));
        }
        if let Some(m) = dl.routing_mark {
            sockopt.insert("mark".into(), json!(m));
        }
        if dl.tfo == Some(true) {
            sockopt.insert("tcpFastOpen".into(), json!(true));
        }
        if dl.mptcp == Some(true) {
            sockopt.insert("tcpMptcp".into(), json!(true));
        }
        if let Some(v) = &dl.ip_version {
            let strategy = match v.as_str() {
                "ipv4" => Some("ForceIPv4"),
                "ipv6" => Some("ForceIPv6"),
                "ipv4-prefer" | "prefer_ipv4" => Some("UseIPv4v6"),
                "ipv6-prefer" | "prefer_ipv6" => Some("UseIPv6v4"),
                _ => None,
            };
            if let Some(s) = strategy
                && p.server.parse::<std::net::IpAddr>().is_err()
            {
                sockopt.insert("domainStrategy".into(), json!(s));
            }
        }
        if let Some(det) = &dl.detour {
            // resolved to an outbound tag once groups are known
            sockopt.insert("dialerProxy".into(), json!(det));
        }
        if !sockopt.is_empty() {
            stream.insert("sockopt".into(), J::Object(sockopt));
        }

        if p.udp == Some(false) {
            self.d.info(
                Kind::FieldDropped,
                &loc,
                Some("udp"),
                format!("{CLIENT} outbounds cannot disable UDP; `udp: false` was not carried over"),
            );
        }
        let mut extra: Vec<&str> = Vec::new();
        for (k, v) in &p.extra {
            if k == "smux" {
                if v.get("enabled").and_then(Value::as_bool) == Some(true) {
                    self.d.warn(
                        Kind::FieldDropped,
                        &loc,
                        Some("smux"),
                        format!("sing-mux is not compatible with {CLIENT}'s mux.cool; multiplexing dropped"),
                    );
                }
            } else {
                extra.push(k);
            }
        }
        if !extra.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                &loc,
                None,
                format!(
                    "{CLIENT} has no equivalent for: {}; dropped",
                    extra.join(", ")
                ),
            );
        }

        let mut o = Map::new();
        o.insert("tag".into(), json!(p.name));
        o.insert("protocol".into(), json!(protocol));
        o.insert("settings".into(), settings);
        if !stream.is_empty() {
            o.insert("streamSettings".into(), J::Object(stream));
        }
        Some(J::Object(o))
    }

    fn wireguard(&mut self, p: &Proxy, wg: &WireGuard) -> J {
        let loc = proxy_loc(&p.name);
        let cidr = |ip: &str, bits: u8| {
            if ip.contains('/') {
                ip.to_string()
            } else {
                format!("{ip}/{bits}")
            }
        };
        let mut address = Vec::new();
        if let Some(ip) = &wg.ip {
            address.push(cidr(ip, 32));
        }
        if let Some(ip) = &wg.ipv6 {
            address.push(cidr(ip, 128));
        }
        let endpoint = |host: &str, port: u64| {
            if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        };
        let allowed = |v: &[String]| -> J {
            if v.is_empty() {
                json!(["0.0.0.0/0", "::/0"])
            } else {
                json!(v)
            }
        };
        let mut peers = vec![obj(vec![
            ("endpoint", json!(endpoint(&p.server, p.port.into()))),
            ("publicKey", json!(wg.public_key)),
            ("preSharedKey", opt_s(&wg.pre_shared_key)),
            ("allowedIPs", allowed(&wg.allowed_ips)),
            ("keepAlive", wg.keepalive.map_or(J::Null, |k| json!(k))),
        ])];
        for (i, raw) in wg.extra_peers.iter().enumerate() {
            let text = |k: &str| raw.get(k).and_then(Value::as_string);
            match (
                text("server"),
                raw.get("port").and_then(Value::as_u64),
                text("public-key"),
            ) {
                (Some(server), Some(port), Some(key)) => {
                    if raw.get("reserved").is_some() {
                        self.d.info(
                            Kind::FieldDropped,
                            &loc,
                            Some("peers.reserved"),
                            format!("{CLIENT} takes `reserved` per device, not per peer; peer {} keeps the device value", i + 2),
                        );
                    }
                    peers.push(obj(vec![
                        ("endpoint", json!(endpoint(&server, port))),
                        ("publicKey", json!(key)),
                        ("preSharedKey", opt_s(&text("pre-shared-key"))),
                        (
                            "allowedIPs",
                            allowed(
                                &raw.get("allowed-ips")
                                    .map(Value::as_str_list)
                                    .unwrap_or_default(),
                            ),
                        ),
                    ]));
                }
                _ => self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("peers"),
                    format!("peer {} has no server, port or public-key; dropped", i + 2),
                ),
            }
        }
        obj(vec![
            ("secretKey", json!(wg.private_key)),
            ("address", strs(&address)),
            ("peers", J::Array(peers)),
            ("mtu", wg.mtu.map_or(J::Null, |m| json!(m))),
            (
                "reserved",
                wg.reserved.as_ref().map_or(J::Null, |r| json!(r)),
            ),
        ])
    }

    /// Writes the transport into `stream`; `Err` when Xray cannot carry it.
    fn transport(&mut self, t: &Transport, p: &Proxy, stream: &mut Map) -> Result<(), String> {
        let loc = proxy_loc(&p.name);
        let headers = |h: &[(String, String)]| -> J {
            let m: Map = h
                .iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
                .map(|(k, v)| (k.clone(), json!(v)))
                .collect();
            if m.is_empty() { J::Null } else { J::Object(m) }
        };
        let host_of = |host: &Option<String>, h: &[(String, String)]| -> Option<String> {
            host.clone().or_else(|| {
                h.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.clone())
            })
        };
        let (network, key, settings) = match t {
            Transport::Ws {
                path,
                host,
                headers: h,
                max_early_data,
                early_data_header,
            } => {
                let mut path = path.clone();
                if let Some(ed) = max_early_data
                    && !path.contains("ed=")
                {
                    if early_data_header
                        .as_deref()
                        .is_some_and(|x| !x.eq_ignore_ascii_case("Sec-WebSocket-Protocol"))
                    {
                        self.d.info(
                            Kind::Approximated,
                            &loc,
                            Some("ws-opts.early-data-header-name"),
                            format!(
                                "{CLIENT} sends WebSocket early data in Sec-WebSocket-Protocol only"
                            ),
                        );
                    }
                    path.push(if path.contains('?') { '&' } else { '?' });
                    path.push_str(&format!("ed={ed}"));
                }
                (
                    "ws",
                    "wsSettings",
                    obj(vec![
                        ("path", json!(path)),
                        ("host", opt_s(&host_of(host, h))),
                        ("headers", headers(h)),
                    ]),
                )
            }
            Transport::HttpUpgrade {
                path,
                host,
                headers: h,
            } => (
                "httpupgrade",
                "httpupgradeSettings",
                obj(vec![
                    ("path", json!(path)),
                    ("host", opt_s(&host_of(host, h))),
                    ("headers", headers(h)),
                ]),
            ),
            Transport::Grpc { service_name } => {
                ("grpc", "grpcSettings", json!({"serviceName": service_name}))
            }
            Transport::Http {
                method,
                paths,
                hosts,
                headers: h,
            } => {
                let mut hdrs = Map::new();
                if !hosts.is_empty() {
                    hdrs.insert("Host".into(), json!(hosts));
                }
                for (k, v) in h {
                    if !(k.eq_ignore_ascii_case("host") && !hosts.is_empty()) {
                        hdrs.insert(k.clone(), json!(v));
                    }
                }
                let request = obj(vec![
                    ("method", opt_s(method)),
                    ("path", strs(paths)),
                    (
                        "headers",
                        if hdrs.is_empty() {
                            J::Null
                        } else {
                            J::Object(hdrs)
                        },
                    ),
                ]);
                (
                    "raw",
                    "rawSettings",
                    json!({"header": {"type": "http", "request": request}}),
                )
            }
            Transport::Xhttp {
                path,
                host,
                mode,
                raw,
            } => (
                "xhttp",
                "xhttpSettings",
                self.xhttp(path, host, mode, raw, &loc),
            ),
            Transport::H2 { .. } => {
                return Err(format!(
                    "{CLIENT} removed the HTTP/2 transport (XHTTP replaces it)"
                ));
            }
            Transport::Quic => {
                return Err(format!(
                    "{CLIENT} removed the QUIC transport (XHTTP over HTTP/3 replaces it)"
                ));
            }
        };
        stream.insert("network".into(), json!(network));
        stream.insert(key.into(), settings);
        Ok(())
    }

    /// `xhttpSettings` from mihomo `xhttp-opts`.
    fn xhttp(
        &mut self,
        path: &str,
        host: &Option<String>,
        mode: &Option<String>,
        raw: &Value,
        loc: &str,
    ) -> J {
        let mut o = Map::new();
        o.insert("path".into(), json!(path));
        if let Some(h) = host {
            o.insert("host".into(), json!(h));
        }
        if let Some(m) = mode {
            o.insert("mode".into(), json!(m));
        }
        let mut dropped = Vec::new();
        for (k, v) in raw.as_map().map(Vec::as_slice).unwrap_or_default() {
            let text = || v.as_string().map_or(J::Null, |s| json!(s));
            match k.as_str() {
                "path" | "host" | "mode" => {}
                "headers" => {
                    let h: Map = v
                        .as_map()
                        .map(|m| {
                            m.iter()
                                .filter_map(|(k, v)| Some((k.clone(), json!(v.as_string()?))))
                                .collect()
                        })
                        .unwrap_or_default();
                    o.insert("headers".into(), J::Object(h));
                }
                "no-grpc-header" => {
                    o.insert("noGRPCHeader".into(), json!(v.as_bool().unwrap_or(false)));
                }
                "no-sse-header" => {
                    o.insert("noSSEHeader".into(), json!(v.as_bool().unwrap_or(false)));
                }
                "x-padding-bytes" => {
                    o.insert("xPaddingBytes".into(), text());
                }
                "sc-max-each-post-bytes" => {
                    o.insert("scMaxEachPostBytes".into(), text());
                }
                "sc-min-posts-interval-ms" => {
                    o.insert("scMinPostsIntervalMs".into(), text());
                }
                "reuse-settings" => {
                    let mut x = Map::new();
                    for (k, v) in v.as_map().map(Vec::as_slice).unwrap_or_default() {
                        let key = match k.as_str() {
                            "max-concurrency" => "maxConcurrency",
                            "max-connections" => "maxConnections",
                            "c-max-reuse-times" => "cMaxReuseTimes",
                            "h-max-request-times" => "hMaxRequestTimes",
                            "h-max-reusable-secs" => "hMaxReusableSecs",
                            _ => {
                                dropped.push(format!("reuse-settings.{k}"));
                                continue;
                            }
                        };
                        if let Some(s) = v.as_string() {
                            x.insert(key.into(), json!(s));
                        }
                    }
                    if !x.is_empty() {
                        o.insert("xmux".into(), J::Object(x));
                    }
                }
                _ => dropped.push(k.clone()),
            }
        }
        if !dropped.is_empty() {
            self.d.warn(
                Kind::FieldDropped,
                loc,
                Some("xhttp-opts"),
                format!("not carried over to {CLIENT}: {}", dropped.join(", ")),
            );
        }
        J::Object(o)
    }

    /// Writes `security` and its settings into `stream`.
    fn tls(&mut self, t: &Tls, p: &Proxy, stream: &mut Map) {
        let loc = proxy_loc(&p.name);
        let mut fp = t
            .utls
            .clone()
            .map(|f| f.to_ascii_lowercase())
            .filter(|f| !f.is_empty() && f != "none");
        if let Some(f) = &fp
            && !FINGERPRINTS.contains(&f.as_str())
        {
            self.d.info(
                Kind::Approximated,
                &loc,
                Some("client-fingerprint"),
                format!("uTLS fingerprint `{f}` is unknown to {CLIENT}; using chrome"),
            );
            fp = Some("chrome".into());
        }
        if let Some(r) = &t.reality {
            stream.insert("security".into(), json!("reality"));
            stream.insert(
                "realitySettings".into(),
                obj(vec![
                    ("serverName", opt_s(&t.sni)),
                    ("fingerprint", json!(fp.as_deref().unwrap_or("chrome"))),
                    ("publicKey", json!(r.public_key)),
                    (
                        "shortId",
                        if r.short_id.is_empty() {
                            J::Null
                        } else {
                            json!(r.short_id)
                        },
                    ),
                ]),
            );
            return;
        }
        let pin = t.cert_fingerprint.as_deref().and_then(|f| {
            let hex: String = f.chars().filter(|c| *c != ':').collect();
            if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                Some(hex.to_ascii_lowercase())
            } else {
                self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("fingerprint"),
                    format!("{CLIENT} pins certificates by SHA-256 (64 hex digits); {f:?} dropped"),
                );
                None
            }
        });
        if t.insecure == Some(true) && pin.is_none() {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("skip-cert-verify"),
                format!("{CLIENT} removed allowInsecure; the server certificate is verified (set mihomo `fingerprint` to pin a self-signed one)"),
            );
        }
        if t.client_cert.is_some() {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("certificate"),
                "client certificates are passed as file paths in mihomo; dropped",
            );
        }
        let ech = match &t.ech {
            Some(e) if e.enable => match &e.config {
                Some(c) => json!(c),
                None => {
                    self.d.info(
                        Kind::FieldDropped,
                        &loc,
                        Some("ech-opts"),
                        "ECH without a config list was not carried over",
                    );
                    J::Null
                }
            },
            _ => J::Null,
        };
        stream.insert("security".into(), json!("tls"));
        let settings = obj(vec![
            ("serverName", opt_s(&t.sni)),
            ("alpn", strs(&t.alpn)),
            ("fingerprint", opt_s(&fp)),
            ("pinnedPeerCertSha256", opt_s(&pin)),
            ("echConfigList", ech),
        ]);
        if settings.as_object().is_some_and(|s| !s.is_empty()) {
            stream.insert("tlsSettings".into(), settings);
        }
    }

    /// Points `dialer-proxy` chains at an outbound, or removes them.
    fn dialer_proxies(&mut self) {
        let mut outbounds = std::mem::take(&mut self.outbounds);
        for (id, o) in &mut outbounds {
            let Some(det) = o
                .pointer("/streamSettings/sockopt/dialerProxy")
                .and_then(J::as_str)
                .map(str::to_string)
            else {
                continue;
            };
            // relay hops already name the hop before them
            if self.nodes.contains(&det) && !self.node_ids.contains_key(&det) {
                continue;
            }
            let target = match self.resolve(&det, &mut Vec::new()) {
                Some(Route::Outbound(t)) if t != *id => Some(t),
                Some(Route::Balancer(b)) => {
                    let first = self.balancer_fallback(&b);
                    self.d.warn(
                        Kind::Approximated,
                        proxy_loc(id),
                        Some("dialer-proxy"),
                        format!("{CLIENT} chains through one outbound, not a balancer; using {det:?}'s first member {first:?}"),
                    );
                    Some(first)
                }
                _ => None,
            };
            let sockopt = o["streamSettings"]["sockopt"].as_object_mut().unwrap();
            match target {
                Some(t) => {
                    sockopt.insert("dialerProxy".into(), json!(t));
                }
                None => {
                    self.d.warn(
                        Kind::FieldDropped,
                        proxy_loc(id),
                        Some("dialer-proxy"),
                        format!("chain target {det:?} does not exist; removed"),
                    );
                    sockopt.remove("dialerProxy");
                    if sockopt.is_empty() {
                        let s = o["streamSettings"].as_object_mut().unwrap();
                        s.remove("sockopt");
                        if s.is_empty() {
                            o.as_object_mut().unwrap().remove("streamSettings");
                        }
                    }
                }
            }
        }
        // relay clones were appended while resolving
        outbounds.append(&mut self.outbounds);
        self.outbounds = outbounds;
    }

    // ----------------------------------------------------------- groups

    /// Where traffic for `name` (a node, a group or a built-in policy) goes.
    fn resolve(&mut self, name: &str, stack: &mut Vec<String>) -> Option<Route> {
        match name.to_ascii_uppercase().as_str() {
            "DIRECT" => return Some(Route::Outbound(DIRECT.into())),
            "REJECT" | "REJECT-DROP" | "REJECT-TINYGIF" | "REJECT-NO-DROP" => {
                self.reject_used = true;
                return Some(Route::Outbound(REJECT.into()));
            }
            _ => {}
        }
        if let Some(r) = self.group_routes.get(name) {
            return r.clone();
        }
        if self.groups.contains_key(name) {
            if stack.iter().any(|s| s == name) {
                self.d.error(
                    Kind::Invalid,
                    group_loc(name),
                    None,
                    format!(
                        "groups refer to each other in a loop ({} → {name}); dropped",
                        stack.join(" → ")
                    ),
                );
                return None;
            }
            stack.push(name.to_string());
            let r = self.group(name, stack);
            stack.pop();
            self.group_routes.insert(name.to_string(), r.clone());
            return r;
        }
        self.node_ids.get(name).cloned().map(Route::Outbound)
    }

    fn group(&mut self, name: &str, stack: &mut Vec<String>) -> Option<Route> {
        let g = self.groups[name].clone();
        let loc = group_loc(name);
        let members = iosutil::expand_members(&g, self.cfg, self.d);
        let mut routes: Vec<(String, Route)> = Vec::new();
        for m in &members {
            if matches!(m.to_ascii_uppercase().as_str(), "PASS" | "COMPATIBLE") {
                self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("proxies"),
                    format!("member {m} removed: {CLIENT} has no such policy"),
                );
                continue;
            }
            match self.resolve(m, stack) {
                Some(r) => routes.push((m.clone(), r)),
                None => self.d.warn(
                    Kind::FieldDropped,
                    &loc,
                    Some("proxies"),
                    format!("member {m:?} does not exist or was dropped"),
                ),
            }
        }
        if routes.is_empty() {
            self.d.warn(
                Kind::Approximated,
                &loc,
                None,
                "group has no usable members; it routes to DIRECT",
            );
            return Some(Route::Outbound(DIRECT.into()));
        }
        let first = || routes[0].clone();
        match &g.kind {
            GroupKind::Relay => self.relay(&g, &routes),
            GroupKind::UrlTest | GroupKind::Fallback | GroupKind::LoadBalance { .. } => {
                let strategy = match &g.kind {
                    GroupKind::UrlTest => "leastPing",
                    GroupKind::Fallback => {
                        self.d.warn(
                            Kind::Approximated,
                            &loc,
                            Some("type"),
                            format!("{CLIENT} has no fallback order; the balancer picks the lowest-latency live member"),
                        );
                        "leastPing"
                    }
                    GroupKind::LoadBalance { strategy } => {
                        if strategy.as_deref() == Some("round-robin") {
                            "roundRobin"
                        } else {
                            self.d.warn(
                                Kind::Approximated,
                                &loc,
                                Some("strategy"),
                                format!(
                                    "{CLIENT} has no {} balancing; members are picked at random",
                                    strategy.as_deref().unwrap_or("consistent-hashing")
                                ),
                            );
                            "random"
                        }
                    }
                    _ => unreachable!(),
                };
                self.balancer(&g, &routes, strategy)
            }
            GroupKind::Select | GroupKind::Other(_) => {
                let (m, r) = first();
                if let GroupKind::Other(t) = &g.kind {
                    self.d.warn(
                        Kind::Approximated,
                        &loc,
                        Some("type"),
                        format!("unknown group type `{t}`; it routes to its first member {m:?}"),
                    );
                } else if routes.len() > 1 {
                    self.d.warn(
                        Kind::Approximated,
                        &loc,
                        None,
                        format!(
                            "{CLIENT} has no selectable groups; it routes to its first member {m:?}"
                        ),
                    );
                }
                Some(r)
            }
        }
    }

    fn balancer(
        &mut self,
        g: &Group,
        routes: &[(String, Route)],
        strategy: &'static str,
    ) -> Option<Route> {
        let loc = group_loc(&g.name);
        let mut members: Vec<String> = Vec::new();
        for (m, r) in routes {
            let ids = match r {
                Route::Outbound(t) => vec![t.clone()],
                Route::Balancer(b) => {
                    self.d.info(
                        Kind::Approximated,
                        &loc,
                        Some("proxies"),
                        format!(
                            "{CLIENT} balancers cannot nest; group {m:?} contributes its members"
                        ),
                    );
                    self.balancers
                        .iter()
                        .find(|x| &x.id == b)
                        .map(|x| x.members.clone())
                        .unwrap_or_default()
                }
            };
            for id in ids {
                if !members.contains(&id) {
                    members.push(id);
                }
            }
        }
        if members.len() == 1 {
            return Some(Route::Outbound(members.remove(0)));
        }
        for (field, set) in [
            ("tolerance", g.tolerance.is_some()),
            ("lazy", g.lazy.is_some()),
            ("timeout", g.timeout.is_some()),
        ] {
            if set {
                self.d.info(
                    Kind::FieldDropped,
                    &loc,
                    Some(field),
                    format!("{CLIENT} balancers have no `{field}`; dropped"),
                );
            }
        }
        self.balancers.push(Balancer {
            id: g.name.clone(),
            members,
            strategy,
            url: g.url.clone(),
            interval: g.interval,
        });
        Some(Route::Balancer(g.name.clone()))
    }

    /// A -> B -> C: each hop is a copy of its node dialing through the hop
    /// before it.
    fn relay(&mut self, g: &Group, routes: &[(String, Route)]) -> Option<Route> {
        let mut hops: Vec<(String, J)> = Vec::with_capacity(routes.len());
        for (i, (m, r)) in routes.iter().enumerate() {
            let src = match r {
                Route::Outbound(t) if self.nodes.contains(t) => self
                    .outbounds
                    .iter()
                    .find(|(id, _)| id == t)
                    .map(|(_, o)| o.clone()),
                _ => None,
            };
            let Some(mut o) = src else {
                self.d.error(
                    Kind::Unsupported,
                    group_loc(&g.name),
                    Some("proxies"),
                    format!("relay member {m:?} is not a plain node (groups and built-in policies cannot be chained); group dropped"),
                );
                return None;
            };
            if let Some((prev, _)) = hops.last() {
                let stream = o
                    .as_object_mut()
                    .unwrap()
                    .entry("streamSettings")
                    .or_insert_with(|| json!({}));
                stream
                    .as_object_mut()
                    .unwrap()
                    .entry("sockopt")
                    .or_insert_with(|| json!({}))["dialerProxy"] = json!(prev);
            }
            hops.push((format!("{}/{}#{}", g.name, i + 1, m), o));
        }
        let last = hops.last().map(|(id, _)| id.clone());
        for (id, o) in hops {
            self.nodes.insert(id.clone());
            self.outbounds.push((id, o));
        }
        last.map(Route::Outbound)
    }

    fn balancer_fallback(&self, id: &str) -> String {
        self.balancers
            .iter()
            .find(|b| b.id == id)
            .map(|b| b.members[0].clone())
            .unwrap_or_else(|| DIRECT.into())
    }

    /// Renames outbounds so no balancer member's tag starts another tag:
    /// Xray's balancers and observatory select outbounds by tag prefix.
    fn prefix_free_tags(&mut self) {
        let members: Vec<String> = {
            let mut v: Vec<String> = self
                .balancers
                .iter()
                .flat_map(|b| b.members.iter().cloned())
                .collect();
            v.sort();
            v.dedup();
            v
        };
        if members.is_empty() {
            return;
        }
        let ids: Vec<String> = self.outbounds.iter().map(|(id, _)| id.clone()).collect();
        loop {
            let all: Vec<String> = ids.iter().map(|i| self.tag(i)).collect();
            let clash = members.iter().find_map(|m| {
                let t = self.tag(m);
                all.iter()
                    .find(|u| **u != t && u.starts_with(&t))
                    .map(|u| (m.clone(), t, u.clone()))
            });
            let Some((id, tag, other)) = clash else { break };
            let mut n = 1;
            let new = loop {
                let c = format!("{tag} #{n}");
                if !all.iter().any(|u| u.starts_with(&c)) {
                    break c;
                }
                n += 1;
            };
            let loc = match self.node_ids.iter().find(|(_, v)| **v == id) {
                Some((name, _)) => proxy_loc(name),
                None => format!("outbound {id:?}"),
            };
            self.d.info(
                Kind::Renamed,
                loc,
                Some("name"),
                format!("renamed to {new:?}: {CLIENT} balancers pick outbounds by tag prefix, and {other:?} starts with {tag:?}"),
            );
            self.tags.insert(id, new);
        }
    }

    fn balancers_json(&self, routing: &mut Map) -> Option<J> {
        if self.balancers.is_empty() {
            return None;
        }
        let list: Vec<J> = self
            .balancers
            .iter()
            .map(|b| {
                let sel: Vec<String> = b.members.iter().map(|m| self.tag(m)).collect();
                json!({
                    "tag": b.id,
                    "selector": sel,
                    "strategy": {"type": b.strategy},
                    "fallbackTag": sel[0],
                })
            })
            .collect();
        routing.insert("balancers".into(), J::Array(list));
        let mut subjects: Vec<String> = Vec::new();
        for b in &self.balancers {
            for m in &b.members {
                let t = self.tag(m);
                if !subjects.contains(&t) {
                    subjects.push(t);
                }
            }
        }
        let url = self.balancers.iter().find_map(|b| b.url.clone());
        let interval = self.balancers.iter().find_map(|b| b.interval);
        Some(obj(vec![
            ("subjectSelector", json!(subjects)),
            ("probeURL", opt_s(&url)),
            (
                "probeInterval",
                interval.map_or(J::Null, |i| json!(format!("{i}s"))),
            ),
            ("enableConcurrency", json!(true)),
        ]))
    }

    // ------------------------------------------------------------ rules

    /// Notes geoip codes the database bundled with Xray-core lacks: Xray
    /// refuses to start on an unknown code.
    fn report_geoip(&mut self, rules: &[(Cond, Route)]) {
        let mut missing: Vec<&str> = Vec::new();
        for (cond, _) in rules {
            for (_, values) in cond {
                for v in values {
                    if let Some(code) = v.strip_prefix("geoip:")
                        && !GEOIP_LITE.contains(&code)
                        && !missing.contains(&v.as_str())
                    {
                        missing.push(v);
                    }
                }
            }
        }
        if !missing.is_empty() {
            self.d.info(
                Kind::Approximated,
                "routing",
                None,
                format!(
                    "{} {} not in the geoip-lite database shipped with Xray-core; install a full geoip.dat (such as Loyalsoldier/v2ray-rules-dat) or Xray stops at startup",
                    missing.join(", "),
                    if missing.len() == 1 { "is" } else { "are" }
                ),
            );
        }
    }

    fn rule_json(&mut self, cond: Cond, route: &Route) -> J {
        let mut o = Map::new();
        for (k, v) in cond {
            let v = if STRING_FIELDS.contains(&k) {
                json!(v.join(","))
            } else {
                json!(v)
            };
            o.insert(k.into(), v);
        }
        match route {
            Route::Outbound(id) => o.insert("outboundTag".into(), json!(self.tag(id))),
            Route::Balancer(b) => o.insert("balancerTag".into(), json!(b)),
        };
        J::Object(o)
    }

    /// The user rules as conditions and routes.
    fn rules(&mut self, rules: &[Rule]) -> UserRules {
        let flat = iosutil::flatten_rules(rules, self.cfg, self.d);
        let mut out = Vec::new();
        let (mut resolve, mut no_resolve, mut has_final) = (false, false, false);
        for r in &flat {
            let loc = rule_loc(r.index, &r.raw);
            let Some(route) = self.resolve(&r.target, &mut Vec::new()) else {
                self.d.error(
                    Kind::Unsupported,
                    &loc,
                    None,
                    format!("target {:?} does not exist or was dropped", r.target),
                );
                continue;
            };
            if r.matcher == Matcher::Match {
                out.push((vec![("network", vec!["tcp".into(), "udp".into()])], route));
                has_final = true;
                continue;
            }
            match self.conds(&r.matcher) {
                Ok(conds) => {
                    if conds.iter().any(|c| c.iter().any(|(k, _)| *k == "ip")) {
                        if r.no_resolve {
                            no_resolve = true;
                        } else {
                            resolve = true;
                        }
                    }
                    out.extend(conds.into_iter().map(|c| (c, route.clone())));
                }
                Err(why) => self.d.error(
                    Kind::Unsupported,
                    &loc,
                    None,
                    format!("{why}; rule dropped"),
                ),
            }
        }
        if resolve && no_resolve {
            self.d.info(
                Kind::Approximated,
                "routing",
                Some("no-resolve"),
                format!("{CLIENT} resolves domains for every IP rule once any rule needs it (domainStrategy IPOnDemand); `no-resolve` is not kept per rule"),
            );
        }
        UserRules {
            rules: out,
            resolve_ip: resolve,
            has_final,
        }
    }

    /// A matcher in disjunctive normal form: any of the conditions matches.
    fn conds(&mut self, m: &Matcher) -> Result<Vec<Cond>, String> {
        let one = |k: &'static str, v: String| Ok(vec![vec![(k, vec![v])]]);
        let ports = |k: &'static str, p: &str| Ok(vec![vec![(k, iosutil::port_items(p))]]);
        match m {
            Matcher::Domain(p) => one("domain", format!("full:{p}")),
            Matcher::DomainSuffix(p) => one("domain", format!("domain:{p}")),
            Matcher::DomainKeyword(p) => one("domain", format!("keyword:{p}")),
            Matcher::DomainRegex(p) => one("domain", format!("regexp:{p}")),
            Matcher::DomainWildcard(p) => one("domain", format!("regexp:{}", wildcard_regex(p))),
            Matcher::Geosite(p) => one("domain", format!("geosite:{}", p.to_ascii_lowercase())),
            Matcher::Geoip(p) => one("ip", geoip(p)),
            Matcher::SrcGeoip(p) => one("sourceIP", geoip(p)),
            Matcher::IpCidr(p) => one("ip", p.clone()),
            Matcher::SrcIpCidr(p) => one("sourceIP", p.clone()),
            Matcher::DstPort(p) => ports("port", p),
            Matcher::SrcPort(p) => ports("sourcePort", p),
            Matcher::InPort(p) => ports("localPort", p),
            Matcher::InName(p) => one("inboundTag", p.clone()),
            Matcher::InUser(p) => one("user", p.clone()),
            Matcher::InType(p) => {
                let tag = match p.to_ascii_uppercase().as_str() {
                    "HTTP" => "http-in",
                    "SOCKS" | "SOCKS5" => "socks-in",
                    "MIXED" => "mixed-in",
                    "TUN" => "tun-in",
                    "REDIR" => "redir-in",
                    "TPROXY" => "tproxy-in",
                    _ => return Err(format!("IN-TYPE {p} has no {CLIENT} inbound")),
                };
                one("inboundTag", tag.into())
            }
            Matcher::ProcessName(p) | Matcher::ProcessPath(p) => one("process", p.clone()),
            Matcher::Network(p) => one("network", p.to_ascii_lowercase()),
            Matcher::RuleSet(name) => self.provider(name),
            Matcher::Or(v) => {
                let mut out = Vec::new();
                for x in v {
                    out.extend(self.conds(x)?);
                }
                if out.len() > MAX_TERMS {
                    return Err(format!(
                        "the rule expands into more than {MAX_TERMS} {CLIENT} rules"
                    ));
                }
                Ok(out)
            }
            Matcher::And(v) => {
                let mut acc: Vec<Cond> = vec![Vec::new()];
                for x in v {
                    let rhs = self.conds(x)?;
                    let mut next = Vec::new();
                    for a in &acc {
                        for b in &rhs {
                            next.push(and(a, b)?);
                        }
                    }
                    if next.len() > MAX_TERMS {
                        return Err(format!(
                            "the rule expands into more than {MAX_TERMS} {CLIENT} rules"
                        ));
                    }
                    acc = next;
                }
                Ok(acc)
            }
            Matcher::Not(_) => Err(format!("{CLIENT} rules cannot negate a condition (NOT)")),
            Matcher::SubRule(..) => Err("nested SUB-RULE inside a logical rule".into()),
            Matcher::Match => Err("MATCH inside a logical rule".into()),
            Matcher::IpAsn(_)
            | Matcher::SrcIpAsn(_)
            | Matcher::IpSuffix(_)
            | Matcher::ProcessNameRegex(_)
            | Matcher::ProcessPathRegex(_)
            | Matcher::Uid(_)
            | Matcher::Dscp(_)
            | Matcher::Other(..) => Err(format!("{CLIENT} has no equivalent matcher")),
        }
    }

    /// The conditions a rule provider stands for (cached; reported once).
    fn provider(&mut self, name: &str) -> Result<Vec<Cond>, String> {
        if let Some(r) = self.providers.get(name) {
            return r.clone();
        }
        let r = match self.cfg.rule_providers.iter().find(|p| p.name == name) {
            Some(p) => self.convert_provider(p),
            None => Err(format!("rule provider {name:?} does not exist")),
        };
        self.providers.insert(name.to_string(), r.clone());
        r
    }

    fn convert_provider(&mut self, p: &RuleProvider) -> Result<Vec<Cond>, String> {
        let loc = format!("rule-provider {:?}", p.name);
        if p.payload.is_empty() {
            if let Some((geo, cat)) = p.url.as_deref().and_then(rulesets::geo_category) {
                let (field, value) = match geo {
                    Geo::Site => ("domain", format!("geosite:{cat}")),
                    Geo::Ip => ("ip", format!("geoip:{cat}")),
                };
                self.d.info(
                    Kind::Approximated,
                    &loc,
                    Some("url"),
                    format!("matched as `{value}` from {CLIENT}'s geo database, the source of the same list"),
                );
                return Ok(vec![vec![(field, vec![value])]]);
            }
            let why = format!(
                "{CLIENT} cannot load rule lists; pass the list content with --provider {}=FILE to inline it",
                p.name
            );
            self.d.error(
                Kind::Unsupported,
                &loc,
                None,
                format!("not converted: {why}"),
            );
            return Err(format!("rule provider {:?} could not be converted", p.name));
        }
        let mut conds: Vec<Cond> = Vec::new();
        let mut dropped = 0usize;
        match p.behavior.as_str() {
            "domain" => {
                let mut domains = Vec::new();
                for e in &p.payload {
                    match domain_rule(&iosutil::domain_pat(e)) {
                        Some(x) => domains.push(x),
                        None => dropped += 1,
                    }
                }
                if !domains.is_empty() {
                    conds.push(vec![("domain", domains)]);
                }
            }
            "ipcidr" => conds.push(vec![("ip", p.payload.clone())]),
            _ => {
                for line in &p.payload {
                    match iosutil::payload_matcher(line).map(|m| self.conds(&m)) {
                        Some(Ok(c)) => conds.extend(c),
                        _ => dropped += 1,
                    }
                }
            }
        }
        if dropped > 0 {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                None,
                format!(
                    "{dropped} of {} entries have no {CLIENT} equivalent and were dropped",
                    p.payload.len()
                ),
            );
        }
        if conds.is_empty() {
            self.d.error(
                Kind::Unsupported,
                &loc,
                None,
                "no entries could be converted",
            );
            return Err(format!("rule provider {:?} could not be converted", p.name));
        }
        Ok(compact_conds(conds))
    }

    // ----------------------------------------------------------- inbounds

    /// Inbounds, and the rules that send a listener's traffic to its proxy.
    fn inbounds(&mut self, opts: &ConvertOptions) -> (Vec<J>, Vec<(Cond, Route)>) {
        let cfg = self.cfg;
        let g = &cfg.general;
        let fakeip = fake_ip(cfg);
        let sniffing = json!({
            "enabled": true,
            "destOverride": if fakeip { json!(["http", "tls", "quic", "fakedns"]) } else { json!(["http", "tls", "quic"]) },
            "routeOnly": !fakeip,
        });
        let listen = if g.allow_lan == Some(true) {
            g.bind_address
                .clone()
                .filter(|b| b != "*")
                .unwrap_or_else(|| "0.0.0.0".into())
        } else {
            "127.0.0.1".into()
        };
        let mut v = Vec::new();
        let mut rules = Vec::new();
        let inbound = |tag: &str, protocol: &str, listen: &str, port: J, settings: J| {
            let mut o = Map::new();
            o.insert("tag".into(), json!(tag));
            o.insert("protocol".into(), json!(protocol));
            o.insert("listen".into(), json!(listen));
            o.insert("port".into(), port);
            o.insert("settings".into(), settings);
            o.insert("sniffing".into(), sniffing.clone());
            o
        };
        let transparent = |mut o: Map, mode: &str| {
            o.insert(
                "streamSettings".into(),
                json!({"sockopt": {"tproxy": mode}}),
            );
            J::Object(o)
        };
        if let Some(p) = g.mixed_port {
            v.push(J::Object(inbound(
                "mixed-in",
                "mixed",
                &listen,
                json!(p),
                json!({"udp": true}),
            )));
        }
        if let Some(p) = g.socks_port {
            v.push(J::Object(inbound(
                "socks-in",
                "socks",
                &listen,
                json!(p),
                json!({"udp": true}),
            )));
        }
        if let Some(p) = g.http_port {
            v.push(J::Object(inbound(
                "http-in",
                "http",
                &listen,
                json!(p),
                json!({}),
            )));
        }
        if let Some(p) = g.redir_port {
            let o = inbound(
                "redir-in",
                "tunnel",
                &listen,
                json!(p),
                json!({"network": "tcp", "followRedirect": true}),
            );
            v.push(transparent(o, "redirect"));
        }
        if let Some(p) = g.tproxy_port {
            let o = inbound(
                "tproxy-in",
                "tunnel",
                &listen,
                json!(p),
                json!({"network": "tcp,udp", "followRedirect": true}),
            );
            v.push(transparent(o, "tproxy"));
        }
        if let Some(t) = cfg.tun.as_ref().filter(|t| t.enable) {
            v.push(self.tun(t, &sniffing));
        }
        for (k, val) in &cfg.extra {
            match k.as_str() {
                "listeners" => {
                    for l in val.as_seq().map(Vec::as_slice).unwrap_or_default() {
                        if let Some((o, rule)) = self.listener(l, &sniffing) {
                            v.push(o);
                            rules.extend(rule);
                        }
                    }
                }
                "tunnels" => {
                    for (i, t) in val
                        .as_seq()
                        .map(Vec::as_slice)
                        .unwrap_or_default()
                        .iter()
                        .enumerate()
                    {
                        if let Some((o, rule)) = self.tunnel(i, t) {
                            v.push(o);
                            rules.extend(rule);
                        }
                    }
                }
                _ => {}
            }
        }
        if v.is_empty() && opts.add_defaults {
            self.d.info(
                Kind::Repaired,
                "inbounds",
                None,
                "the input has no listening ports; added a mixed inbound on 127.0.0.1:7890",
            );
            v.push(J::Object(inbound(
                "mixed-in",
                "mixed",
                "127.0.0.1",
                json!(7890),
                json!({"udp": true}),
            )));
        }
        (v, rules)
    }

    fn tun(&mut self, t: &Tun, sniffing: &J) -> J {
        let loc = "tun";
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
        let gateway: Vec<String> = t.inet4_address.clone();
        let auto_iface = match t.auto_detect_interface {
            Some(false) => J::Null,
            _ if routes.is_empty() => J::Null,
            _ => json!("auto"),
        };
        json!({
            "tag": "tun-in",
            "protocol": "tun",
            "settings": obj(vec![
                ("name", opt_s(&t.device)),
                ("mtu", t.mtu.map_or(J::Null, |m| json!(m))),
                ("gateway", strs(&gateway)),
                ("autoSystemRoutingTable", strs(&routes)),
                ("autoOutboundsInterface", auto_iface),
            ]),
            "sniffing": sniffing,
        })
    }

    /// A mihomo `listeners` entry as an inbound, plus the rule for its `proxy`.
    fn listener(&mut self, l: &Value, sniffing: &J) -> Option<(J, Option<(Cond, Route)>)> {
        let text = |k: &str| l.get(k).and_then(Value::as_string);
        let name = text("name").unwrap_or_default();
        let ty = text("type").unwrap_or_default().to_ascii_lowercase();
        let loc = format!("listener {name:?}");
        let port = l.get("port").and_then(Value::as_string);
        let (Some(port), false) = (port, name.is_empty()) else {
            self.d.warn(
                Kind::Invalid,
                &loc,
                None,
                "listener without a name or port; dropped",
            );
            return None;
        };
        let port = port
            .parse::<u16>()
            .map_or_else(|_| json!(port.replace('/', ",")), |n| json!(n));
        let listen = text("listen").unwrap_or_else(|| "0.0.0.0".into());
        let users: Vec<J> = l
            .get("users")
            .and_then(Value::as_seq)
            .map(|s| {
                s.iter()
                    .filter_map(|u| {
                        Some(json!({"user": u.get("username")?.as_string()?, "pass": u.get("password")?.as_string()?}))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let auth = |mut s: Map| {
            if !users.is_empty() {
                s.insert("accounts".into(), json!(users));
                if ty != "http" {
                    s.insert("auth".into(), json!("password"));
                }
            }
            J::Object(s)
        };
        let udp = || {
            let mut m = Map::new();
            m.insert(
                "udp".into(),
                json!(l.get("udp").and_then(Value::as_bool).unwrap_or(true)),
            );
            m
        };
        let (protocol, settings, tproxy) = match ty.as_str() {
            "mixed" => ("mixed", auth(udp()), None),
            "socks" => ("socks", auth(udp()), None),
            "http" => ("http", auth(Map::new()), None),
            "redir" => (
                "tunnel",
                json!({"network": "tcp", "followRedirect": true}),
                Some("redirect"),
            ),
            "tproxy" => (
                "tunnel",
                json!({"network": "tcp,udp", "followRedirect": true}),
                Some("tproxy"),
            ),
            "tunnel" => {
                let Some((host, tport)) = text("target").as_deref().and_then(split_host_port)
                else {
                    self.d.warn(
                        Kind::Invalid,
                        &loc,
                        Some("target"),
                        "tunnel without a host:port target; dropped",
                    );
                    return None;
                };
                let network = l.get("network").map(Value::as_str_list).unwrap_or_default();
                let network = if network.is_empty() {
                    "tcp,udp".to_string()
                } else {
                    network.join(",")
                };
                (
                    "tunnel",
                    json!({"address": host, "port": tport, "network": network}),
                    None,
                )
            }
            _ => {
                self.d.warn(
                    Kind::Unsupported,
                    &loc,
                    Some("type"),
                    format!("{CLIENT} inbounds are written for mixed, socks, http, redir, tproxy and tunnel listeners only; `{ty}` dropped"),
                );
                return None;
            }
        };
        let mut o = Map::new();
        o.insert("tag".into(), json!(name));
        o.insert("protocol".into(), json!(protocol));
        o.insert("listen".into(), json!(listen));
        o.insert("port".into(), port);
        o.insert("settings".into(), settings);
        if let Some(mode) = tproxy {
            o.insert(
                "streamSettings".into(),
                json!({"sockopt": {"tproxy": mode}}),
            );
        }
        if ty != "tunnel" {
            o.insert("sniffing".into(), sniffing.clone());
        }
        if l.get("rule").is_some() {
            self.d.warn(
                Kind::FieldDropped,
                &loc,
                Some("rule"),
                format!("{CLIENT} has no sub-rules; the listener uses the main rules"),
            );
        }
        let rule = self.listener_route(&name, text("proxy"), &loc);
        Some((J::Object(o), rule))
    }

    /// A mihomo `tunnels` entry (`network,address,target,proxy` text or a map).
    fn tunnel(&mut self, i: usize, t: &Value) -> Option<(J, Option<(Cond, Route)>)> {
        let loc = format!("tunnel #{}", i + 1);
        let (network, address, target, proxy) = match t {
            Value::Map(_) => (
                t.get("network").map(Value::as_str_list).unwrap_or_default(),
                t.get("address").and_then(Value::as_string),
                t.get("target").and_then(Value::as_string),
                t.get("proxy").and_then(Value::as_string),
            ),
            _ => {
                let s = t.as_text().unwrap_or_default();
                let parts: Vec<&str> = s.split(',').map(str::trim).collect();
                (
                    parts
                        .first()
                        .map(|n| n.split('/').map(str::to_string).collect())
                        .unwrap_or_default(),
                    parts.get(1).map(|x| x.to_string()),
                    parts.get(2).map(|x| x.to_string()),
                    parts.get(3).map(|x| x.to_string()),
                )
            }
        };
        let listen = address.as_deref().and_then(split_host_port);
        let target = target.as_deref().and_then(split_host_port);
        let (Some((lhost, lport)), Some((thost, tport))) = (listen, target) else {
            self.d.warn(
                Kind::Invalid,
                &loc,
                None,
                "tunnel needs `address` and `target` as host:port; dropped",
            );
            return None;
        };
        let tag = format!("tunnel-{}", i + 1);
        let network = if network.is_empty() {
            "tcp,udp".into()
        } else {
            network.join(",")
        };
        let o = json!({
            "tag": tag,
            "protocol": "tunnel",
            "listen": lhost,
            "port": lport,
            "settings": {"address": thost, "port": tport, "network": network},
        });
        let rule = self.listener_route(&tag, proxy, &loc);
        Some((o, rule))
    }

    fn listener_route(
        &mut self,
        tag: &str,
        proxy: Option<String>,
        loc: &str,
    ) -> Option<(Cond, Route)> {
        let proxy = proxy?;
        match self.resolve(&proxy, &mut Vec::new()) {
            Some(r) => Some((vec![("inboundTag", vec![tag.to_string()])], r)),
            None => {
                self.d.warn(
                    Kind::FieldDropped,
                    loc,
                    Some("proxy"),
                    format!("proxy {proxy:?} does not exist or was dropped; the main rules apply"),
                );
                None
            }
        }
    }

    // --------------------------------------------------------------- DNS

    /// The `dns` block, the `fakeDns` pools and the rules routing DNS queries.
    fn dns(&mut self) -> (Option<J>, Option<J>, Vec<(Cond, Route)>) {
        let cfg = self.cfg;
        let mut root = Map::new();
        let mut rules = Vec::new();
        let dns = cfg.dns.as_ref().filter(|x| x.enable);
        let hosts = self.hosts(dns.is_none_or(|x| x.use_hosts != Some(false)));
        let Some(dns) = dns else {
            if hosts.is_empty() {
                return (None, None, rules);
            }
            root.insert("hosts".into(), J::Object(hosts));
            return (Some(J::Object(root)), None, rules);
        };
        if !hosts.is_empty() {
            root.insert("hosts".into(), J::Object(hosts));
        }
        let mut detours: Vec<String> = Vec::new();
        let mut servers: Vec<J> = Vec::new();
        let mut main: Vec<Server> = dns
            .nameserver
            .iter()
            .filter_map(|u| self.server(u, &mut detours))
            .collect();
        if main.is_empty() {
            main.push(Server::plain("localhost"));
        }
        let fakeip = fake_ip(cfg);
        let mut fake_dns = None;
        if fakeip {
            let mut pools = vec![json!({
                "ipPool": dns.fake_ip_range.as_deref().unwrap_or("198.18.0.0/15"),
                "poolSize": 65535,
            })];
            if let Some(r6) = &dns.fake_ip_range6 {
                pools.push(json!({"ipPool": r6, "poolSize": 65535}));
            }
            fake_dns = Some(J::Array(pools));
            let filter: Vec<String> = dns
                .fake_ip_filter
                .iter()
                .flat_map(|f| self.dns_domains(f, "fake-ip-filter"))
                .collect();
            if dns.fake_ip_filter_mode.as_deref() == Some("whitelist") {
                if !filter.is_empty() {
                    servers.push(
                        json!({"address": "fakedns", "domains": filter, "skipFallback": true}),
                    );
                }
            } else {
                servers.push(json!("fakedns"));
                if !filter.is_empty() {
                    let mut s = main[0].clone();
                    s.domains = filter;
                    servers.push(s.to_json());
                }
            }
        }
        // nameserver-policy
        for (pat, urls) in &dns.nameserver_policy {
            let domains: Vec<String> = pat
                .split(',')
                .flat_map(|x| self.dns_domains(x, "nameserver-policy"))
                .collect();
            if domains.is_empty() {
                continue;
            }
            let Some(mut s) = urls.iter().find_map(|u| self.server(u, &mut detours)) else {
                continue;
            };
            s.domains = domains;
            s.skip_fallback = true;
            servers.push(s.to_json());
        }
        servers.extend(main.iter().map(Server::to_json));
        root.insert("servers".into(), J::Array(servers));
        if dns.ipv6 == Some(false) || cfg.general.ipv6 == Some(false) {
            root.insert("queryStrategy".into(), json!("UseIPv4"));
        }
        if dns.use_system_hosts == Some(true) {
            root.insert("useSystemHosts".into(), json!(true));
        }
        root.insert("tag".into(), json!(DNS_IN));

        // queries that leave through the router
        for p in &detours {
            if let Some(r) = self.resolve(p, &mut Vec::new()) {
                rules.push((vec![("inboundTag", vec![format!("{DNS_IN}:{p}")])], r));
            }
        }
        if dns.respect_rules != Some(true) {
            rules.push((
                vec![("inboundTag", vec![DNS_IN.to_string()])],
                Route::Outbound(DIRECT.into()),
            ));
        }

        let mut notes: Vec<String> = Vec::new();
        if !dns.default_nameserver.is_empty() {
            notes.push("default-nameserver (DNS server names are resolved by the system)".into());
        }
        if !dns.proxy_server_nameserver.is_empty() {
            notes.push("proxy-server-nameserver (node names are resolved by the system)".into());
        }
        if !dns.direct_nameserver.is_empty() {
            notes.push("direct-nameserver".into());
        }
        if dns.prefer_h3 == Some(true) {
            notes.push("prefer-h3".into());
        }
        if !dns.extra.is_empty() {
            notes.extend(dns.extra.iter().map(|(k, _)| k.clone()));
        }
        if !notes.is_empty() {
            self.d.info(
                Kind::FieldDropped,
                "dns",
                None,
                format!(
                    "{CLIENT} has no equivalent for: {}; dropped",
                    notes.join(", ")
                ),
            );
        }
        if !dns.fallback.is_empty() {
            self.d.warn(
                Kind::Approximated,
                "dns",
                Some("fallback"),
                format!("{CLIENT} has no fallback/fallback-filter; fallback servers are not used"),
            );
        }
        (Some(J::Object(root)), fake_dns, rules)
    }

    /// `hosts` as Xray DNS hosts: domain patterns to IPs or one domain alias.
    fn hosts(&mut self, enabled: bool) -> Map {
        let mut out = Map::new();
        if !enabled {
            return out;
        }
        for (h, values) in &self.cfg.hosts {
            let Some(key) = domain_rule(&iosutil::domain_pat(h)) else {
                self.d.warn(
                    Kind::FieldDropped,
                    "hosts",
                    Some(h),
                    "pattern has no Xray form; dropped",
                );
                continue;
            };
            let key = key
                .strip_prefix("full:")
                .map_or(key.clone(), str::to_string);
            let (ips, names): (Vec<&String>, Vec<&String>) = values
                .iter()
                .partition(|v| v.parse::<std::net::IpAddr>().is_ok());
            let v = match (ips.is_empty(), names.as_slice()) {
                (false, []) => json!(ips),
                (true, [alias]) => json!(alias),
                (_, _) => {
                    self.d.warn(
                        Kind::FieldDropped,
                        "hosts",
                        Some(h),
                        format!("{CLIENT} maps a name to IP addresses or one other name, not both; the names are dropped"),
                    );
                    if ips.is_empty() {
                        continue;
                    }
                    json!(ips)
                }
            };
            out.insert(key, v);
        }
        out
    }

    /// A mihomo DNS pattern as Xray domain rules. `rule-set:` takes the
    /// domains of a rule provider that converted to domain conditions.
    fn dns_domains(&mut self, pat: &str, field: &str) -> Vec<String> {
        let pat = pat.trim();
        let Some(name) = pat.strip_prefix("rule-set:") else {
            return domain_rule(&iosutil::domain_pat(pat)).into_iter().collect();
        };
        let domains: Option<Vec<String>> = self.provider(name).ok().and_then(|conds| {
            conds
                .into_iter()
                .map(|c| match c.as_slice() {
                    [("domain", v)] => Some(v.clone()),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
                .map(|v| v.concat())
        });
        domains.unwrap_or_else(|| {
            self.d.warn(
                Kind::FieldDropped,
                "dns",
                Some(field),
                format!("{pat}: the rule provider has no {CLIENT} domain form; dropped"),
            );
            Vec::new()
        })
    }

    /// A mihomo nameserver URL as an Xray DNS server; `#proxy` detours are
    /// collected and routed by tag.
    fn server(&mut self, url: &str, detours: &mut Vec<String>) -> Option<Server> {
        let (addr, frag) = match url.split_once('#') {
            Some((a, f)) => (a.trim(), Some(f.trim())),
            None => (url.trim(), None),
        };
        let (scheme, rest) = match addr.split_once("://") {
            Some((s, r)) => (s.to_ascii_lowercase(), r),
            None => ("udp".to_string(), addr),
        };
        let warn = |d: &mut Diagnostics, why: String| {
            d.warn(
                Kind::FieldDropped,
                "dns",
                Some("nameserver"),
                format!("{url}: {why}; skipped"),
            );
            None
        };
        let mut detour = None;
        for part in frag.unwrap_or_default().split('&') {
            if part.is_empty() || part.contains('=') || part.eq_ignore_ascii_case(DIRECT) {
                continue;
            }
            if self.resolve(part, &mut Vec::new()).is_some() {
                detour = Some(part.to_string());
            } else {
                self.d.warn(
                    Kind::FieldDropped,
                    "dns",
                    Some("nameserver"),
                    format!("{url}: proxy {part:?} does not exist; queried directly"),
                );
            }
        }
        let mut s = match scheme.as_str() {
            "udp" => {
                let (host, port) = split_host_port(rest.trim_end_matches('/'))
                    .unwrap_or((rest.trim_end_matches('/').to_string(), 53));
                let mut s = Server::plain(&host);
                s.port = (port != 53).then_some(port);
                s
            }
            "tcp" => Server::plain(&format!("tcp://{}", rest.trim_end_matches('/'))),
            "https" => Server::plain(&format!("https://{rest}")),
            "h3" => {
                self.d.info(
                    Kind::Approximated,
                    "dns",
                    Some("nameserver"),
                    format!("{url}: {CLIENT} has no DNS over HTTP/3; queried over HTTPS"),
                );
                Server::plain(&format!("https://{rest}"))
            }
            "quic" => {
                if detour.take().is_some() {
                    self.d.warn(
                        Kind::FieldDropped,
                        "dns",
                        Some("nameserver"),
                        format!("{url}: {CLIENT} queries DNS over QUIC directly only; the proxy is not used"),
                    );
                }
                Server::plain(&format!("quic+local://{}", rest.trim_end_matches('/')))
            }
            "system" | "dhcp" => Server::plain("localhost"),
            "rcode" => return None,
            "tls" => return warn(self.d, format!("{CLIENT} has no DNS over TLS")),
            other => return warn(self.d, format!("DNS scheme `{other}` is not supported")),
        };
        if let Some(p) = detour {
            s.tag = Some(format!("{DNS_IN}:{p}"));
            if !detours.contains(&p) {
                detours.push(p);
            }
        }
        Some(s)
    }
}

/// One DNS server: a plain address string when it has no options.
#[derive(Clone)]
struct Server {
    address: String,
    port: Option<u16>,
    domains: Vec<String>,
    skip_fallback: bool,
    tag: Option<String>,
}

impl Server {
    fn plain(address: &str) -> Server {
        Server {
            address: address.to_string(),
            port: None,
            domains: Vec::new(),
            skip_fallback: false,
            tag: None,
        }
    }

    fn to_json(&self) -> J {
        if self.port.is_none()
            && self.domains.is_empty()
            && !self.skip_fallback
            && self.tag.is_none()
        {
            return json!(self.address);
        }
        obj(vec![
            ("address", json!(self.address)),
            ("port", self.port.map_or(J::Null, |p| json!(p))),
            ("domains", strs(&self.domains)),
            (
                "skipFallback",
                if self.skip_fallback {
                    json!(true)
                } else {
                    J::Null
                },
            ),
            ("tag", opt_s(&self.tag)),
        ])
    }
}

fn fake_ip(cfg: &Config) -> bool {
    cfg.dns
        .as_ref()
        .is_some_and(|x| x.enable && x.enhanced_mode.as_deref() == Some("fake-ip"))
}

/// `geoip:` code; mihomo's `LAN` is Xray's `private`.
fn geoip(code: &str) -> String {
    if iosutil::is_lan(code) {
        "geoip:private".into()
    } else {
        format!("geoip:{}", code.to_ascii_lowercase())
    }
}

/// A mihomo domain pattern as an Xray domain rule.
fn domain_rule(p: &DomainPat) -> Option<String> {
    Some(match p {
        DomainPat::Exact(x) => format!("full:{x}"),
        DomainPat::Suffix(x) => format!("domain:{x}"),
        DomainPat::Subdomains(x) => format!("regexp:\\.{}$", regex_escape(x)),
        DomainPat::OneLabel(x) => format!("regexp:{}", iosutil::one_label_regex(x)),
        DomainPat::Reference(r) => {
            let (kind, name) = r.split_once(':')?;
            (kind == "geosite").then(|| format!("geosite:{}", name.to_ascii_lowercase()))?
        }
    })
}

fn regex_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if ".+*?()[]{}|^$\\".contains(c) {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

/// mihomo DOMAIN-WILDCARD (`*` any run of characters, `?` one) as a regex.
fn wildcard_regex(p: &str) -> String {
    let mut s = String::from("^");
    for c in p.chars() {
        match c {
            '*' => s.push_str(".*"),
            '?' => s.push('.'),
            c => s.push_str(&regex_escape(&c.to_string())),
        }
    }
    s.push('$');
    s
}

/// `host:port` / `[v6]:port`.
fn split_host_port(s: &str) -> Option<(String, u16)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        return Some((h.to_string(), p.parse().ok()?));
    }
    let (h, p) = s.rsplit_once(':')?;
    (!h.contains(':')).then_some(())?;
    Some((h.to_string(), p.parse().ok()?))
}

/// What Xray-core counts as a private destination (`requiresTransportSecurity`):
/// a private, loopback or link-local IP, or `localhost`.
fn is_private_address(server: &str) -> bool {
    match server.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        Ok(std::net::IpAddr::V6(ip)) => {
            ip.is_loopback()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
        Err(_) => {
            let h = server.trim_end_matches('.').to_ascii_lowercase();
            h == "localhost" || h.ends_with(".localhost")
        }
    }
}

/// `a AND b` of two conditions; `Err` when both constrain the same field,
/// which an Xray rule cannot intersect.
fn and(a: &Cond, b: &Cond) -> Result<Cond, String> {
    let mut out = a.clone();
    for (k, v) in b {
        if out.iter().any(|(x, _)| x == k) {
            return Err(format!(
                "{CLIENT} rules cannot require two `{k}` conditions at once (AND)"
            ));
        }
        out.push((k, v.clone()));
    }
    Ok(out)
}

/// Joins consecutive single-field conditions on the same field.
fn compact_conds(conds: Vec<Cond>) -> Vec<Cond> {
    let mut out: Vec<Cond> = Vec::with_capacity(conds.len());
    for c in conds {
        if let (Some(prev), [(k, v)]) = (out.last_mut(), c.as_slice())
            && let [(pk, pv)] = prev.as_mut_slice()
            && pk == k
        {
            for x in v {
                if !pv.contains(x) {
                    pv.push(x.clone());
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Joins consecutive rules that match on the same single field and go to
/// the same place, so a mihomo list of one-item rules becomes a few rules.
/// Order is kept, so first-match semantics do not change.
fn compact(rules: Vec<J>) -> Vec<J> {
    fn parts(r: &J) -> Option<(&String, &J, J)> {
        let o = r.as_object()?;
        if o.len() != 2 {
            return None;
        }
        let (k, v) = o.iter().find(|(k, _)| !k.ends_with("Tag"))?;
        let target = o.iter().find(|(k, _)| k.ends_with("Tag"))?;
        Some((k, v, json!([target.0, target.1])))
    }
    let mut out: Vec<J> = Vec::with_capacity(rules.len());
    for r in rules {
        let merge = match (out.last().and_then(parts), parts(&r)) {
            (Some((pk, pv, pt)), Some((k, v, t))) => {
                pk == k && pt == t && pv.is_array() && v.is_array()
            }
            _ => false,
        };
        if !merge {
            out.push(r);
            continue;
        }
        let (k, v, _) = parts(&r).unwrap();
        let (k, src) = (k.clone(), v.as_array().unwrap().clone());
        let dst = out.last_mut().unwrap()[&k].as_array_mut().unwrap();
        for x in src {
            if !dst.contains(&x) {
                dst.push(x);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(split_host_port("[::1]:53"), Some(("::1".into(), 53)));
        assert_eq!(
            split_host_port("1.1.1.1:5353"),
            Some(("1.1.1.1".into(), 5353))
        );
        assert_eq!(split_host_port("::1"), None);
        assert!(is_private_address("192.168.1.2"));
        assert!(is_private_address("fd00::1"));
        assert!(is_private_address("localhost"));
        assert!(!is_private_address("8.8.8.8"));
        assert!(!is_private_address("example.com"));
        assert_eq!(wildcard_regex("*.a?c.com"), "^.*\\.a.c\\.com$");
        assert_eq!(geoip("LAN"), "geoip:private");
        assert_eq!(
            domain_rule(&iosutil::domain_pat(".lan")).as_deref(),
            Some("regexp:\\.lan$")
        );
        assert_eq!(domain_rule(&iosutil::domain_pat("rule-set:x")), None);
    }

    #[test]
    fn and_rejects_two_conditions_on_one_field() {
        let a: Cond = vec![("domain", vec!["domain:a.com".into()])];
        let b: Cond = vec![("network", vec!["udp".into()])];
        assert_eq!(and(&a, &b).unwrap().len(), 2);
        assert!(and(&a, &a).is_err());
    }
}

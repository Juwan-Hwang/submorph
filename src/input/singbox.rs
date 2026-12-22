//! sing-box configuration input (outbounds, endpoints, route rules, rule sets,
//! DNS and inbounds), written from the public sing-box configuration docs.

use crate::diag::{Diagnostics, Kind, proxy_loc};
use crate::model::*;
use crate::value::{Map, Value};
use crate::variants;
use serde_json::Value as J;

fn st(o: &J, k: &str) -> Option<String> {
    match o.get(k)? {
        J::String(s) if !s.is_empty() => Some(s.clone()),
        J::Number(n) => Some(n.to_string()),
        _ => None,
    }
}
fn bo(o: &J, k: &str) -> Option<bool> {
    o.get(k).and_then(J::as_bool)
}
fn nu(o: &J, k: &str) -> Option<u64> {
    o.get(k).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    })
}
fn strs(o: &J, k: &str) -> Vec<String> {
    match o.get(k) {
        Some(J::Array(a)) => a
            .iter()
            .filter_map(|x| {
                x.as_str()
                    .map(str::to_string)
                    .or_else(|| x.as_u64().map(|n| n.to_string()))
            })
            .collect(),
        Some(J::String(s)) => vec![s.clone()],
        Some(J::Number(n)) => vec![n.to_string()],
        _ => Vec::new(),
    }
}
/// Durations like `30s`, `5m`, `1h` to seconds.
fn secs(o: &J, k: &str) -> Option<u64> {
    let s = st(o, k)?;
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num.parse().ok()?;
    match unit {
        "" | "s" => Some(n),
        "m" => n.checked_mul(60),
        "h" => n.checked_mul(3600),
        "ms" => Some(n.div_ceil(1000)),
        _ => None,
    }
}

/// Builds a [`Config`] from a sing-box JSON document.
pub fn from_json(j: &J, d: &mut Diagnostics) -> Config {
    let mut cfg = Config {
        source: SourceFormat::SingBox,
        ..Default::default()
    };
    let outs: Vec<J> = j
        .get("outbounds")
        .and_then(J::as_array)
        .cloned()
        .unwrap_or_default();
    let eps: Vec<J> = j
        .get("endpoints")
        .and_then(J::as_array)
        .cloned()
        .unwrap_or_default();
    // shadowtls outbounds wrap shadowsocks via `detour`
    let shadowtls: Vec<&J> = outs
        .iter()
        .filter(|o| st(o, "type").as_deref() == Some("shadowtls"))
        .collect();
    let mut block_tags = Vec::new();
    let mut direct_tags = Vec::new();
    for o in outs.iter().chain(eps.iter()) {
        let ty = st(o, "type").unwrap_or_default();
        let tag = st(o, "tag").unwrap_or_else(|| ty.clone());
        match ty.as_str() {
            "selector" | "urltest" => {
                let mut members = strs(o, "outbounds");
                if let Some(def) = st(o, "default")
                    && let Some(i) = members.iter().position(|m| *m == def)
                {
                    let m = members.remove(i);
                    members.insert(0, m);
                }
                cfg.groups.push(Group {
                    name: tag,
                    kind: if ty == "selector" {
                        GroupKind::Select
                    } else {
                        GroupKind::UrlTest
                    },
                    members,
                    use_providers: Vec::new(),
                    url: st(o, "url"),
                    interval: secs(o, "interval"),
                    tolerance: nu(o, "tolerance"),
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
                });
            }
            "direct" => direct_tags.push(tag),
            "block" => block_tags.push(tag),
            "dns" | "shadowtls" => {}
            _ => match outbound_with_variants(o, &ty, &tag, &shadowtls, d) {
                Ok(p) => cfg.proxies.push(p),
                Err(e) => d.error(Kind::Invalid, proxy_loc(&tag), None, e),
            },
        }
    }
    // sing-box rejects repeated tags; renamed so the rest of the config stays usable
    crate::names::rename_duplicates(&mut cfg.proxies, d);
    // Map special tags to Clash built-ins in group members.
    for g in &mut cfg.groups {
        for m in &mut g.members {
            if direct_tags.contains(m) {
                *m = "DIRECT".into();
            } else if block_tags.contains(m) {
                *m = "REJECT".into();
            }
        }
    }
    let fix_target = |t: String| -> String {
        if direct_tags.contains(&t) {
            "DIRECT".into()
        } else if block_tags.contains(&t) {
            "REJECT".into()
        } else {
            t
        }
    };
    if let Some(route) = j.get("route") {
        for rs in route
            .get("rule_set")
            .and_then(J::as_array)
            .cloned()
            .unwrap_or_default()
        {
            cfg.rule_providers.push(rule_set(&rs));
        }
        for (i, r) in route
            .get("rules")
            .and_then(J::as_array)
            .cloned()
            .unwrap_or_default()
            .iter()
            .enumerate()
        {
            let action = st(r, "action").unwrap_or_else(|| "route".into());
            let target = match action.as_str() {
                "route" => match st(r, "outbound") {
                    Some(t) => fix_target(t),
                    None => continue,
                },
                "reject" => {
                    if st(r, "method").as_deref() == Some("drop") {
                        "REJECT-DROP".into()
                    } else {
                        "REJECT".into()
                    }
                }
                // sniff / resolve / hijack-dns are regenerated by every target;
                // route-options and others have no Clash rule equivalent
                "sniff" | "resolve" | "hijack-dns" => continue,
                other => {
                    d.info(
                        Kind::Unsupported,
                        format!("route.rules[{i}]"),
                        None,
                        format!(
                            "rule action {other:?} has no equivalent outside sing-box; skipped"
                        ),
                    );
                    continue;
                }
            };
            if r.get("protocol").and_then(J::as_str) == Some("dns") {
                continue;
            }
            if let Some(mode) = st(r, "clash_mode") {
                d.info(
                    Kind::Approximated,
                    format!("route.rules[{i}]"),
                    None,
                    format!(
                        "clash_mode {mode:?} rule skipped: the mode switch is a client setting, and the client's own Direct/Global mode does the same"
                    ),
                );
                continue;
            }
            if let Some(p) = r.get("protocol") {
                d.warn(
                    Kind::Unsupported,
                    format!("route.rules[{i}]"),
                    Some("protocol"),
                    format!(
                        "rule matching sniffed protocol {p} has no Clash-style equivalent; skipped"
                    ),
                );
                continue;
            }
            match rule_to_matchers(r) {
                Some(ms) => {
                    for m in ms {
                        cfg.rules.push(Rule {
                            matcher: m,
                            target: target.clone(),
                            no_resolve: false,
                            src: false,
                            raw: format!("route.rules[{i}]"),
                        });
                    }
                }
                None => d.warn(
                    Kind::Unsupported,
                    format!("route.rules[{i}]"),
                    None,
                    "rule has no field that converts",
                ),
            }
        }
        if let Some(f) = st(route, "final") {
            cfg.rules.push(Rule {
                matcher: Matcher::Match,
                target: fix_target(f),
                no_resolve: false,
                src: false,
                raw: "route.final".into(),
            });
        }
    }
    if let Some(dns) = j.get("dns") {
        cfg.dns = Some(parse_dns(dns, d));
    }
    for ib in j
        .get("inbounds")
        .and_then(J::as_array)
        .cloned()
        .unwrap_or_default()
    {
        match st(&ib, "type").as_deref() {
            Some("mixed") => cfg.general.mixed_port = nu(&ib, "listen_port").map(|p| p as u16),
            Some("http") => cfg.general.http_port = nu(&ib, "listen_port").map(|p| p as u16),
            Some("socks") => cfg.general.socks_port = nu(&ib, "listen_port").map(|p| p as u16),
            Some("tun") => {
                let addrs = strs(&ib, "address");
                cfg.tun = Some(Tun {
                    enable: true,
                    stack: st(&ib, "stack"),
                    auto_route: bo(&ib, "auto_route"),
                    strict_route: bo(&ib, "strict_route"),
                    mtu: nu(&ib, "mtu").map(|v| v as u32),
                    device: st(&ib, "interface_name"),
                    inet4_address: addrs.iter().filter(|a| !a.contains(':')).cloned().collect(),
                    inet6_address: addrs.iter().filter(|a| a.contains(':')).cloned().collect(),
                    route_address: strs(&ib, "route_address"),
                    route_exclude_address: strs(&ib, "route_exclude_address"),
                    ..Default::default()
                });
            }
            _ => {}
        }
        if bo(&ib, "listen").is_none()
            && st(&ib, "listen").is_some_and(|l| l == "0.0.0.0" || l == "::")
        {
            cfg.general.allow_lan = Some(true);
        }
    }
    if let Some(api) = j.get("experimental").and_then(|e| e.get("clash_api")) {
        cfg.general.external_controller = st(api, "external_controller");
        cfg.general.secret = st(api, "secret");
        cfg.general.mode = st(api, "default_mode").map(|m| m.to_ascii_lowercase());
    }
    if let Some(l) = j.get("log") {
        cfg.general.log_level = st(l, "level").map(|v| {
            match v.as_str() {
                "warn" => "warning",
                "trace" => "debug",
                "fatal" | "panic" => "error",
                other => other,
            }
            .to_string()
        });
    }
    cfg
}

fn tls_of(o: &J) -> Option<Tls> {
    let t = o.get("tls")?;
    if bo(t, "enabled") != Some(true) {
        return None;
    }
    let reality = t
        .get("reality")
        .filter(|r| bo(r, "enabled") == Some(true))
        .map(|r| Reality {
            public_key: st(r, "public_key").unwrap_or_default(),
            short_id: st(r, "short_id").unwrap_or_default(),
        });
    let ech = t
        .get("ech")
        .filter(|e| bo(e, "enabled") == Some(true))
        .map(|e| EchOpts {
            enable: true,
            config: {
                let lines = strs(e, "config");
                let body: String = lines
                    .iter()
                    .filter(|l| !l.starts_with("-----"))
                    .cloned()
                    .collect();
                if body.is_empty() { None } else { Some(body) }
            },
        });
    Some(Tls {
        enabled: true,
        sni: st(t, "server_name"),
        insecure: bo(t, "insecure"),
        alpn: strs(t, "alpn"),
        utls: t
            .get("utls")
            .filter(|u| bo(u, "enabled") == Some(true))
            .map(|u| st(u, "fingerprint").unwrap_or_else(|| "chrome".into())),
        cert_fingerprint: None,
        reality,
        ech,
        client_cert: None,
        client_key: None,
        certificate: None,
    })
}

fn transport_of(o: &J) -> Option<Transport> {
    let t = o.get("transport")?;
    let hdrs = |t: &J| -> (Option<String>, Vec<(String, String)>) {
        let mut host = st(t, "host");
        let mut out = Vec::new();
        if let Some(J::Object(h)) = t.get("headers") {
            for (k, v) in h {
                let v = v.as_str().map(str::to_string).or_else(|| {
                    v.as_array()
                        .and_then(|a| a.first())
                        .and_then(|x| x.as_str())
                        .map(str::to_string)
                });
                if let Some(v) = v {
                    if k.eq_ignore_ascii_case("host") {
                        host = Some(v);
                    } else {
                        out.push((k.clone(), v));
                    }
                }
            }
        }
        (host, out)
    };
    match st(t, "type")?.as_str() {
        "ws" => {
            let (host, headers) = hdrs(t);
            Some(Transport::Ws {
                path: st(t, "path").unwrap_or_else(|| "/".into()),
                host,
                headers,
                max_early_data: nu(t, "max_early_data").map(|v| v as u32),
                early_data_header: st(t, "early_data_header_name"),
            })
        }
        "httpupgrade" => {
            let (host, headers) = hdrs(t);
            Some(Transport::HttpUpgrade {
                path: st(t, "path").unwrap_or_else(|| "/".into()),
                host,
                headers,
            })
        }
        "grpc" => Some(Transport::Grpc {
            service_name: st(t, "service_name").unwrap_or_default(),
        }),
        "http" => {
            let hosts = strs(t, "host");
            if st(t, "method").is_some()
                || o.get("tls")
                    .and_then(|x| x.get("enabled"))
                    .and_then(J::as_bool)
                    != Some(true)
            {
                Some(Transport::Http {
                    method: st(t, "method"),
                    paths: strs(t, "path"),
                    hosts,
                    headers: Vec::new(),
                })
            } else {
                Some(Transport::H2 {
                    hosts,
                    path: st(t, "path").unwrap_or_else(|| "/".into()),
                })
            }
        }
        "quic" => Some(Transport::Quic),
        _ => None,
    }
}

/// An outbound with the other forms of the node it carries under
/// `x-variants` (see [`crate::variants`]). sing-box itself has no such key;
/// the web UI's merge writes it into the sing-box JSON it hands back.
fn outbound_with_variants(
    o: &J,
    ty: &str,
    tag: &str,
    shadowtls: &[&J],
    d: &mut Diagnostics,
) -> Result<Proxy, String> {
    let Some(obj) = o.as_object() else {
        return outbound(o, ty, tag, shadowtls);
    };
    if !obj.contains_key("x-variants") && !obj.contains_key("x-origin") {
        return outbound(o, ty, tag, shadowtls);
    }
    let Value::Map(mut m) = Value::from_json(o) else {
        unreachable!("an object")
    };
    let keys = variants::take_keys(&mut m);
    let mut p = outbound(&Value::Map(m.clone()).to_json(), ty, tag, shadowtls)?;
    p.variants = variants::read(keys, tag, &m, SourceFormat::SingBox, d, |form| {
        outbound(&Value::Map(form).to_json(), ty, tag, shadowtls)
    });
    Ok(p)
}

fn outbound(o: &J, ty: &str, tag: &str, shadowtls: &[&J]) -> Result<Proxy, String> {
    let mut server = st(o, "server").unwrap_or_default();
    let mut port = nu(o, "server_port").unwrap_or(0) as u16;
    let mut tls = tls_of(o);
    let mut extra = Map::new();
    let protocol = match ty {
        "shadowsocks" => {
            let mut plugin = match st(o, "plugin").as_deref() {
                Some("obfs-local") => {
                    let opts = st(o, "plugin_opts").unwrap_or_default();
                    let kv: Vec<(&str, &str)> =
                        opts.split(';').filter_map(|p| p.split_once('=')).collect();
                    let g = |k: &str| kv.iter().find(|(a, _)| *a == k).map(|(_, b)| b.to_string());
                    Some(SsPlugin::Obfs {
                        mode: g("obfs").unwrap_or_else(|| "http".into()),
                        host: g("obfs-host"),
                    })
                }
                Some("v2ray-plugin") => {
                    let opts = st(o, "plugin_opts").unwrap_or_default();
                    let parts: Vec<&str> = opts.split(';').collect();
                    let g = |k: &str| {
                        parts
                            .iter()
                            .find_map(|p| p.strip_prefix(&format!("{k}=")).map(str::to_string))
                    };
                    Some(SsPlugin::V2ray {
                        mode: g("mode").unwrap_or_else(|| "websocket".into()),
                        tls: parts.contains(&"tls"),
                        host: g("host"),
                        path: g("path"),
                        mux: None,
                        skip_cert_verify: None,
                    })
                }
                _ => None,
            };
            if let Some(det) = st(o, "detour")
                && let Some(stls) = shadowtls
                    .iter()
                    .find(|s| st(s, "tag").as_deref() == Some(det.as_str()))
            {
                server = st(stls, "server").unwrap_or(server);
                port = nu(stls, "server_port").map(|p| p as u16).unwrap_or(port);
                plugin = Some(SsPlugin::ShadowTls {
                    host: stls
                        .get("tls")
                        .and_then(|t| st(t, "server_name"))
                        .unwrap_or_default(),
                    password: st(stls, "password"),
                    version: nu(stls, "version").unwrap_or(1) as u8,
                });
                tls = None;
            }
            Protocol::Shadowsocks {
                cipher: st(o, "method").ok_or("missing `method`")?,
                password: st(o, "password").unwrap_or_default(),
                plugin,
                udp_over_tcp: o.get("udp_over_tcp").map(|u| {
                    u.as_bool()
                        .unwrap_or_else(|| bo(u, "enabled").unwrap_or(false))
                }),
                udp_over_tcp_version: o
                    .get("udp_over_tcp")
                    .and_then(|u| nu(u, "version"))
                    .map(|v| v as u8),
            }
        }
        "vmess" => Protocol::Vmess {
            uuid: st(o, "uuid").ok_or("missing `uuid`")?,
            alter_id: nu(o, "alter_id").unwrap_or(0) as u32,
            security: st(o, "security").unwrap_or_else(|| "auto".into()),
            global_padding: bo(o, "global_padding"),
            authenticated_length: bo(o, "authenticated_length"),
            packet_encoding: st(o, "packet_encoding"),
        },
        "vless" => Protocol::Vless {
            uuid: st(o, "uuid").ok_or("missing `uuid`")?,
            flow: st(o, "flow"),
            packet_encoding: st(o, "packet_encoding"),
            encryption: None,
        },
        "trojan" => Protocol::Trojan {
            password: st(o, "password").ok_or("missing `password`")?,
        },
        "hysteria" => Protocol::Hysteria {
            auth: st(o, "auth_str"),
            up: nu(o, "up_mbps").map(|v| format!("{v} Mbps")),
            down: nu(o, "down_mbps").map(|v| format!("{v} Mbps")),
            obfs: st(o, "obfs"),
            protocol: None,
            ports: None,
            recv_window_conn: nu(o, "recv_window_conn"),
            recv_window: nu(o, "recv_window"),
            disable_mtu_discovery: bo(o, "disable_mtu_discovery"),
        },
        "hysteria2" => {
            let ports = strs(o, "server_ports")
                .iter()
                .map(|p| p.replace(':', "-"))
                .collect::<Vec<_>>();
            Protocol::Hysteria2 {
                password: st(o, "password").unwrap_or_default(),
                ports: if ports.is_empty() {
                    None
                } else {
                    Some(ports.join(","))
                },
                hop_interval: secs(o, "hop_interval"),
                obfs: o.get("obfs").and_then(|x| st(x, "type")),
                obfs_password: o.get("obfs").and_then(|x| st(x, "password")),
                up: nu(o, "up_mbps").map(|v| format!("{v} Mbps")),
                down: nu(o, "down_mbps").map(|v| format!("{v} Mbps")),
            }
        }
        "tuic" => Protocol::Tuic {
            uuid: st(o, "uuid"),
            password: st(o, "password"),
            token: None,
            congestion_control: st(o, "congestion_control"),
            udp_relay_mode: st(o, "udp_relay_mode"),
            zero_rtt: bo(o, "zero_rtt_handshake"),
            heartbeat: st(o, "heartbeat"),
        },
        "anytls" => Protocol::AnyTls {
            password: st(o, "password").ok_or("missing `password`")?,
            idle_session_check_interval: secs(o, "idle_session_check_interval"),
            idle_session_timeout: secs(o, "idle_session_timeout"),
            min_idle_session: nu(o, "min_idle_session"),
        },
        "naive" => {
            // TLS is required; only the server name, a trusted certificate
            // and ECH apply to it
            let mut naive_tls = tls.take().unwrap_or_default();
            naive_tls.enabled = true;
            naive_tls.certificate = o.get("tls").and_then(|t| {
                let pem = strs(t, "certificate");
                if pem.is_empty() {
                    st(t, "certificate_path")
                } else {
                    Some(pem.join("\n"))
                }
            });
            tls = Some(naive_tls);
            let uot = o.get("udp_over_tcp");
            Protocol::Naive {
                username: st(o, "username"),
                password: st(o, "password"),
                extra_headers: match o.get("extra_headers") {
                    Some(J::Object(h)) => h
                        .iter()
                        .flat_map(|(k, v)| {
                            // a header may list several values
                            let vals: Vec<&str> = match v {
                                J::Array(a) => a.iter().filter_map(J::as_str).collect(),
                                one => one.as_str().into_iter().collect(),
                            };
                            vals.into_iter().map(move |v| (k.clone(), v.to_string()))
                        })
                        .collect(),
                    _ => Vec::new(),
                },
                insecure_concurrency: nu(o, "insecure_concurrency")
                    .filter(|&c| c > 0)
                    .map(|c| c as u32),
                quic: bo(o, "quic").unwrap_or(false),
                quic_congestion_control: st(o, "quic_congestion_control"),
                udp_over_tcp: uot.map(|u| {
                    u.as_bool()
                        .unwrap_or_else(|| bo(u, "enabled").unwrap_or(false))
                }),
                udp_over_tcp_version: uot.and_then(|u| nu(u, "version")).map(|v| v as u8),
            }
        }
        "snell" => {
            // kept under mihomo's names, which the sing-box, mihomo and
            // Stash outputs read
            if let Some(k) = st(o, "userkey").filter(|k| !k.is_empty()) {
                extra.push(("userkey".into(), Value::str(k)));
            }
            if bo(o, "reuse") == Some(true) {
                extra.push(("reuse".into(), Value::bool(true)));
            }
            if let Some(m) = st(o, "mode").filter(|m| !m.is_empty()) {
                extra.push(("mode".into(), Value::str(m)));
            }
            Protocol::Snell {
                psk: st(o, "psk").ok_or("missing `psk`")?,
                version: nu(o, "version").and_then(|v| u8::try_from(v).ok()),
                obfs_mode: st(o, "obfs_mode").filter(|m| !m.is_empty() && m != "none"),
                obfs_host: st(o, "obfs_host").filter(|h| !h.is_empty()),
            }
        }
        "wireguard" => {
            let peer = o
                .get("peers")
                .and_then(J::as_array)
                .and_then(|a| a.first())
                .cloned()
                .unwrap_or_else(|| o.clone());
            if server.is_empty() {
                server = st(&peer, "address")
                    .or_else(|| st(&peer, "server"))
                    .unwrap_or_default();
                port = nu(&peer, "port")
                    .or_else(|| nu(&peer, "server_port"))
                    .unwrap_or(0) as u16;
            }
            let addrs = {
                let a = strs(o, "address");
                if a.is_empty() {
                    strs(o, "local_address")
                } else {
                    a
                }
            };
            let strip = |a: &String| a.split('/').next().unwrap_or(a).to_string();
            Protocol::WireGuard(WireGuard {
                private_key: st(o, "private_key").ok_or("missing `private_key`")?,
                public_key: st(&peer, "public_key")
                    .or_else(|| st(o, "peer_public_key"))
                    .ok_or("missing peer `public_key`")?,
                pre_shared_key: st(&peer, "pre_shared_key"),
                ip: addrs.iter().find(|a| !a.contains(':')).map(strip),
                ipv6: addrs.iter().find(|a| a.contains(':')).map(strip),
                allowed_ips: strs(&peer, "allowed_ips"),
                reserved: peer.get("reserved").and_then(J::as_array).map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_u64().map(|n| n as u8))
                        .collect()
                }),
                mtu: nu(o, "mtu").map(|v| v as u32),
                keepalive: nu(&peer, "persistent_keepalive_interval").map(|v| v as u32),
                extra_peers: Vec::new(),
            })
        }
        "ssh" => Protocol::Ssh {
            user: st(o, "user").unwrap_or_else(|| "root".into()),
            password: st(o, "password"),
            private_key: {
                let k = strs(o, "private_key");
                if k.is_empty() {
                    None
                } else {
                    Some(k.join("\n"))
                }
            },
            private_key_passphrase: st(o, "private_key_passphrase"),
            host_key: strs(o, "host_key"),
            host_key_algorithms: strs(o, "host_key_algorithms"),
        },
        "socks" => Protocol::Socks5 {
            user: st(o, "username"),
            password: st(o, "password"),
        },
        "http" => Protocol::Http {
            user: st(o, "username"),
            password: st(o, "password"),
            headers: Vec::new(),
        },
        other => return Err(format!("outbound type `{other}` is not supported")),
    };
    // Port hopping: only `server_ports` may be given; the first port of the
    // first range stands in for the single port.
    let port = match (&protocol, port) {
        (Protocol::Hysteria2 { ports: Some(r), .. }, 0) => r
            .split([',', '-'])
            .next()
            .and_then(|x| x.trim().parse::<u16>().ok())
            .unwrap_or(0),
        _ => port,
    };
    if server.is_empty() || port == 0 {
        return Err("missing `server` or `server_port`".into());
    }
    let udp = match strs(o, "network").as_slice() {
        [n] if n == "tcp" => Some(false),
        _ => None,
    };
    Ok(Proxy {
        name: tag.to_string(),
        server,
        port,
        protocol,
        transport: transport_of(o),
        tls,
        udp,
        dial: Dial {
            interface: st(o, "bind_interface"),
            routing_mark: nu(o, "routing_mark").map(|v| v as u32),
            tfo: bo(o, "tcp_fast_open"),
            mptcp: bo(o, "tcp_multi_path"),
            ip_version: st(o, "domain_strategy").map(|s| match s.as_str() {
                "prefer_ipv4" => "ipv4-prefer".into(),
                "prefer_ipv6" => "ipv6-prefer".into(),
                "ipv4_only" => "ipv4".into(),
                "ipv6_only" => "ipv6".into(),
                other => other.to_string(),
            }),
            detour: st(o, "detour").filter(|_| ty != "shadowsocks" || shadowtls.is_empty()),
        },
        extra,
        variants: None,
    })
}

fn rule_set(rs: &J) -> RuleProvider {
    let tag = st(rs, "tag").unwrap_or_default();
    let kind = st(rs, "type").unwrap_or_else(|| "remote".into());
    let mut payload = Vec::new();
    let mut behavior = "classical".to_string();
    if kind == "inline" {
        for r in rs
            .get("rules")
            .and_then(J::as_array)
            .cloned()
            .unwrap_or_default()
        {
            for m in rule_to_matchers(&r).unwrap_or_default() {
                if let Some(line) = crate::output::mihomo::matcher_text(&m) {
                    payload.push(line);
                }
            }
        }
    }
    let url = st(rs, "url");
    if let Some(u) = &url {
        if u.contains("/geoip") {
            behavior = "ipcidr".into();
        } else if u.contains("/geosite") {
            behavior = "domain".into();
        }
    }
    RuleProvider {
        name: tag,
        kind: match kind.as_str() {
            "remote" => "http".into(),
            "local" => "file".into(),
            _ => "inline".into(),
        },
        behavior,
        format: st(rs, "format").map(|f| {
            if f == "binary" {
                "srs".into()
            } else {
                "sing-box-json".into()
            }
        }),
        url,
        path: st(rs, "path"),
        interval: secs(rs, "update_interval"),
        proxy: st(rs, "download_detour"),
        payload,
        extra: Vec::new(),
    }
}

/// Converts one sing-box headless/route rule into Clash matchers. Fields of one
/// category are OR-ed; different categories are AND-ed (sing-box semantics).
pub fn rule_to_matchers(r: &J) -> Option<Vec<Matcher>> {
    if st(r, "type").as_deref() == Some("logical") {
        let subs: Vec<Matcher> = r
            .get("rules")?
            .as_array()?
            .iter()
            .filter_map(rule_to_matchers)
            .map(|v| {
                if v.len() == 1 {
                    v.into_iter().next().unwrap()
                } else {
                    Matcher::Or(v)
                }
            })
            .collect();
        let m = if st(r, "mode").as_deref() == Some("or") {
            Matcher::Or(subs)
        } else {
            Matcher::And(subs)
        };
        return Some(vec![wrap_invert(r, m)]);
    }
    let mut cats: Vec<Vec<Matcher>> = Vec::new();
    let mut domain_cat: Vec<Matcher> = Vec::new();
    domain_cat.extend(strs(r, "domain").into_iter().map(Matcher::Domain));
    domain_cat.extend(
        strs(r, "domain_suffix")
            .into_iter()
            .map(|s| Matcher::DomainSuffix(s.trim_start_matches('.').to_string())),
    );
    domain_cat.extend(
        strs(r, "domain_keyword")
            .into_iter()
            .map(Matcher::DomainKeyword),
    );
    domain_cat.extend(
        strs(r, "domain_regex")
            .into_iter()
            .map(Matcher::DomainRegex),
    );
    domain_cat.extend(strs(r, "geosite").into_iter().map(Matcher::Geosite));
    let mut ip_cat: Vec<Matcher> = strs(r, "ip_cidr")
        .into_iter()
        .map(Matcher::IpCidr)
        .collect();
    ip_cat.extend(strs(r, "geoip").into_iter().map(Matcher::Geoip));
    if bo(r, "ip_is_private") == Some(true) {
        ip_cat.push(Matcher::Geoip("LAN".into()));
    }
    // sing-box merges domain and ip categories into one OR group
    domain_cat.extend(ip_cat);
    let simple = |k: &str, f: fn(String) -> Matcher| -> Vec<Matcher> {
        strs(r, k).into_iter().map(f).collect()
    };
    for c in [
        domain_cat,
        simple("source_ip_cidr", Matcher::SrcIpCidr),
        simple("port", Matcher::DstPort),
        strs(r, "port_range")
            .into_iter()
            .map(|p| Matcher::DstPort(p.replace(':', "-")))
            .collect(),
        simple("source_port", Matcher::SrcPort),
        simple("process_name", Matcher::ProcessName),
        simple("process_path", Matcher::ProcessPath),
        simple("process_path_regex", Matcher::ProcessPathRegex),
        simple("package_name", Matcher::ProcessName),
        simple("user_id", Matcher::Uid),
        simple("network", |n| Matcher::Network(n.to_ascii_uppercase())),
        simple("rule_set", Matcher::RuleSet),
        simple("inbound", Matcher::InName),
    ] {
        if !c.is_empty() {
            cats.push(c);
        }
    }
    if cats.is_empty() {
        return None;
    }
    let out = if cats.len() == 1 && bo(r, "invert") != Some(true) {
        cats.pop().unwrap()
    } else {
        let parts: Vec<Matcher> = cats
            .into_iter()
            .map(|c| {
                if c.len() == 1 {
                    c.into_iter().next().unwrap()
                } else {
                    Matcher::Or(c)
                }
            })
            .collect();
        let m = if parts.len() == 1 {
            parts.into_iter().next().unwrap()
        } else {
            Matcher::And(parts)
        };
        vec![wrap_invert(r, m)]
    };
    Some(out)
}

fn wrap_invert(r: &J, m: Matcher) -> Matcher {
    if bo(r, "invert") == Some(true) {
        Matcher::Not(Box::new(m))
    } else {
        m
    }
}

fn parse_dns(j: &J, d: &mut Diagnostics) -> Dns {
    let mut dns = Dns {
        enable: true,
        ..Default::default()
    };
    let servers = j
        .get("servers")
        .and_then(J::as_array)
        .cloned()
        .unwrap_or_default();
    let final_tag = st(j, "final");
    let mut ordered: Vec<(String, String)> = Vec::new();
    for s in &servers {
        let tag = st(s, "tag").unwrap_or_default();
        let ty = st(s, "type");
        let url = match ty.as_deref() {
            Some("fakeip") => {
                dns.enhanced_mode = Some("fake-ip".into());
                dns.fake_ip_range = st(s, "inet4_range");
                dns.fake_ip_range6 = st(s, "inet6_range");
                continue;
            }
            Some("local") => "system".to_string(),
            Some("udp") => format!(
                "{}{}",
                st(s, "server").unwrap_or_default(),
                nu(s, "server_port")
                    .map(|p| format!(":{p}"))
                    .unwrap_or_default()
            ),
            Some(t @ ("tcp" | "tls" | "quic")) => format!(
                "{t}://{}{}",
                st(s, "server").unwrap_or_default(),
                nu(s, "server_port")
                    .map(|p| format!(":{p}"))
                    .unwrap_or_default()
            ),
            Some(t @ ("https" | "h3")) => format!(
                "{t}://{}{}{}",
                st(s, "server").unwrap_or_default(),
                nu(s, "server_port")
                    .map(|p| format!(":{p}"))
                    .unwrap_or_default(),
                st(s, "path").unwrap_or_else(|| "/dns-query".into())
            ),
            Some("dhcp") => format!(
                "dhcp://{}",
                st(s, "interface").unwrap_or_else(|| "auto".into())
            ),
            Some(_) => continue,
            // legacy format: `address` URL
            None => match st(s, "address") {
                Some(a) if a == "fakeip" => {
                    dns.enhanced_mode = Some("fake-ip".into());
                    continue;
                }
                Some(a) if a == "local" => "system".into(),
                Some(a) if a.starts_with("rcode://") => continue,
                Some(a) => a,
                None => continue,
            },
        };
        // A detour to a proxy is carried as mihomo's `#proxy` suffix.
        let url = match st(s, "detour") {
            Some(det) if !det.eq_ignore_ascii_case("direct") && !url.contains('#') => {
                format!("{url}#{det}")
            }
            _ => url,
        };
        ordered.push((tag, url));
    }
    match st(j, "strategy").as_deref() {
        Some("ipv4_only") => dns.ipv6 = Some(false),
        Some("prefer_ipv4" | "prefer_ipv6" | "ipv6_only") => {
            dns.ipv6 = Some(true);
            d.info(
                Kind::Approximated,
                "dns",
                Some("strategy"),
                format!(
                    "strategy {:?} has no exact Clash equivalent; IPv6 answers are enabled",
                    st(j, "strategy").unwrap_or_default()
                ),
            );
        }
        _ => {}
    }
    if let Some(f) = &final_tag
        && let Some(i) = ordered.iter().position(|(t, _)| t == f)
    {
        let x = ordered.remove(i);
        ordered.insert(0, x);
    }
    dns.nameserver = ordered.iter().take(1).map(|(_, u)| u.clone()).collect();
    dns.default_nameserver = ordered
        .iter()
        .filter(|(_, u)| u.parse::<std::net::IpAddr>().is_ok())
        .map(|(_, u)| u.clone())
        .collect();
    // DNS rules that route domains/rule sets to a server become nameserver-policy
    for (i, r) in j
        .get("rules")
        .and_then(J::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .enumerate()
    {
        let loc = format!("dns.rules[{i}]");
        let Some(server) = st(&r, "server") else {
            continue;
        };
        let Some((_, url)) = ordered.iter().find(|(t, _)| *t == server) else {
            // fakeip / rcode servers are handled by enhanced-mode and rules
            continue;
        };
        let known = [
            "server",
            "action",
            "domain",
            "domain_suffix",
            "rule_set",
            "geosite",
            "disable_cache",
            "rewrite_ttl",
            "strategy",
        ];
        if let Some(o) = r.as_object() {
            for k in o.keys().filter(|k| !known.contains(&k.as_str())) {
                d.warn(
                    Kind::FieldDropped,
                    loc.clone(),
                    Some(k),
                    "this DNS rule condition has no nameserver-policy equivalent; the rule is kept without it",
                );
            }
        }
        for g in strs(&r, "geosite") {
            dns.nameserver_policy
                .push((format!("geosite:{g}"), vec![url.clone()]));
        }
        for d in strs(&r, "domain_suffix") {
            dns.nameserver_policy.push((
                format!("+.{}", d.trim_start_matches('.')),
                vec![url.clone()],
            ));
        }
        for d in strs(&r, "domain") {
            dns.nameserver_policy.push((d, vec![url.clone()]));
        }
        for rs in strs(&r, "rule_set") {
            dns.nameserver_policy
                .push((format!("rule-set:{rs}"), vec![url.clone()]));
        }
    }
    dns
}

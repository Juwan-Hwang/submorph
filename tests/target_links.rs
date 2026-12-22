//! The `uri` and `v2ray` share-link targets.
//!
//! The central check is a round trip: render a config as links, parse the
//! links back with the share-link input, and compare the IR proxies field by
//! field. The only differences allowed are representation choices listed in
//! `canonical` (each one meaning-preserving), and fields the renderer
//! reported as dropped.

use base64::Engine;
use submorph::diag::{Diagnostics, Kind, Severity};
use submorph::model::*;
use submorph::output::links::{links, proxy_link};
use submorph::value::Value;
use submorph::{Config, ConvertOptions, convert, parse, target_by_id};

fn sample(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/bench/samples/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn ir(text: &str) -> Config {
    parse(text, &Default::default()).expect("parse").0
}

/// Renders with the `uri` target and parses the result back.
fn round_trip(cfg: &Config) -> (Vec<Proxy>, Diagnostics) {
    let mut d = Diagnostics::default();
    let text = target_by_id("uri")
        .unwrap()
        .render(cfg, &ConvertOptions::default(), &mut d);
    if text.trim().is_empty() {
        return (Vec::new(), d);
    }
    let (back, pd) = parse(&text, &Default::default()).expect("rendered links must parse");
    assert!(
        pd.items.iter().all(|x| x.severity == Severity::Info),
        "parsing our own links produced problems: {:#?}\n{text}",
        pd.items
    );
    (back.proxies, d)
}

/// Whole Mbps for a Hysteria bandwidth string (`50`, `50 Mbps`, `1 Gbps`).
fn mbps(s: &str) -> String {
    let t = s.trim().to_ascii_lowercase();
    let num: String = t
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let n: f64 = num.parse().unwrap();
    let f = if t.contains('g') { 1000.0 } else { 1.0 };
    ((n * f).round() as u64).to_string()
}

/// Meaning-preserving normalisation applied to both sides before comparing.
fn canonical(p: &Proxy) -> Proxy {
    let mut p = p.clone();
    // Share links have no UDP switch; `udp: false` is checked separately.
    p.udp = None;
    // Unmodelled keys never fit in a link; checked to be reported separately.
    p.extra.clear();
    if p.tls.as_ref().is_some_and(|t| !t.enabled) {
        p.tls = None;
    }
    let quic = matches!(
        p.protocol,
        Protocol::Hysteria { .. }
            | Protocol::Hysteria2 { .. }
            | Protocol::Tuic { .. }
            | Protocol::AnyTls { .. }
    );
    if quic && p.tls.is_none() {
        p.tls = Some(Tls {
            enabled: true,
            ..Default::default()
        });
    }
    // A `Host` header is written as the transport's host.
    match &mut p.transport {
        Some(Transport::Ws { host, headers, .. })
        | Some(Transport::HttpUpgrade { host, headers, .. }) => {
            if let Some(i) = headers
                .iter()
                .position(|(k, _)| k.eq_ignore_ascii_case("host"))
            {
                let (_, v) = headers.remove(i);
                host.get_or_insert(v);
            }
        }
        Some(Transport::Http { hosts, headers, .. }) => {
            if let Some(i) = headers
                .iter()
                .position(|(k, _)| k.eq_ignore_ascii_case("host"))
            {
                let (_, v) = headers.remove(i);
                if hosts.is_empty() {
                    *hosts = v;
                }
            }
        }
        _ => {}
    }
    match &mut p.transport {
        // `max-early-data` is written the Xray way, as `?ed=` in the path.
        Some(Transport::Ws {
            path,
            max_early_data,
            early_data_header,
            ..
        }) => {
            if let Some(ed) = max_early_data.take() {
                let sep = if path.contains('?') { '&' } else { '?' };
                path.push_str(&format!("{sep}ed={ed}"));
                *early_data_header = None;
            }
        }
        // GET is the default method of HTTP obfuscation.
        Some(Transport::Http { method, .. })
            if method
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("GET")) =>
        {
            *method = None
        }
        // Only path, host and mode are carried (anything else is reported).
        Some(Transport::Xhttp { raw, .. }) => *raw = Value::Map(Vec::new()),
        _ => {}
    }
    match &mut p.protocol {
        Protocol::Hysteria { up, down, .. } => {
            *up = up.as_deref().map(mbps);
            *down = down.as_deref().map(mbps);
        }
        // Links always mean "route everything", in either order.
        Protocol::WireGuard(wg) => {
            let all = ["0.0.0.0/0", "::/0"];
            if wg.allowed_ips.is_empty()
                || (wg.allowed_ips.len() == 2
                    && all.iter().all(|a| wg.allowed_ips.iter().any(|x| x == a)))
            {
                wg.allowed_ips = all.iter().map(|s| s.to_string()).collect();
            }
        }
        _ => {}
    }
    p
}

/// Field-by-field comparison. Destructuring is exhaustive, so a new IR field
/// fails to compile here until the comparison covers it.
fn diff(a: &Proxy, b: &Proxy) -> Vec<String> {
    let Proxy {
        name,
        server,
        port,
        protocol,
        transport,
        tls,
        udp,
        dial,
        extra,
        variants,
    } = a;
    let mut out = Vec::new();
    let mut cmp = |field: &str, x: String, y: String| {
        if x != y {
            out.push(format!("{field}: {x} != {y}"));
        }
    };
    cmp("name", format!("{name:?}"), format!("{:?}", b.name));
    cmp("server", format!("{server:?}"), format!("{:?}", b.server));
    cmp("port", format!("{port}"), format!("{}", b.port));
    cmp(
        "protocol",
        format!("{protocol:?}"),
        format!("{:?}", b.protocol),
    );
    cmp(
        "transport",
        format!("{transport:?}"),
        format!("{:?}", b.transport),
    );
    cmp("udp", format!("{udp:?}"), format!("{:?}", b.udp));
    cmp("dial", format!("{dial:?}"), format!("{:?}", b.dial));
    cmp("extra", format!("{extra:?}"), format!("{:?}", b.extra));
    cmp(
        "variants",
        format!("{variants:?}"),
        format!("{:?}", b.variants),
    );
    match (tls, &b.tls) {
        (Some(x), Some(y)) => {
            let Tls {
                enabled,
                sni,
                insecure,
                alpn,
                utls,
                cert_fingerprint,
                reality,
                ech,
                client_cert,
                client_key,
                certificate,
            } = x;
            cmp(
                "tls.enabled",
                format!("{enabled}"),
                format!("{}", y.enabled),
            );
            cmp("tls.sni", format!("{sni:?}"), format!("{:?}", y.sni));
            cmp(
                "tls.insecure",
                format!("{insecure:?}"),
                format!("{:?}", y.insecure),
            );
            cmp("tls.alpn", format!("{alpn:?}"), format!("{:?}", y.alpn));
            cmp("tls.utls", format!("{utls:?}"), format!("{:?}", y.utls));
            cmp(
                "tls.cert_fingerprint",
                format!("{cert_fingerprint:?}"),
                format!("{:?}", y.cert_fingerprint),
            );
            cmp(
                "tls.reality",
                format!("{reality:?}"),
                format!("{:?}", y.reality),
            );
            cmp("tls.ech", format!("{ech:?}"), format!("{:?}", y.ech));
            cmp(
                "tls.client_cert",
                format!("{client_cert:?}"),
                format!("{:?}", y.client_cert),
            );
            cmp(
                "tls.client_key",
                format!("{client_key:?}"),
                format!("{:?}", y.client_key),
            );
            cmp(
                "tls.certificate",
                format!("{certificate:?}"),
                format!("{:?}", y.certificate),
            );
        }
        (x, y) => cmp("tls", format!("{x:?}"), format!("{y:?}")),
    }
    out
}

/// Asserts every node with a link form comes back equal, field by field.
fn assert_round_trip(orig: &[Proxy], back: &[Proxy], skip: &[&str]) {
    let kept: Vec<&Proxy> = orig
        .iter()
        .filter(|p| !skip.contains(&p.name.as_str()))
        .collect();
    assert_eq!(
        kept.len(),
        back.len(),
        "node count: {:?} vs {:?}",
        kept.iter().map(|p| &p.name).collect::<Vec<_>>(),
        back.iter().map(|p| &p.name).collect::<Vec<_>>()
    );
    let mut problems = Vec::new();
    for (a, b) in kept.iter().zip(back) {
        for x in diff(&canonical(a), &canonical(b)) {
            problems.push(format!("{}: {x}", a.name));
        }
    }
    assert!(
        problems.is_empty(),
        "round trip lost data:\n{}",
        problems.join("\n")
    );
}

fn dropped(d: &Diagnostics) -> Vec<String> {
    d.items
        .iter()
        .filter(|x| x.severity > Severity::Info)
        .map(ToString::to_string)
        .collect()
}

#[test]
fn links_sample_round_trips_exactly() {
    let cfg = ir(&sample("links.txt"));
    assert_eq!(cfg.proxies.len(), 26);
    let (back, d) = round_trip(&cfg);
    assert!(dropped(&d).is_empty(), "{:#?}", dropped(&d));
    // only note: `mport` is not in the official Hysteria 2 URI scheme
    assert_eq!(d.len(), 1);
    assert_eq!(d.items[0].field.as_deref(), Some("mport"));
    assert_round_trip(&cfg.proxies, &back, &[]);
    // nothing to normalise at all: the IR is identical
    assert_eq!(cfg.proxies, back);
}

#[test]
fn links_sample_reproduces_the_input_links() {
    // The input links already use the standard forms, so most come back
    // byte for byte; the rest differ only in parameter order or encoding.
    let input = sample("links.txt");
    let out = convert(&input, "uri", &ConvertOptions::default()).unwrap();
    let same = input
        .lines()
        .filter(|l| out.output.lines().any(|o| o == *l))
        .count();
    assert!(same >= 10, "only {same} links identical");
    assert!(out.output.contains(
        "ssr://MjAzLjAuMTEzLjU6ODM5MjphdXRoX2FlczEyOF9tZDU6YWVzLTI1Ni1jZmI6dGxzMS4yX3RpY2tldF9hdXRoOlptRnJaWEJoYzNNLz9vYmZzcGFyYW09YjJKbWN5NWxlR0Z0Y0d4bExtTnZiUSZwcm90b3BhcmFtPU16STZjSEp2ZEc4JnJlbWFya3M9VTFOU0lPaUtndWVDdVE"
    ));
}

#[test]
fn full_yaml_round_trips_field_by_field() {
    let cfg = ir(&sample("full.yaml"));
    let (back, d) = round_trip(&cfg);
    // SSH has no link form: dropped with an error, nothing else lost
    let problems = dropped(&d);
    assert_eq!(problems.len(), 1, "{problems:#?}");
    assert!(problems[0].contains("unsupported") && problems[0].contains("SSH"));
    assert_round_trip(&cfg.proxies, &back, &["SSH"]);
    // one summary for everything a node list cannot carry
    let summary: Vec<_> = d.items.iter().filter(|x| x.location == "config").collect();
    assert_eq!(summary.len(), 1);
    let m = &summary[0].message;
    for w in [
        "6 proxy group(s)",
        "16 rule(s)",
        "2 rule provider(s)",
        "DNS",
        "TUN",
    ] {
        assert!(m.contains(w), "summary misses {w}: {m}");
    }
    assert_eq!(summary[0].severity, Severity::Info);
}

#[test]
fn links_truth_fields_survive() {
    // The truth file lists what each sample link means, in mihomo form.
    // `http-upgrade-opts` is not a mihomo key (mihomo reads `ws-opts` with
    // `headers.Host` for network `httpupgrade`) and the Clash input ignores
    // it; rewrite it so the truth's path and host are compared too.
    let mut truth: serde_json::Value = serde_json::from_str(&sample("links.truth.json")).unwrap();
    for n in truth.as_array_mut().unwrap() {
        let o = n.as_object_mut().unwrap();
        if let Some(h) = o.remove("http-upgrade-opts") {
            o.insert(
                "ws-opts".into(),
                serde_json::json!({"path": h["path"], "headers": {"Host": h["host"]}}),
            );
        }
    }
    let truth = serde_json::json!({ "proxies": truth }).to_string();
    let truth = ir(&truth);
    let (back, _) = round_trip(&ir(&sample("links.txt")));
    assert_round_trip(&truth.proxies, &back, &[]);
}

#[test]
fn base64_target_is_the_uri_output_encoded() {
    let input = sample("full.yaml");
    let o = ConvertOptions::default();
    let uri = convert(&input, "uri", &o).unwrap().output;
    let b64 = convert(&input, "v2ray", &o).unwrap().output;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .unwrap();
    assert_eq!(String::from_utf8(decoded).unwrap(), uri);
    // and the Base64 body parses back to the same nodes
    assert_eq!(ir(&b64).proxies, ir(&uri).proxies);
    // 17 nodes in full.yaml, SSH has no link form
    assert_eq!(ir(&b64).proxies.len(), 16);
}

#[test]
fn aliases_and_registry() {
    for id in ["v2ray", "v2rayn", "base64", "V2RayN"] {
        assert_eq!(target_by_id(id).unwrap().id(), "v2ray");
    }
    // `xray` is Xray-core JSON, not share links
    assert_eq!(target_by_id("xray").unwrap().id(), "xray");
    for id in ["uri", "links"] {
        assert_eq!(target_by_id(id).unwrap().id(), "uri");
    }
    let ids: Vec<_> = submorph::targets().iter().map(|t| t.id()).collect();
    assert!(ids.contains(&"v2ray") && ids.contains(&"uri"));
    assert_eq!(target_by_id("uri").unwrap().extension(), "txt");
}

// ------------------------------------------------------------------ helpers

fn node(name: &str, protocol: Protocol) -> Proxy {
    Proxy {
        name: name.into(),
        server: "203.0.113.1".into(),
        port: 443,
        protocol,
        transport: None,
        tls: None,
        udp: None,
        dial: Dial::default(),
        extra: Vec::new(),
        variants: None,
    }
}

fn tls(sni: &str) -> Option<Tls> {
    Some(Tls {
        enabled: true,
        sni: Some(sni.into()),
        ..Default::default()
    })
}

fn vless(uuid: &str) -> Protocol {
    Protocol::Vless {
        uuid: uuid.into(),
        flow: None,
        packet_encoding: None,
        encryption: None,
    }
}

fn vmess() -> Protocol {
    Protocol::Vmess {
        uuid: "11111111-2222-3333-4444-555555555555".into(),
        alter_id: 0,
        security: "auto".into(),
        global_padding: None,
        authenticated_length: None,
        packet_encoding: None,
    }
}

fn cfg_of(proxies: Vec<Proxy>) -> Config {
    Config {
        proxies,
        ..Default::default()
    }
}

/// Round-trips nodes that need no FieldDropped, asserting exact equality.
fn exact(proxies: Vec<Proxy>) {
    let cfg = cfg_of(proxies);
    let (back, d) = round_trip(&cfg);
    assert!(dropped(&d).is_empty(), "{:#?}", dropped(&d));
    assert_round_trip(&cfg.proxies, &back, &[]);
}

fn render_one(p: &Proxy) -> (Option<String>, Diagnostics) {
    let mut d = Diagnostics::default();
    let l = proxy_link(p, &mut d);
    (l, d)
}

fn has(d: &Diagnostics, kind: Kind, field: &str) -> bool {
    d.items
        .iter()
        .any(|x| x.kind == kind && x.field.as_deref().is_some_and(|f| f.contains(field)))
}

// ------------------------------------------------------------- encodings

#[test]
fn awkward_names_credentials_and_ipv6_round_trip() {
    let mut a = node(
        "香港 #1 / a?b&c=d %",
        Protocol::Trojan {
            password: "p@ss:w/rd?#%&=+ 中".into(),
        },
    );
    a.server = "2001:db8::1".into();
    a.tls = tls("t.example.com");
    let mut b = node(
        "ss: 50% off",
        Protocol::Shadowsocks {
            cipher: "2022-blake3-aes-256-gcm".into(),
            password: "a/b+c=:@#".into(),
            plugin: None,
            udp_over_tcp: Some(true),
            udp_over_tcp_version: None,
        },
    );
    b.udp = Some(true);
    let mut c = node(
        "legacy ss",
        Protocol::Shadowsocks {
            cipher: "aes-256-gcm".into(),
            password: "pa:ss@word/??".into(),
            plugin: None,
            udp_over_tcp: None,
            udp_over_tcp_version: None,
        },
    );
    c.server = "::1".into();
    let d = node(
        "http user only",
        Protocol::Http {
            user: Some("user:x%".into()),
            password: Some("p:w@".into()),
            headers: Vec::new(),
        },
    );
    let e = node(
        "socks no auth",
        Protocol::Socks5 {
            user: None,
            password: None,
        },
    );
    let f = node(
        "socks user",
        Protocol::Socks5 {
            user: Some("me".into()),
            password: Some("pa:ss".into()),
        },
    );
    let g = node(
        "http just user",
        Protocol::Http {
            user: Some("abcd".into()),
            password: None,
            headers: Vec::new(),
        },
    );
    exact(vec![a, b, c, d, e, f, g]);
}

#[test]
fn ss_plugins_round_trip_with_sip003_escaping() {
    let ss = |name: &str, plugin: SsPlugin| {
        node(
            name,
            Protocol::Shadowsocks {
                cipher: "aes-128-gcm".into(),
                password: "pw".into(),
                plugin: Some(plugin),
                udp_over_tcp: None,
                udp_over_tcp_version: None,
            },
        )
    };
    exact(vec![
        ss(
            "obfs tls",
            SsPlugin::Obfs {
                mode: "tls".into(),
                host: Some("a;b=c\\d.example".into()),
            },
        ),
        ss(
            "v2ray",
            SsPlugin::V2ray {
                mode: "websocket".into(),
                tls: false,
                host: None,
                path: Some("/p;q".into()),
                mux: Some(false),
                skip_cert_verify: None,
            },
        ),
        ss(
            "shadow-tls",
            SsPlugin::ShadowTls {
                host: "cloud.example.com".into(),
                password: Some("st".into()),
                version: 3,
            },
        ),
        ss(
            "other",
            SsPlugin::Other {
                name: "kcptun".into(),
                opts: Value::Map(vec![
                    ("mode".into(), Value::str("fast2")),
                    ("crypt".into(), Value::str("a=b")),
                ]),
            },
        ),
    ]);
}

#[test]
fn every_transport_round_trips_for_vless_trojan_and_vmess() {
    let transports = vec![
        Transport::Ws {
            path: "/ws".into(),
            host: Some("h.example".into()),
            headers: vec![("Host".into(), "h.example".into())],
            max_early_data: Some(2048),
            early_data_header: Some("Sec-WebSocket-Protocol".into()),
        },
        Transport::HttpUpgrade {
            path: "/up".into(),
            host: Some("h.example".into()),
            headers: Vec::new(),
        },
        Transport::Grpc {
            service_name: "svc".into(),
        },
        Transport::H2 {
            hosts: vec!["a.example".into(), "b.example".into()],
            path: "/h2".into(),
        },
        Transport::Http {
            method: Some("GET".into()),
            paths: vec!["/a".into(), "/b".into()],
            hosts: vec!["a.example".into(), "b.example".into()],
            headers: vec![("Host".into(), vec!["a.example".into()])],
        },
        Transport::Xhttp {
            path: "/x".into(),
            host: Some("x.example".into()),
            mode: Some("packet-up".into()),
            raw: Value::Map(vec![("path".into(), Value::str("/x"))]),
        },
        Transport::Quic,
    ];
    let mut nodes = Vec::new();
    for (i, t) in transports.into_iter().enumerate() {
        for (k, proto) in [
            ("vless", vless("11111111-2222-3333-4444-555555555555")),
            (
                "trojan",
                Protocol::Trojan {
                    password: "pw".into(),
                },
            ),
            ("vmess", vmess()),
        ] {
            let mut p = node(&format!("{k} {i} {}", t.name()), proto);
            p.transport = Some(t.clone());
            p.tls = Some(Tls {
                enabled: true,
                sni: Some("s.example".into()),
                insecure: Some(true),
                alpn: vec!["h2".into(), "http/1.1".into()],
                utls: Some("firefox".into()),
                ..Default::default()
            });
            nodes.push(p);
        }
    }
    exact(nodes);
}

#[test]
fn vless_and_trojan_tls_variants_round_trip() {
    let mut reality = node(
        "reality no sid",
        Protocol::Vless {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            flow: Some("xtls-rprx-vision".into()),
            packet_encoding: Some("xudp".into()),
            encryption: None,
        },
    );
    reality.tls = Some(Tls {
        enabled: true,
        sni: Some("www.example.com".into()),
        utls: Some("chrome".into()),
        reality: Some(Reality {
            public_key: "PBK".into(),
            short_id: String::new(),
        }),
        ..Default::default()
    });
    let mut pinned = node(
        "trojan pinned ech",
        Protocol::Trojan {
            password: "pw".into(),
        },
    );
    pinned.tls = Some(Tls {
        enabled: true,
        cert_fingerprint: Some("AB:CD".into()),
        ech: Some(EchOpts {
            enable: true,
            config: Some("AEn+DQBF".into()),
        }),
        ..Default::default()
    });
    let plain_trojan = node(
        "trojan no tls",
        Protocol::Trojan {
            password: "pw".into(),
        },
    );
    let plain_vless = node("vless no tls", vless("short-id-user"));
    let (l, d) = render_one(&reality);
    assert!(d.items.iter().any(|x| x.kind == Kind::Approximated));
    assert!(l.unwrap().contains("packetEncoding=xudp"));
    exact(vec![reality, pinned, plain_trojan, plain_vless]);
}

#[test]
fn quic_family_wireguard_round_trip() {
    let mut hy = node(
        "hy1",
        Protocol::Hysteria {
            auth: Some("a".into()),
            up: Some("1 Gbps".into()),
            down: Some("100".into()),
            obfs: Some("ob".into()),
            protocol: Some("faketcp".into()),
            ports: Some("1000-2000".into()),
            recv_window_conn: None,
            recv_window: None,
            disable_mtu_discovery: None,
        },
    );
    hy.tls = Some(Tls {
        enabled: true,
        sni: Some("s".into()),
        insecure: Some(false),
        alpn: vec!["h3".into()],
        ..Default::default()
    });
    let mut hy2 = node(
        "hy2",
        Protocol::Hysteria2 {
            password: "user:pass".into(),
            ports: Some("443,5000-6000".into()),
            hop_interval: Some(30),
            obfs: None,
            obfs_password: None,
            up: Some("30 Mbps".into()),
            down: None,
        },
    );
    hy2.tls = Some(Tls {
        enabled: true,
        cert_fingerprint: Some("deadbeef".into()),
        alpn: vec!["h3".into()],
        ..Default::default()
    });
    hy2.server = "2001:db8::2".into();
    let tuic = node(
        "tuic",
        Protocol::Tuic {
            uuid: Some("11111111-2222-3333-4444-555555555555".into()),
            password: None,
            token: None,
            congestion_control: Some("cubic".into()),
            udp_relay_mode: Some("quic".into()),
            zero_rtt: Some(true),
            heartbeat: None,
        },
    );
    let any = node(
        "anytls",
        Protocol::AnyTls {
            password: "pw".into(),
            idle_session_check_interval: None,
            idle_session_timeout: None,
            min_idle_session: None,
        },
    );
    let mut wg = node(
        "wg",
        Protocol::WireGuard(WireGuard {
            private_key: "priv+/=".into(),
            public_key: "pub+/=".into(),
            pre_shared_key: Some("psk".into()),
            ip: Some("10.0.0.2".into()),
            ipv6: None,
            allowed_ips: vec!["::/0".into(), "0.0.0.0/0".into()],
            reserved: Some(vec![1, 2, 3]),
            mtu: None,
            keepalive: None,
            extra_peers: Vec::new(),
        }),
    );
    wg.udp = Some(true);
    let mut any2 = any.clone();
    any2.name = "anytls 2".into();
    any2.udp = Some(true);
    exact(vec![hy, hy2, tuic, any, any2, wg]);
}

fn naive(username: Option<&str>, password: Option<&str>) -> Protocol {
    Protocol::Naive {
        username: username.map(Into::into),
        password: password.map(Into::into),
        extra_headers: Vec::new(),
        insecure_concurrency: None,
        quic: false,
        quic_congestion_control: None,
        udp_over_tcp: None,
        udp_over_tcp_version: None,
    }
}

#[test]
fn naive_round_trips() {
    let mut full = node("naive full", naive(Some("us:er"), Some("p@ss w/rd")));
    if let Protocol::Naive {
        extra_headers,
        insecure_concurrency,
        quic,
        ..
    } = &mut full.protocol
    {
        // a repeated header stays two lines
        *extra_headers = vec![
            ("X-Token".into(), "a, b".into()),
            ("X-Token".into(), "c".into()),
            ("Via".into(), "1.1 naive".into()),
        ];
        *insecure_concurrency = Some(3);
        *quic = true;
    }
    full.tls = tls("cdn.example.com");
    full.server = "2001:db8::7".into();
    let plain = Proxy {
        tls: Some(Tls {
            enabled: true,
            ..Default::default()
        }),
        ..node("naive plain", naive(Some("u"), Some("p")))
    };
    let password_only = Proxy {
        tls: plain.tls.clone(),
        ..node("naive password only", naive(None, Some("secret")))
    };
    let anonymous = Proxy {
        tls: plain.tls.clone(),
        ..node("naive anonymous", naive(None, None))
    };
    exact(vec![full, plain, password_only, anonymous]);
}

#[test]
fn naive_links_follow_the_uri_form() {
    // the examples of https://github.com/klzgrad/naiveproxy/issues/86
    let cfg = ir(
        "naive+https://what:happened@test.someone.cf?padding=false#Naive!\n\
         naive+https://some.public.rs?padding=true#Public-01\n\
         naive+quic://manhole:114514@quic.test.me#Naive%20QUIC\n",
    );
    let p = |n: &str| cfg.proxies.iter().find(|p| p.name == n).unwrap();
    assert_eq!(p("Naive!").port, 443);
    assert!(matches!(
        &p("Naive!").protocol,
        Protocol::Naive { username: Some(u), password: Some(pw), quic: false, .. }
            if u == "what" && pw == "happened"
    ));
    assert!(matches!(
        &p("Public-01").protocol,
        Protocol::Naive {
            username: None,
            password: None,
            ..
        }
    ));
    assert!(matches!(
        &p("Naive QUIC").protocol,
        Protocol::Naive { quic: true, .. }
    ));
    assert!(p("Naive QUIC").tls.as_ref().is_some_and(|t| t.enabled));
    // `naive+https` links render with an explicit port and CRLF-joined headers
    let mut n = node("h", naive(Some("u"), Some("p")));
    if let Protocol::Naive { extra_headers, .. } = &mut n.protocol {
        *extra_headers = vec![("A".into(), "1".into()), ("B".into(), "2".into())];
    }
    let (l, _) = render_one(&n);
    assert_eq!(
        l.unwrap(),
        "naive+https://u:p@203.0.113.1:443?extra-headers=A%3A%201%0D%0AB%3A%202#h"
    );
}

#[test]
fn naive_settings_without_a_link_parameter_are_reported() {
    let mut n = node("n", naive(Some("u"), Some("p")));
    if let Protocol::Naive {
        quic_congestion_control,
        udp_over_tcp,
        ..
    } = &mut n.protocol
    {
        *quic_congestion_control = Some("bbr".into());
        *udp_over_tcp = Some(true);
    }
    n.tls = Some(Tls {
        enabled: true,
        insecure: Some(true),
        certificate: Some("/etc/naive-ca.pem".into()),
        ech: Some(EchOpts {
            enable: true,
            config: None,
        }),
        ..Default::default()
    });
    let (l, d) = render_one(&n);
    assert_eq!(l.unwrap(), "naive+https://u:p@203.0.113.1:443#n");
    for f in [
        "quic-congestion-control",
        "udp-over-tcp",
        "skip-cert-verify",
        "ca",
        "ech-opts",
    ] {
        assert!(has(&d, Kind::FieldDropped, f), "{f}: {d:#?}");
    }
}

// ------------------------------------------------------------ diagnostics

#[test]
fn nodes_without_a_link_form_are_unsupported() {
    let protos = vec![
        Protocol::Ssh {
            user: "u".into(),
            password: Some("p".into()),
            private_key: None,
            private_key_passphrase: None,
            host_key: Vec::new(),
            host_key_algorithms: Vec::new(),
        },
        Protocol::Snell {
            psk: "k".into(),
            version: Some(4),
            obfs_mode: None,
            obfs_host: None,
        },
        Protocol::Mieru {
            user: "u".into(),
            password: "p".into(),
            transport: Some("TCP".into()),
            port_range: None,
            multiplexing: None,
        },
        Protocol::Direct,
        Protocol::Other {
            kind: "masque".into(),
        },
        Protocol::Tuic {
            uuid: None,
            password: None,
            token: Some("t".into()),
            congestion_control: None,
            udp_relay_mode: None,
            zero_rtt: None,
            heartbeat: None,
        },
    ];
    for p in protos {
        let n = node("x", p);
        let (l, d) = render_one(&n);
        assert!(l.is_none());
        assert_eq!(d.len(), 1);
        assert_eq!(d.items[0].kind, Kind::Unsupported);
        assert_eq!(d.items[0].severity, Severity::Error);
        assert!(d.items[0].location.contains("\"x\""));
    }
    // a config of only unsupported nodes renders empty for both targets
    let cfg = cfg_of(vec![node("d", Protocol::Direct)]);
    let mut d = Diagnostics::default();
    for t in ["uri", "v2ray"] {
        let out = target_by_id(t)
            .unwrap()
            .render(&cfg, &ConvertOptions::default(), &mut d);
        assert!(out.is_empty());
    }
}

#[test]
fn shared_fields_are_reported_when_dropped() {
    let mut p = node(
        "t",
        Protocol::Trojan {
            password: "pw".into(),
        },
    );
    p.tls = Some(Tls {
        enabled: true,
        client_cert: Some("c".into()),
        client_key: Some("k".into()),
        ech: Some(EchOpts {
            enable: true,
            config: None,
        }),
        ..Default::default()
    });
    p.udp = Some(false);
    p.dial = Dial {
        interface: Some("eth0".into()),
        routing_mark: Some(1),
        tfo: Some(true),
        mptcp: Some(true),
        ip_version: Some("ipv4".into()),
        detour: Some("relay".into()),
    };
    p.extra = vec![("smux".into(), Value::Map(Vec::new()))];
    p.transport = Some(Transport::Ws {
        path: "/".into(),
        host: Some("h".into()),
        headers: vec![("User-Agent".into(), "x".into())],
        max_early_data: None,
        early_data_header: Some("X-Early".into()),
    });
    let (l, d) = render_one(&p);
    assert!(l.is_some());
    for f in [
        "certificate",
        "ech-opts",
        "udp",
        "interface-name",
        "routing-mark",
        "tfo",
        "mptcp",
        "ip-version",
        "dialer-proxy",
        "smux",
        "headers",
        "early-data-header-name",
    ] {
        assert!(
            has(&d, Kind::FieldDropped, f),
            "no diagnostic for {f}: {d:#?}"
        );
    }
    assert!(d.items.iter().all(|x| x.location == "proxy \"t\""));
    // early data with a custom header: `ed` kept, header reported
    let mut q = p.clone();
    q.transport = Some(Transport::Ws {
        path: "/p?x=1".into(),
        host: None,
        headers: Vec::new(),
        max_early_data: Some(1024),
        early_data_header: Some("X-Early".into()),
    });
    let (l, d) = render_one(&q);
    assert!(l.unwrap().contains("path=%2Fp%3Fx%3D1%26ed%3D1024"));
    assert!(has(&d, Kind::FieldDropped, "early-data-header-name"));
}

#[test]
fn protocol_specific_fields_are_reported_when_dropped() {
    let cases: Vec<(Proxy, Vec<&str>)> = vec![
        (
            {
                let mut p = node(
                    "vm",
                    Protocol::Vmess {
                        uuid: "11111111-2222-3333-4444-555555555555".into(),
                        alter_id: 0,
                        security: "auto".into(),
                        global_padding: Some(true),
                        authenticated_length: Some(true),
                        packet_encoding: Some("xudp".into()),
                    },
                );
                p.tls = Some(Tls {
                    enabled: true,
                    reality: Some(Reality::default()),
                    cert_fingerprint: Some("f".into()),
                    ech: Some(EchOpts::default()),
                    ..Default::default()
                });
                p.transport = Some(Transport::Http {
                    method: Some("POST".into()),
                    paths: vec!["/".into()],
                    hosts: Vec::new(),
                    headers: vec![("Accept".into(), vec!["*".into()])],
                });
                p
            },
            vec![
                "global-padding",
                "authenticated-length",
                "packet-encoding",
                "reality-opts",
                "fingerprint",
                "ech-opts",
                "http-opts.method",
                "http-opts.headers",
            ],
        ),
        (
            {
                let mut p = node("vl", vless("11111111-2222-3333-4444-555555555555"));
                p.transport = Some(Transport::Xhttp {
                    path: "/".into(),
                    host: None,
                    mode: None,
                    raw: Value::Map(vec![("no-grpc-header".into(), Value::bool(true))]),
                });
                p
            },
            vec!["xhttp-opts.no-grpc-header"],
        ),
        (
            {
                let mut p = node(
                    "ss",
                    Protocol::Shadowsocks {
                        cipher: "aes-128-gcm".into(),
                        password: "p".into(),
                        plugin: Some(SsPlugin::V2ray {
                            mode: "websocket".into(),
                            tls: true,
                            host: None,
                            path: None,
                            mux: None,
                            skip_cert_verify: Some(true),
                        }),
                        udp_over_tcp: None,
                        udp_over_tcp_version: Some(2),
                    },
                );
                p.transport = Some(Transport::Grpc {
                    service_name: "x".into(),
                });
                p.tls = tls("x");
                p
            },
            vec![
                "plugin-opts.skip-cert-verify",
                "udp-over-tcp-version",
                "network",
                "tls",
            ],
        ),
        (
            node(
                "ss other",
                Protocol::Shadowsocks {
                    cipher: "aes-128-gcm".into(),
                    password: "p".into(),
                    plugin: Some(SsPlugin::Other {
                        name: "x".into(),
                        opts: Value::Map(vec![("nested".into(), Value::Map(Vec::new()))]),
                    }),
                    udp_over_tcp: None,
                    udp_over_tcp_version: None,
                },
            ),
            vec!["plugin-opts.nested"],
        ),
        (
            {
                let mut p = node(
                    "hy",
                    Protocol::Hysteria {
                        auth: None,
                        up: Some("lots".into()),
                        down: None,
                        obfs: None,
                        protocol: None,
                        ports: None,
                        recv_window_conn: Some(1),
                        recv_window: Some(1),
                        disable_mtu_discovery: Some(true),
                    },
                );
                p.tls = Some(Tls {
                    enabled: true,
                    utls: Some("chrome".into()),
                    cert_fingerprint: Some("f".into()),
                    reality: Some(Reality::default()),
                    ech: Some(EchOpts::default()),
                    ..Default::default()
                });
                p.transport = Some(Transport::Quic);
                p
            },
            vec![
                "up",
                "client-fingerprint",
                "fingerprint",
                "recv-window-conn",
                "recv-window",
                "disable-mtu-discovery",
                "reality-opts",
                "ech-opts",
                "network",
            ],
        ),
        (
            {
                let mut p = node(
                    "hy2",
                    Protocol::Hysteria2 {
                        password: String::new(),
                        ports: None,
                        hop_interval: None,
                        obfs: None,
                        obfs_password: Some("x".into()),
                        up: None,
                        down: None,
                    },
                );
                p.tls = Some(Tls {
                    enabled: false,
                    utls: Some("chrome".into()),
                    ..Default::default()
                });
                p
            },
            vec!["obfs-password", "tls", "client-fingerprint"],
        ),
        (
            {
                let mut p = node(
                    "tuic",
                    Protocol::Tuic {
                        uuid: Some("11111111-2222-3333-4444-555555555555".into()),
                        password: Some("p".into()),
                        token: Some("t".into()),
                        congestion_control: None,
                        udp_relay_mode: None,
                        zero_rtt: None,
                        heartbeat: Some("10s".into()),
                    },
                );
                p.tls = Some(Tls {
                    enabled: true,
                    utls: Some("chrome".into()),
                    cert_fingerprint: Some("f".into()),
                    ..Default::default()
                });
                p
            },
            vec![
                "token",
                "heartbeat-interval",
                "client-fingerprint",
                "fingerprint",
            ],
        ),
        (
            {
                let mut p = node(
                    "any",
                    Protocol::AnyTls {
                        password: "p".into(),
                        idle_session_check_interval: Some(1),
                        idle_session_timeout: Some(1),
                        min_idle_session: Some(1),
                    },
                );
                p.tls = Some(Tls {
                    enabled: true,
                    cert_fingerprint: Some("f".into()),
                    ..Default::default()
                });
                p
            },
            vec![
                "fingerprint",
                "idle-session-check-interval",
                "idle-session-timeout",
                "min-idle-session",
            ],
        ),
        (
            node(
                "wg",
                Protocol::WireGuard(WireGuard {
                    private_key: "a".into(),
                    public_key: "b".into(),
                    ip: Some("10.0.0.2".into()),
                    allowed_ips: vec!["10.0.0.0/8".into()],
                    keepalive: Some(25),
                    extra_peers: vec![Value::Map(Vec::new())],
                    ..Default::default()
                }),
            ),
            vec!["allowed-ips", "persistent-keepalive", "peers"],
        ),
        (
            {
                let mut p = node(
                    "socks",
                    Protocol::Socks5 {
                        user: None,
                        password: Some("p".into()),
                    },
                );
                p.tls = Some(Tls {
                    enabled: true,
                    alpn: vec!["h2".into()],
                    utls: Some("chrome".into()),
                    cert_fingerprint: Some("f".into()),
                    reality: Some(Reality::default()),
                    ech: Some(EchOpts::default()),
                    ..Default::default()
                });
                p.transport = Some(Transport::Quic);
                p
            },
            vec![
                "password",
                "alpn",
                "client-fingerprint",
                "fingerprint",
                "reality-opts",
                "ech-opts",
                "network",
            ],
        ),
        (
            {
                let mut p = node(
                    "http",
                    Protocol::Http {
                        user: None,
                        password: Some("p".into()),
                        headers: vec![("X-A".into(), "b".into())],
                    },
                );
                p.transport = Some(Transport::Quic);
                p
            },
            vec!["password", "headers", "network"],
        ),
        (
            {
                let mut p = node(
                    "ssr",
                    Protocol::ShadowsocksR {
                        cipher: "aes-256-cfb".into(),
                        password: "p".into(),
                        obfs: "plain".into(),
                        obfs_param: None,
                        protocol: "origin".into(),
                        protocol_param: None,
                    },
                );
                p.transport = Some(Transport::Quic);
                p.tls = tls("x");
                p
            },
            vec!["network", "tls"],
        ),
    ];
    for (p, fields) in cases {
        let (l, d) = render_one(&p);
        assert!(l.is_some(), "{} should still render", p.name);
        for f in fields {
            assert!(
                has(&d, Kind::FieldDropped, f),
                "{}: no diagnostic for {f}: {d:#?}",
                p.name
            );
        }
        // every diagnostic names the node and says why
        for x in &d.items {
            assert!(x.location.contains(&p.name));
            assert!(!x.message.is_empty());
        }
    }
}

#[test]
fn nonstandard_parameters_are_flagged() {
    let mut p = node(
        "hy2",
        Protocol::Hysteria2 {
            password: "p".into(),
            ports: Some("2000-3000".into()),
            hop_interval: Some(10),
            obfs: None,
            obfs_password: None,
            up: Some("10".into()),
            down: Some("20".into()),
        },
    );
    p.tls = Some(Tls {
        enabled: true,
        alpn: vec!["h3".into()],
        ..Default::default()
    });
    let (_, d) = render_one(&p);
    assert_eq!(d.len(), 1);
    let x = &d.items[0];
    assert_eq!((x.kind, x.severity), (Kind::Approximated, Severity::Info));
    for k in ["mport", "hop-interval", "alpn", "up", "down"] {
        assert!(x.field.as_deref().unwrap().contains(k));
    }
}

#[test]
fn config_level_items_are_summarised_once() {
    let mut cfg = ir(&sample("full.yaml"));
    cfg.proxy_providers
        .push(("remote".into(), Value::Map(Vec::new())));
    cfg.hosts.push(("a".into(), vec!["1.1.1.1".into()]));
    cfg.sub_rules.push(("s".into(), Vec::new()));
    let mut d = Diagnostics::default();
    let _ = links(&cfg, &mut d);
    let provider: Vec<_> = d
        .items
        .iter()
        .filter(|x| x.location.contains("proxy-provider"))
        .collect();
    assert_eq!(provider.len(), 1);
    assert_eq!(provider[0].kind, Kind::Unsupported);
    assert_eq!(provider[0].severity, Severity::Warning);
    let summary: Vec<_> = d.items.iter().filter(|x| x.location == "config").collect();
    assert_eq!(summary.len(), 1);
    assert!(summary[0].message.contains("host entr"));
    assert!(summary[0].message.contains("sub-rule"));
    // a bare node list has nothing to summarise
    let mut d = Diagnostics::default();
    let _ = links(&ir(&sample("links.txt")), &mut d);
    assert!(d.items.iter().all(|x| x.location != "config"), "{d:#?}");
}

#[test]
fn other_samples_render_and_parse_back() {
    for f in ["full.json", "messy.yaml", "singbox.json", "links.b64"] {
        let cfg = ir(&sample(f));
        let (back, d) = round_trip(&cfg);
        let unsupported = d
            .items
            .iter()
            .filter(|x| x.kind == Kind::Unsupported && x.location.starts_with("proxy "))
            .count();
        assert_eq!(back.len() + unsupported, cfg.proxies.len(), "{f}");
        for b in &back {
            assert!(
                cfg.proxies.iter().any(|p| p.name == b.name),
                "{f}: {}",
                b.name
            );
        }
    }
}

/// Real subscriptions, kept out of the repository. Run with
/// `SUBMORPH_REALSUBS=/path/to/dir cargo test --test target_links -- --ignored`.
/// Prints only counts and field names, never node contents.
#[test]
#[ignore]
fn real_subscriptions_round_trip() {
    let Ok(dir) = std::env::var("SUBMORPH_REALSUBS") else {
        return;
    };
    let mut files = Vec::new();
    let mut dirs = vec![std::path::PathBuf::from(dir)];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else if p.extension().is_none_or(|x| x != "hdr" && x != "md") {
                files.push(p);
            }
        }
    }
    files.sort();
    for path in files {
        let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
        let Ok((cfg, _)) = parse(&text, &Default::default()) else {
            println!("{}: not parseable", path.display());
            continue;
        };
        let (back, d) = round_trip(&cfg);
        let mut kinds: std::collections::BTreeMap<String, usize> = Default::default();
        for x in &d.items {
            *kinds
                .entry(format!(
                    "{:?} {}",
                    x.kind,
                    x.field.as_deref().unwrap_or("-")
                ))
                .or_default() += 1;
        }
        let mut lost: std::collections::BTreeMap<String, usize> = Default::default();
        for b in &back {
            let a = cfg.proxies.iter().find(|p| p.name == b.name).unwrap();
            for x in diff(&canonical(a), &canonical(b)) {
                *lost
                    .entry(x.split(':').next().unwrap().to_string())
                    .or_default() += 1;
            }
        }
        println!(
            "{}: {} nodes, {} links, diagnostics {kinds:?}, unexplained differences {lost:?}",
            path.file_name().unwrap().to_string_lossy(),
            cfg.proxies.len(),
            back.len()
        );
    }
}

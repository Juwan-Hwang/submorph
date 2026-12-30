//! NaiveProxy: read from sing-box JSON, `naive+https://` / `naive+quic://`
//! links and mihomo / Stash (TestFlight) YAML; written for sing-box (1.13
//! and later), mihomo (1.19.36 and later) and share links; dropped with a
//! diagnostic by every other target and by sing-box and mihomo output for an
//! older release.

use serde_json::{Value as J, json};
use submorph::model::{Protocol, Proxy};
use submorph::value::Value;
use submorph::{
    ConvertOptions, Diagnostics, Kind, MihomoVersion, Severity, SingBoxVersion, convert, parse,
};

/// sing-box output for 1.13, the first release with the NaiveProxy outbound.
fn sb(input: &str) -> (J, Diagnostics) {
    let mut opts = ConvertOptions::default();
    opts.sing_box_version = SingBoxVersion::V1_13;
    let out = convert(input, "sing-box", &opts).expect("conversion failed");
    (serde_json::from_str(&out.output).unwrap(), out.diagnostics)
}

fn outbound<'a>(j: &'a J, tag: &str) -> &'a J {
    j["outbounds"]
        .as_array()
        .and_then(|a| a.iter().find(|o| o["tag"] == tag))
        .unwrap_or_else(|| panic!("no outbound {tag}: {j:#}"))
}

fn proxy<'a>(c: &'a submorph::Config, name: &str) -> &'a Proxy {
    c.proxies.iter().find(|p| p.name == name).unwrap()
}

fn has(d: &Diagnostics, loc: &str, field: Option<&str>, text: &str) -> bool {
    d.items
        .iter()
        .any(|x| x.location == loc && x.field.as_deref() == field && x.message.contains(text))
}

const SINGBOX: &str = r#"{
  "outbounds": [
    {"type": "naive", "tag": "N1", "server": "n.example.com", "server_port": 443,
     "username": "u", "password": "p", "insecure_concurrency": 2,
     "extra_headers": {"X-A": ["1", "2"], "X-B": "3"},
     "quic": true, "quic_congestion_control": "bbr2",
     "udp_over_tcp": {"enabled": true, "version": 2},
     "tls": {"enabled": true, "server_name": "cdn.example.com",
             "certificate": ["-----BEGIN CERTIFICATE-----", "MIIB", "-----END CERTIFICATE-----"],
             "ech": {"enabled": true}}},
    {"type": "naive", "tag": "N2", "server": "m.example.com", "server_port": 8443,
     "udp_over_tcp": true, "detour": "N1",
     "tls": {"enabled": true, "certificate_path": "/etc/naive/ca.pem"}},
    {"type": "selector", "tag": "Proxy", "outbounds": ["N1", "N2"]}
  ],
  "route": {"final": "Proxy"}
}"#;

#[test]
fn sing_box_naive_outbounds_round_trip() {
    let (c, _) = parse(SINGBOX, &Default::default()).unwrap();
    let n1 = proxy(&c, "N1");
    assert_eq!(
        n1.protocol,
        Protocol::Naive {
            username: Some("u".into()),
            password: Some("p".into()),
            extra_headers: vec![
                ("X-A".into(), "1".into()),
                ("X-A".into(), "2".into()),
                ("X-B".into(), "3".into()),
            ],
            insecure_concurrency: Some(2),
            quic: true,
            quic_congestion_control: Some("bbr2".into()),
            udp_over_tcp: Some(true),
            udp_over_tcp_version: Some(2),
        }
    );
    let (j, d) = sb(SINGBOX);
    assert_eq!(
        *outbound(&j, "N1"),
        json!({
            "type": "naive", "tag": "N1", "server": "n.example.com", "server_port": 443,
            "username": "u", "password": "p", "insecure_concurrency": 2,
            "extra_headers": {"X-A": ["1", "2"], "X-B": "3"},
            "udp_over_tcp": {"enabled": true, "version": 2},
            "quic": true, "quic_congestion_control": "bbr2",
            "tls": {"enabled": true, "server_name": "cdn.example.com",
                    "certificate": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
                    "ech": {"enabled": true}}
        })
    );
    assert_eq!(
        *outbound(&j, "N2"),
        json!({
            "type": "naive", "tag": "N2", "server": "m.example.com", "server_port": 8443,
            "udp_over_tcp": {"enabled": true}, "detour": "N1",
            "tls": {"enabled": true, "certificate_path": "/etc/naive/ca.pem"}
        })
    );
    // the whole config now needs a sing-box build with the NaiveProxy outbound
    let w: Vec<_> = d
        .items
        .iter()
        .filter(|x| x.location == "outbounds")
        .collect();
    assert_eq!(w.len(), 1, "{d:#?}");
    assert_eq!(w[0].severity, Severity::Warning);
    assert!(
        w[0].message
            .starts_with("2 NaiveProxy node(s) need a sing-box built with NaiveProxy")
    );
}

#[test]
fn sing_box_output_keeps_only_the_tls_settings_naive_takes() {
    let y = r#"proxies:
  - {name: N, type: naive, server: n.example.com, port: 443, username: u, password: p, skip-cert-verify: true, alpn: [h2], client-fingerprint: firefox, congestion-controller: bbr, udp: false}
"#;
    let (j, d) = sb(y);
    assert_eq!(outbound(&j, "N")["tls"], json!({"enabled": true}));
    // congestion control is a QUIC setting and this node uses HTTP/2
    assert!(outbound(&j, "N").get("quic_congestion_control").is_none());
    let loc = "proxy \"N\"";
    assert!(has(&d, loc, Some("skip-cert-verify"), "always verifies"));
    assert!(has(&d, loc, Some("alpn"), "Chromium"));
    assert!(has(&d, loc, Some("client-fingerprint"), "Chromium"));
    assert!(has(&d, loc, Some("quic-congestion-control"), "QUIC only"));
    // no UDP over TCP, so there is no UDP to turn off
    assert!(!d.items.iter().any(|x| x.field.as_deref() == Some("udp")));
    assert!(
        d.items
            .iter()
            .filter(|x| x.location == loc)
            .all(|x| x.kind == Kind::FieldDropped)
    );
}

#[test]
fn share_links_become_sing_box_naive_outbounds() {
    let (j, _) = sb(
        "naive+https://alice:p%40ss@naive.example.com?extra-headers=X-Foo%3A%20bar%0D%0AX-Baz%3A%201&insecure-concurrency=2&padding=true#HK\n\
         naive+quic://bob:secret@[2001:db8::1]:8443/?sni=naive.example.org#Q\n",
    );
    assert_eq!(
        *outbound(&j, "HK"),
        json!({
            "type": "naive", "tag": "HK", "server": "naive.example.com", "server_port": 443,
            "username": "alice", "password": "p@ss", "insecure_concurrency": 2,
            "extra_headers": {"X-Foo": "bar", "X-Baz": "1"},
            "tls": {"enabled": true}
        })
    );
    assert_eq!(
        *outbound(&j, "Q"),
        json!({
            "type": "naive", "tag": "Q", "server": "2001:db8::1", "server_port": 8443,
            "username": "bob", "password": "secret", "quic": true,
            "tls": {"enabled": true, "server_name": "naive.example.org"}
        })
    );
}

#[test]
fn mihomo_alpha_and_stash_spellings_are_read() {
    let y = r#"proxies:
  - name: mihomo
    type: naive
    server: n.example.com
    port: 443
    username: u
    password: p
    protocol: quic
    sni: cdn.example.com
    extra-headers: "X-A: 1\r\nX-B: 2"
    insecure-concurrency: 2
    ca: "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----"
    udp: true
    udp-over-tcp: true
    udp-over-tcp-version: 1
    idle-timeout: 60
  - {name: stash, type: naive, server: s.example.com, port: 443, quic: true, congestion-controller: cubic, extra-headers: {X-C: "3"}}
  - {name: plain, type: naive, server: h.example.com, port: 8080, protocol: http, username: u, password: p, extra-headers: "X-D: 4"}
  - {name: bad, type: naive, server: b.example.com, port: 443, protocol: socks}
"#;
    let (c, d) = parse(y, &Default::default()).unwrap();
    let m = proxy(&c, "mihomo");
    assert_eq!(
        m.protocol,
        Protocol::Naive {
            username: Some("u".into()),
            password: Some("p".into()),
            extra_headers: vec![("X-A".into(), "1".into()), ("X-B".into(), "2".into())],
            insecure_concurrency: Some(2),
            quic: true,
            quic_congestion_control: None,
            udp_over_tcp: Some(true),
            udp_over_tcp_version: Some(1),
        }
    );
    let t = m.tls.as_ref().unwrap();
    assert!(t.enabled);
    assert_eq!(t.sni.as_deref(), Some("cdn.example.com"));
    assert!(
        t.certificate
            .as_deref()
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );
    assert_eq!(m.udp, Some(true));
    // mihomo-only settings are kept for a same-format round trip
    assert_eq!(m.extra, vec![("idle-timeout".into(), Value::int(60))]);
    assert!(matches!(
        &proxy(&c, "stash").protocol,
        Protocol::Naive { quic: true, quic_congestion_control: Some(cc), extra_headers, .. }
            if cc == "cubic" && extra_headers == &[("X-C".to_string(), "3".to_string())]
    ));
    // NaiveProxy without TLS is a plain HTTP proxy
    let plain = proxy(&c, "plain");
    assert!(plain.tls.is_none());
    assert!(matches!(
        &plain.protocol,
        Protocol::Http { user: Some(u), headers, .. }
            if u == "u" && headers == &[("X-D".to_string(), "4".to_string())]
    ));
    assert!(has(&d, "proxy \"plain\"", Some("protocol"), "HTTP proxy"));
    assert!(c.proxies.iter().all(|p| p.name != "bad"));
    assert!(
        d.items
            .iter()
            .any(|x| x.location.contains("bad") && x.message.contains("`socks`"))
    );
}

#[test]
fn other_targets_drop_naive_nodes_and_what_points_at_them() {
    let y = r#"proxies:
  - {name: N, type: naive, server: n.example.com, port: 443, username: u, password: p}
  - {name: T, type: trojan, server: t.example.com, port: 443, password: pw, dialer-proxy: N}
proxy-groups:
  - {name: All, type: select, proxies: [N, T]}
  - {name: OnlyN, type: select, proxies: [N]}
rules:
  - DOMAIN,naive.example.com,N
  - MATCH,All
"#;
    // `sing-box` writes for 1.12 and `mihomo` for 1.19.34 by default, which
    // have no NaiveProxy
    for t in [
        "sing-box",
        "mihomo",
        "stash",
        "clash",
        "xray",
        "surge",
        "surfboard",
        "quantumultx",
        "loon",
        "shadowrocket",
        "egern",
    ] {
        let out = convert(y, t, &ConvertOptions::default()).unwrap();
        let d = &out.diagnostics;
        let gone = d.items.iter().find(|x| x.location == "proxy \"N\"");
        let gone = gone.unwrap_or_else(|| panic!("{t}: N not reported: {d:#?}"));
        assert_eq!(
            (gone.severity, gone.kind),
            (Severity::Error, Kind::Unsupported),
            "{t}"
        );
        assert!(gone.message.contains("NaiveProxy"), "{t}: {}", gone.message);
        assert!(out.output.contains("t.example.com"), "{t}");
        assert!(!out.output.contains("n.example.com"), "{t}: {}", out.output);
    }
    // mihomo: the config must still load in a 1.19.34 kernel, so nothing may
    // point at the dropped node
    let out = convert(y, "mihomo", &ConvertOptions::default()).unwrap();
    let doc = submorph::yaml::parse(&out.output, Default::default())
        .unwrap()
        .0;
    let groups = doc.get("proxy-groups").unwrap().as_seq().unwrap();
    let members = |i: usize| groups[i].get("proxies").unwrap().as_str_list();
    assert_eq!(members(0), ["T"]);
    assert_eq!(members(1), ["DIRECT"]);
    let rules = doc.get("rules").unwrap().as_str_list();
    assert_eq!(rules, ["MATCH,All"]);
    assert!(!out.output.contains("dialer-proxy"));
    // the repairs say the node was dropped, not that it never existed
    let why = "was dropped above because NaiveProxy needs mihomo 1.19.36 or later";
    let d = &out.diagnostics;
    assert!(has(
        d,
        "group \"All\"",
        Some("proxies"),
        &format!("member \"N\" removed: the node {why}")
    ));
    assert!(has(
        d,
        "group \"OnlyN\"",
        Some("proxies"),
        &format!("member \"N\" removed: the node {why}")
    ));
    assert!(has(
        d,
        "rule #1 (DOMAIN,naive.example.com,N)",
        None,
        &format!("its policy \"N\" {why}")
    ));
    assert!(has(
        d,
        "proxy \"T\"",
        Some("dialer-proxy"),
        &format!("\"N\" {why}; the node now connects directly")
    ));
    assert!(
        !d.items
            .iter()
            .any(|x| x.message.contains("may have been skipped")
                || x.message.contains("does not exist")
                || x.message.contains("is not a proxy, group"))
    );
    // the share-link targets write it
    let out = convert(y, "uri", &ConvertOptions::default()).unwrap();
    assert!(
        out.output
            .lines()
            .any(|l| l == "naive+https://u:p@n.example.com:443#N")
    );
}

#[test]
fn mihomo_naive_mapping() {
    // mihomo v1.19.36 adapter/outbound/naive.go:32-50
    let y = r#"proxies:
  - {name: N, type: naive, server: n.example.com, port: 443, username: u, password: p, protocol: quic, sni: s.example.com, extra-headers: "X-A: 1\r\nX-B: 2", udp-over-tcp: true, udp-over-tcp-version: 2, ca: "-----BEGIN CERTIFICATE-----"}
"#;
    let (c, _) = parse(y, &Default::default()).unwrap();
    let m = submorph::output::mihomo::proxy_map(&c.proxies[0]);
    let keys: Vec<&str> = m.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "name",
            "type",
            "server",
            "port",
            "username",
            "password",
            "protocol",
            "extra-headers",
            "udp-over-tcp",
            "udp-over-tcp-version",
            "ca",
            "sni"
        ]
    );
    let get = |k: &str| {
        m.iter()
            .find(|(x, _)| x == k)
            .and_then(|(_, v)| v.as_string())
    };
    assert_eq!(get("type").as_deref(), Some("naive"));
    assert_eq!(get("protocol").as_deref(), Some("quic"));
    assert_eq!(get("extra-headers").as_deref(), Some("X-A: 1\r\nX-B: 2"));
}

#[test]
fn sing_box_writes_naive_from_1_13_on() {
    let y = "proxies:\n  - {name: N, type: naive, server: n.example.com, port: 443, username: u, password: p}\n";
    for v in SingBoxVersion::ALL {
        let mut opts = ConvertOptions::default();
        opts.sing_box_version = v;
        let out = convert(y, "sing-box", &opts).unwrap();
        let j: J = serde_json::from_str(&out.output).unwrap();
        let written = j["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["type"] == "naive");
        let dropped = out
            .diagnostics
            .items
            .iter()
            .find(|x| x.location == "proxy \"N\"" && x.severity == Severity::Error);
        if v >= SingBoxVersion::V1_13 {
            assert!(written && dropped.is_none(), "{v}: {:#?}", out.diagnostics);
        } else {
            assert!(!written, "{v}");
            let x = dropped.unwrap_or_else(|| panic!("{v}: not reported"));
            assert_eq!(x.kind, Kind::Unsupported);
            assert_eq!(
                x.message,
                format!(
                    "node dropped: NaiveProxy needs sing-box 1.13 or later and the output is for {v}; choose sing-box 1.13 or later to keep it"
                )
            );
        }
    }
}

#[test]
fn mihomo_writes_naive_from_1_19_36_on() {
    let y = "proxies:\n  - {name: N, type: naive, server: n.example.com, port: 443, username: u, password: p}\n";
    for v in MihomoVersion::ALL {
        let mut opts = ConvertOptions::default();
        opts.mihomo_version = v;
        let out = convert(y, "mihomo", &opts).unwrap();
        let written = out.output.contains("type: naive");
        let dropped = out
            .diagnostics
            .items
            .iter()
            .find(|x| x.location == "proxy \"N\"" && x.severity == Severity::Error);
        if v >= MihomoVersion::V1_19_36 {
            assert!(written && dropped.is_none(), "{v}: {:#?}", out.diagnostics);
        } else {
            assert!(!written, "{v}");
            let x = dropped.unwrap_or_else(|| panic!("{v}: not reported"));
            assert_eq!(x.kind, Kind::Unsupported);
            assert_eq!(
                x.message,
                format!(
                    "node dropped: NaiveProxy needs mihomo 1.19.36 or later and the output is for {v}; choose mihomo 1.19.36 or later to keep it"
                )
            );
        }
    }
}

#[test]
fn mihomo_naive_keeps_only_what_mihomo_reads() {
    // sing-box N1 has QUIC congestion control, which mihomo's `naive` has no
    // key for; a mihomo node with skip-cert-verify and a fingerprint loses
    // those too (naive.go reads sni, ech-opts and ca only)
    let mut opts = ConvertOptions::default();
    opts.mihomo_version = MihomoVersion::V1_19_36;
    let out = convert(SINGBOX, "mihomo", &opts).unwrap();
    let doc = submorph::yaml::parse(&out.output, Default::default())
        .unwrap()
        .0;
    let n1 = doc.get("proxies").unwrap().as_seq().unwrap()[0].clone();
    let get = |k: &str| n1.get(k).and_then(Value::as_string);
    assert_eq!(get("type").as_deref(), Some("naive"));
    assert_eq!(get("protocol").as_deref(), Some("quic"));
    assert_eq!(get("sni").as_deref(), Some("cdn.example.com"));
    assert_eq!(get("udp-over-tcp-version").as_deref(), Some("2"));
    assert!(get("ca").is_some_and(|c| c.contains("BEGIN CERTIFICATE")));
    assert!(n1.get("ech-opts").is_some());
    assert!(n1.get("quic-congestion-control").is_none());
    assert!(has(
        &out.diagnostics,
        "proxy \"N1\"",
        None,
        "mihomo's NaiveProxy has no quic-congestion-control; dropped"
    ));

    let y = "proxies:\n  - {name: M, type: naive, server: n.example.com, port: 443, username: u, password: p, skip-cert-verify: true, client-fingerprint: chrome, alpn: [h2], idle-timeout: 300}\n";
    let out = convert(y, "mihomo", &opts).unwrap();
    assert!(!out.output.contains("skip-cert-verify"), "{}", out.output);
    assert!(!out.output.contains("client-fingerprint"));
    assert!(!out.output.contains("alpn"));
    // keys submorph does not model are kept as written
    assert!(out.output.contains("idle-timeout: 300"));
    let x = out
        .diagnostics
        .items
        .iter()
        .find(|x| x.location == "proxy \"M\"" && x.kind == Kind::FieldDropped)
        .expect("not reported");
    assert_eq!(x.severity, Severity::Warning);
    assert_eq!(
        x.message,
        "mihomo's NaiveProxy has no skip-cert-verify, alpn, client-fingerprint; dropped (it takes sni, ech-opts and ca)"
    );
}

//! Snell in sing-box: read from sing-box JSON, and written for sing-box 1.14
//! and later as the v4 or v6 outbound (v5 as v4, since sing-box has no v5
//! client and a v5 server takes v4 clients); dropped with a diagnostic for
//! v1 to v3 and for earlier sing-box releases.

use serde_json::{Value as J, json};
use submorph::model::Protocol;
use submorph::value::Value;
use submorph::{ConvertOptions, Diagnostics, Kind, Severity, SingBoxVersion, convert, parse};

fn sb_for(input: &str, v: SingBoxVersion) -> (J, Diagnostics) {
    let mut opts = ConvertOptions::default();
    opts.sing_box_version = v;
    let out = convert(input, "sing-box", &opts).expect("conversion failed");
    (serde_json::from_str(&out.output).unwrap(), out.diagnostics)
}

fn sb(input: &str) -> (J, Diagnostics) {
    sb_for(input, SingBoxVersion::V1_14)
}

fn outbound<'a>(j: &'a J, tag: &str) -> Option<&'a J> {
    j["outbounds"]
        .as_array()
        .and_then(|a| a.iter().find(|o| o["tag"] == tag))
}

fn diag<'a>(d: &'a Diagnostics, node: &str, field: Option<&str>) -> Vec<&'a submorph::Diagnostic> {
    let loc = format!("proxy {node:?}");
    d.items
        .iter()
        .filter(|x| x.location == loc && x.field.as_deref() == field)
        .collect()
}

/// The one error that dropped `node`.
fn dropped<'a>(d: &'a Diagnostics, node: &str) -> &'a str {
    let e: Vec<_> = diag(d, node, None)
        .into_iter()
        .filter(|x| x.severity == Severity::Error)
        .collect();
    assert_eq!(e.len(), 1, "{node}: {d:#?}");
    assert_eq!(e[0].kind, Kind::Unsupported);
    &e[0].message
}

const MIHOMO: &str = r#"proxies:
  - {name: v4, type: snell, server: a.example.com, port: 443, psk: p4, version: 4, reuse: true, obfs-opts: {mode: http, host: cdn.example.com}}
  - {name: v4tls, type: snell, server: a.example.com, port: 444, psk: p4, version: 4, obfs-opts: {mode: tls}}
  - {name: v5, type: snell, server: a.example.com, port: 445, psk: p5, version: 5, udp: false, obfs-opts: {mode: http}}
  - {name: v6, type: snell, server: a.example.com, port: 446, psk: a-long-enough-psk, version: 6, mode: unshaped, userkey: alice, reuse: true}
  - {name: v3, type: snell, server: a.example.com, port: 447, psk: p3, version: 3}
  - {name: v1, type: snell, server: a.example.com, port: 448, psk: p1}
  - {name: T, type: trojan, server: t.example.com, port: 443, password: pw}
proxy-groups:
  - {name: All, type: select, proxies: [v4, v4tls, v5, v6, v3, v1, T]}
rules:
  - MATCH,All
"#;

#[test]
fn snell_v4_v5_and_v6_are_written_for_sing_box_1_14() {
    let (j, d) = sb(MIHOMO);
    assert_eq!(
        outbound(&j, "v4"),
        Some(&json!({
            "type": "snell", "tag": "v4", "server": "a.example.com", "server_port": 443,
            "version": 4, "psk": "p4", "reuse": true,
            "obfs_mode": "http", "obfs_host": "cdn.example.com"
        }))
    );
    assert_eq!(
        outbound(&j, "v4tls"),
        Some(&json!({
            "type": "snell", "tag": "v4tls", "server": "a.example.com", "server_port": 444,
            "version": 4, "psk": "p4", "obfs_mode": "tls"
        }))
    );
    // v5 runs as v4; `udp: false` keeps it to TCP
    assert_eq!(
        outbound(&j, "v5"),
        Some(&json!({
            "type": "snell", "tag": "v5", "server": "a.example.com", "server_port": 445,
            "version": 4, "psk": "p5", "obfs_mode": "http", "network": "tcp"
        }))
    );
    let lost = diag(&d, "v5", Some("version"));
    assert_eq!(lost.len(), 1, "{d:#?}");
    assert_eq!(
        (lost[0].severity, lost[0].kind),
        (Severity::Info, Kind::Approximated)
    );
    assert!(lost[0].message.starts_with("written as Snell v4"));
    assert!(lost[0].message.contains("QUIC Proxy Mode is lost"));
    assert_eq!(
        outbound(&j, "v6"),
        Some(&json!({
            "type": "snell", "tag": "v6", "server": "a.example.com", "server_port": 446,
            "version": 6, "psk": "a-long-enough-psk", "userkey": "alice", "reuse": true,
            "mode": "unshaped"
        }))
    );
    assert!(diag(&d, "v6", None).is_empty() && diag(&d, "v4", None).is_empty());
    // v1 to v3 have no sing-box client
    assert_eq!(
        dropped(&d, "v3"),
        "node dropped: sing-box supports Snell v4, v5 (as v4) and v6, not v3"
    );
    assert_eq!(
        dropped(&d, "v1"),
        "node dropped: sing-box supports Snell v4, v5 (as v4) and v6, not v1 (a node without `version` is v1)"
    );
    assert!(outbound(&j, "v3").is_none() && outbound(&j, "v1").is_none());
    let all = j["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "All")
        .unwrap();
    assert_eq!(all["outbounds"], json!(["v4", "v4tls", "v5", "v6", "T"]));
}

#[test]
fn sing_box_before_1_14_drops_snell_and_says_which_release_adds_it() {
    for v in [SingBoxVersion::V1_12, SingBoxVersion::V1_13] {
        let (j, d) = sb_for(MIHOMO, v);
        for node in ["v4", "v4tls", "v5", "v6"] {
            assert_eq!(
                dropped(&d, node),
                format!(
                    "node dropped: Snell needs sing-box 1.14 or later and the output is for {v}; choose sing-box 1.14 or later to keep it"
                )
            );
            assert!(outbound(&j, node).is_none());
        }
        // a version no sing-box speaks is reported as such, not as a release to pick
        assert!(dropped(&d, "v3").ends_with("not v3"));
        assert!(outbound(&j, "T").is_some());
        assert!(!j.to_string().contains("\"snell\""));
    }
    // the default is 1.12
    let out = convert(MIHOMO, "sing-box", &ConvertOptions::default()).unwrap();
    assert!(!out.output.contains("\"snell\""));
}

#[test]
fn snell_settings_sing_box_cannot_take_are_reported() {
    let y = r#"proxies:
  - {name: shadow, type: snell, server: a.example.com, port: 443, psk: p, version: 4, obfs-opts: {mode: shadow-tls, host: b.example.com, password: x}}
  - {name: v6obfs, type: snell, server: a.example.com, port: 443, psk: a-long-enough-psk, version: 6, obfs-opts: {mode: http}}
  - {name: v6bad, type: snell, server: a.example.com, port: 443, psk: a-long-enough-psk, version: 6, mode: turbo}
  - {name: v6short, type: snell, server: a.example.com, port: 443, psk: short, version: 6}
  - {name: v4mode, type: snell, server: a.example.com, port: 443, psk: p, version: 4, mode: unshaped}
  - {name: v5bad, type: snell, server: a.example.com, port: 443, psk: p, version: 5, obfs-opts: {mode: restls}}
"#;
    let (j, d) = sb(y);
    assert_eq!(
        dropped(&d, "shadow"),
        "node dropped: sing-box supports Snell obfs `http` and `tls`, not `shadow-tls`"
    );
    assert_eq!(
        dropped(&d, "v6bad"),
        "node dropped: Snell v6 mode `turbo` is not one of `default`, `unshaped`, `unsafe-raw`"
    );
    // a dropped node is not also reported as written as v4
    assert!(dropped(&d, "v5bad").ends_with("not `restls`"));
    assert!(diag(&d, "v5bad", Some("version")).is_empty());

    assert_eq!(
        outbound(&j, "v6obfs"),
        Some(&json!({
            "type": "snell", "tag": "v6obfs", "server": "a.example.com", "server_port": 443,
            "version": 6, "psk": "a-long-enough-psk"
        }))
    );
    let o = diag(&d, "v6obfs", Some("obfs-opts"));
    assert_eq!(
        (o.len(), o[0].severity, o[0].kind),
        (1, Severity::Info, Kind::FieldDropped)
    );
    let short = diag(&d, "v6short", Some("psk"));
    assert_eq!(
        (short[0].severity, short[0].kind),
        (Severity::Warning, Kind::Invalid)
    );
    assert_eq!(
        short[0].message,
        "Snell v6 servers take a PSK of 12 to 255 bytes; this one has 5"
    );
    assert!(outbound(&j, "v6short").is_some());
    assert!(outbound(&j, "v4mode").unwrap().get("mode").is_none());
    assert_eq!(
        diag(&d, "v4mode", Some("mode"))[0].message,
        "applies to Snell v6 only; not written"
    );
}

const SINGBOX: &str = r#"{
  "outbounds": [
    {"type": "snell", "tag": "S4", "server": "a.example.com", "server_port": 443,
     "version": 4, "psk": "p4", "reuse": true, "obfs_mode": "tls", "obfs_host": "cdn.example.com",
     "network": "tcp", "detour": "S6"},
    {"type": "snell", "tag": "S6", "server": "b.example.com", "server_port": 8443,
     "version": 6, "psk": "a-long-enough-psk", "userkey": "alice", "mode": "unsafe-raw"},
    {"type": "selector", "tag": "Proxy", "outbounds": ["S4", "S6"]}
  ],
  "route": {"final": "Proxy"}
}"#;

#[test]
fn sing_box_snell_outbounds_are_read_and_round_trip() {
    let (c, d) = parse(SINGBOX, &Default::default()).unwrap();
    assert!(
        d.items.iter().all(|x| x.severity != Severity::Error),
        "{d:#?}"
    );
    let s4 = c.proxies.iter().find(|p| p.name == "S4").unwrap();
    assert_eq!(
        s4.protocol,
        Protocol::Snell {
            psk: "p4".into(),
            version: Some(4),
            obfs_mode: Some("tls".into()),
            obfs_host: Some("cdn.example.com".into()),
        }
    );
    assert_eq!(s4.udp, Some(false));
    assert_eq!(s4.dial.detour.as_deref(), Some("S6"));
    assert_eq!(s4.extra, vec![("reuse".into(), Value::bool(true))]);
    let s6 = c.proxies.iter().find(|p| p.name == "S6").unwrap();
    assert_eq!(
        s6.extra,
        vec![
            ("userkey".into(), Value::str("alice")),
            ("mode".into(), Value::str("unsafe-raw")),
        ]
    );

    let (j, _) = sb(SINGBOX);
    let src: J = serde_json::from_str(SINGBOX).unwrap();
    for tag in ["S4", "S6"] {
        let want = src["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == tag)
            .unwrap()
            .clone();
        assert_eq!(outbound(&j, tag).unwrap(), &want, "{tag}");
    }

    // mihomo spells the same settings its own way
    let out = convert(SINGBOX, "mihomo", &ConvertOptions::default()).unwrap();
    let doc = submorph::yaml::parse(&out.output, Default::default())
        .unwrap()
        .0;
    let proxies = doc.get("proxies").unwrap().as_seq().unwrap();
    let s6 = proxies
        .iter()
        .find(|p| p.get("name").and_then(Value::as_string).as_deref() == Some("S6"))
        .unwrap();
    assert_eq!(s6.get("version").and_then(Value::as_i64), Some(6));
    assert_eq!(
        s6.get("userkey").and_then(Value::as_string).as_deref(),
        Some("alice")
    );
    assert_eq!(
        s6.get("mode").and_then(Value::as_string).as_deref(),
        Some("unsafe-raw")
    );
}

#[cfg(feature = "cli")]
#[test]
fn cli_takes_the_sing_box_version() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let run = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_submorph"))
            .args(["-t", "sing-box", "--diagnostics", "none"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // a run that rejects its options exits before reading stdin, and
        // the write then fails with a broken pipe
        let _ = c.stdin.take().unwrap().write_all(MIHOMO.as_bytes());
        let o = c.wait_with_output().unwrap();
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    let (ok, out, err) = run(&["--sing-box-version", "1.14.10"]);
    assert!(ok, "{err}");
    let mut opts = ConvertOptions::default();
    opts.sing_box_version = SingBoxVersion::V1_14;
    let lib = convert(MIHOMO, "sing-box", &opts).unwrap();
    assert_eq!(out, lib.output);
    let (ok, out, _) = run(&[]);
    assert!(ok && !out.contains("\"snell\""));
    let (ok, _, err) = run(&["--sing-box-version", "1.15"]);
    assert!(!ok);
    assert!(
        err.starts_with("submorph: --sing-box-version: sing-box 1.15 is newer than submorph knows"),
        "{err}"
    );
}

#[test]
fn surge_and_loon_snell_keep_reuse_and_the_v6_mode() {
    let surge = "[Proxy]\nS6 = snell, s.example.com, 443, psk=abcdefghijklmnop, version=6, mode=unshaped, reuse=true\nS4 = snell, s4.example.com, 443, psk=abc, version=4, reuse=true\n";
    let (j, d) = sb(surge);
    let s6 = outbound(&j, "S6").unwrap();
    assert_eq!(
        (&s6["mode"], &s6["reuse"]),
        (&json!("unshaped"), &json!(true))
    );
    assert_eq!(outbound(&j, "S4").unwrap()["reuse"], json!(true));
    assert!(diag(&d, "S6", None).is_empty(), "{:?}", d.items);
    // and back to Surge; Surfboard takes the mode but does not reuse
    let out = convert(surge, "surge", &ConvertOptions::default()).unwrap();
    assert!(
        out.output.contains("version=6, reuse=true, mode=unshaped"),
        "{}",
        out.output
    );
    assert!(
        out.output.contains("version=4, reuse=true"),
        "{}",
        out.output
    );
    assert!(
        out.diagnostics
            .items
            .iter()
            .all(|x| x.location == "proxy-groups"),
        "{:?}",
        out.diagnostics.items
    );
    let out = convert(surge, "surfboard", &ConvertOptions::default()).unwrap();
    assert!(
        out.output.contains("version=6, mode=unshaped") && !out.output.contains("reuse"),
        "{}",
        out.output
    );
    assert_eq!(diag(&out.diagnostics, "S4", Some("reuse")).len(), 1);
    // mihomo names them the same way
    let out = convert(surge, "mihomo", &ConvertOptions::default()).unwrap();
    assert!(
        out.output.contains("reuse: true, mode: unshaped"),
        "{}",
        out.output
    );

    let loon = "[General]\nip-mode = dual\n[Proxy]\nL = Snell,l.example.com,443,psk=abc,version=4,reuse=true\n";
    let (j, _) = sb(loon);
    assert_eq!(outbound(&j, "L").unwrap()["reuse"], json!(true));
}

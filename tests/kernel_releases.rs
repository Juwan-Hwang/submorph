//! What each kernel release option changes: mihomo 1.19.36 (Sudoku v2, the
//! NaiveProxy listener), Xray-core 26.12.22 (REJECT without the deprecated
//! `blackhole`), and what sing-box gets from the mihomo 1.19.36 additions
//! (the NaiveProxy listener, ML-DSA SSH keys it cannot parse).

use serde_json::Value as J;
use submorph::value::Value;
use submorph::{
    ConvertOptions, Diagnostics, Kind, MihomoVersion, Severity, SingBoxVersion, XrayVersion,
    convert,
};

fn has(d: &Diagnostics, loc: &str, field: Option<&str>, text: &str) -> bool {
    d.items
        .iter()
        .any(|x| x.location == loc && x.field.as_deref() == field && x.message.contains(text))
}

fn mihomo(input: &str, v: MihomoVersion) -> (Value, Diagnostics) {
    let mut opts = ConvertOptions::default();
    opts.mihomo_version = v;
    let out = convert(input, "mihomo", &opts).unwrap();
    let doc = submorph::yaml::parse(&out.output, Default::default())
        .unwrap()
        .0;
    (doc, out.diagnostics)
}

fn names(doc: &Value, key: &str) -> Vec<String> {
    doc.get(key)
        .and_then(Value::as_seq)
        .map(|s| {
            s.iter()
                .filter_map(|p| p.get("name").and_then(Value::as_string))
                .collect()
        })
        .unwrap_or_default()
}

// mihomo v1.19.36 adapter/outbound/sudoku.go:44-70
const SUDOKU: &str = r#"proxies:
  - {name: v1, type: sudoku, server: s.example.com, port: 8080, key: a-sudoku-key, aead-method: chacha20-poly1305, padding-rate: 0.2, table-type: prefer_ascii, httpmask: {disable: true}}
  - {name: v2, type: sudoku, server: s.example.com, port: 8081, key: AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA, server-key: WGmv9FBUlzLLqu1eXfmzCm2jHLDldCutWtShp2jxpns, udp-mode: "on", conns: 2}
proxy-groups:
  - {name: P, type: select, proxies: [v1, v2]}
"#;

#[test]
fn sudoku_round_trips_through_mihomo_and_v2_needs_1_19_36() {
    let (doc, d) = mihomo(SUDOKU, MihomoVersion::V1_19_36);
    assert_eq!(names(&doc, "proxies"), ["v1", "v2"]);
    let v2 = &doc.get("proxies").unwrap().as_seq().unwrap()[1];
    for k in ["key", "server-key", "udp-mode", "conns"] {
        assert!(v2.get(k).is_some(), "{k} lost: {v2:?}");
    }
    let v1 = &doc.get("proxies").unwrap().as_seq().unwrap()[0];
    assert_eq!(
        v1.get("httpmask")
            .and_then(|h| h.get("disable"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert!(
        !d.items.iter().any(|x| x.severity == Severity::Error),
        "{d:#?}"
    );

    // an older mihomo ignores `server-key` and would speak v1 with the
    // user's private key: v2 is dropped, v1 kept
    let (doc, d) = mihomo(SUDOKU, MihomoVersion::V1_19_34);
    assert_eq!(names(&doc, "proxies"), ["v1"]);
    let x = d
        .items
        .iter()
        .find(|x| x.location == "proxy \"v2\"" && x.severity == Severity::Error)
        .expect("v2 not reported");
    assert_eq!(x.kind, Kind::Unsupported);
    assert_eq!(
        x.message,
        "node dropped: Sudoku v2 (`server-key`) needs mihomo 1.19.36 or later and the output is for 1.19.34; choose mihomo 1.19.36 or later to keep it"
    );
    assert!(has(
        &d,
        "group \"P\"",
        Some("proxies"),
        "member \"v2\" removed: the node was dropped above because Sudoku v2 (`server-key`) needs mihomo 1.19.36 or later"
    ));
}

#[test]
fn only_mihomo_writes_sudoku() {
    for t in [
        "sing-box",
        "xray",
        "stash",
        "clash",
        "surge",
        "loon",
        "quantumultx",
        "shadowrocket",
        "egern",
        "uri",
    ] {
        let out = convert(SUDOKU, t, &ConvertOptions::default()).unwrap();
        for n in ["v1", "v2"] {
            let x = out
                .diagnostics
                .items
                .iter()
                .find(|x| x.location == format!("proxy \"{n}\"") && x.severity == Severity::Error)
                .unwrap_or_else(|| panic!("{t}: {n} not reported"));
            assert_eq!(x.kind, Kind::Unsupported, "{t}");
            assert!(x.message.contains("sudoku"), "{t}: {}", x.message);
        }
        assert!(!out.output.contains("s.example.com"), "{t}");
    }
}

const LISTENERS: &str = r#"listeners:
  - {name: naive-in, type: naive, port: 10443, listen: 127.0.0.1, users: [{username: u, password: p}]}
  - {name: naive-quic, type: naive, port: 10444, users: [{username: u, password: p}], network: [tcp, udp], certificate: ./c.pem, private-key: ./k.pem, congestion-controller: new_reno, cwnd: 64}
  - {name: sudoku-v2-in, type: sudoku, port: 10445, users: [{key: k, alias: a}]}
  - {name: sudoku-v1-in, type: sudoku, port: 10446, key: k}
  - {name: mixed-in, type: mixed, port: 17890}
proxies:
  - {name: T, type: trojan, server: t.example.com, port: 443, password: pw}
"#;

#[test]
fn mihomo_listeners_of_1_19_36_are_kept_only_for_it() {
    let (doc, d) = mihomo(LISTENERS, MihomoVersion::V1_19_36);
    assert_eq!(
        names(&doc, "listeners"),
        [
            "naive-in",
            "naive-quic",
            "sudoku-v2-in",
            "sudoku-v1-in",
            "mixed-in"
        ]
    );
    assert!(
        !d.items.iter().any(|x| x.severity == Severity::Error),
        "{d:#?}"
    );
    let (doc, d) = mihomo(LISTENERS, MihomoVersion::V1_19_34);
    assert_eq!(names(&doc, "listeners"), ["sudoku-v1-in", "mixed-in"]);
    for (name, what) in [
        ("naive-in", "the NaiveProxy listener"),
        ("naive-quic", "the NaiveProxy listener"),
        ("sudoku-v2-in", "the Sudoku v2 listener (`users`)"),
    ] {
        assert!(
            has(
                &d,
                &format!("listener {name:?}"),
                None,
                &format!(
                    "dropped: {what} needs mihomo 1.19.36 or later and the output is for 1.19.34"
                )
            ),
            "{name}: {d:#?}"
        );
    }
}

fn sing_box(input: &str, v: SingBoxVersion) -> (J, Diagnostics) {
    let mut opts = ConvertOptions::default();
    opts.sing_box_version = v;
    let out = convert(input, "sing-box", &opts).unwrap();
    (serde_json::from_str(&out.output).unwrap(), out.diagnostics)
}

fn inbound<'a>(j: &'a J, tag: &str) -> &'a J {
    j["inbounds"]
        .as_array()
        .and_then(|a| a.iter().find(|o| o["tag"] == tag))
        .unwrap_or_else(|| panic!("no inbound {tag}: {j:#}"))
}

#[test]
fn naive_listeners_become_sing_box_naive_inbounds() {
    let (j, d) = sing_box(LISTENERS, SingBoxVersion::V1_14);
    let plain = inbound(&j, "naive-in");
    assert_eq!(
        plain,
        &serde_json::json!({
            "type": "naive", "tag": "naive-in", "listen": "127.0.0.1", "listen_port": 10443,
            "users": [{"username": "u", "password": "p"}],
            // mihomo listens on TCP alone unless told otherwise
            "network": ["tcp"]
        })
    );
    let quic = inbound(&j, "naive-quic");
    assert_eq!(quic["network"], serde_json::json!(["tcp", "udp"]));
    assert_eq!(quic["quic_congestion_control"], "reno");
    assert_eq!(quic["tls"]["enabled"], true);
    assert_eq!(quic["tls"]["certificate_path"], "./c.pem");
    assert!(has(
        &d,
        "listener \"naive-quic\"",
        Some("cwnd"),
        "sing-box's naive inbound has no `cwnd` setting"
    ));
    // sudoku has no sing-box inbound
    assert!(has(
        &d,
        "listener \"sudoku-v2-in\"",
        Some("type"),
        "\"sudoku\" listeners are not converted"
    ));

    // 1.12 has the inbound but no QUIC congestion control
    let (j, d) = sing_box(LISTENERS, SingBoxVersion::V1_12);
    assert!(
        inbound(&j, "naive-quic")
            .get("quic_congestion_control")
            .is_none()
    );
    assert!(has(
        &d,
        "listener \"naive-quic\"",
        Some("congestion-controller"),
        "sing-box 1.12 has no NaiveProxy QUIC congestion control"
    ));

    // QUIC without a certificate loads in neither kernel
    let y = "listeners:\n  - {name: q, type: naive, port: 1, users: [{username: u, password: p}], network: [udp]}\nproxies:\n  - {name: T, type: trojan, server: t.example.com, port: 443, password: pw}\n";
    let (j, d) = sing_box(y, SingBoxVersion::V1_14);
    assert!(
        j["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["tag"] != "q")
    );
    assert!(has(
        &d,
        "listener \"q\"",
        None,
        "dropped: NaiveProxy over QUIC (`network: udp`) needs `certificate` and `private-key`"
    ));
}

const XRAY_IN: &str = r#"proxies:
  - {name: T, type: trojan, server: t.example.com, port: 443, password: pw}
rules:
  - DOMAIN-SUFFIX,ads.example.com,REJECT
  - MATCH,T
"#;

fn reject_outbound(v: XrayVersion) -> J {
    let mut opts = ConvertOptions::default();
    opts.xray_version = v;
    let out = convert(XRAY_IN, "xray", &opts).unwrap();
    let j: J = serde_json::from_str(&out.output).unwrap();
    j["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "REJECT")
        .cloned()
        .expect("no REJECT outbound")
}

#[test]
fn xray_reject_follows_the_release() {
    assert_eq!(XrayVersion::default(), XrayVersion::V26_11_9);
    assert_eq!(
        reject_outbound(XrayVersion::V26_11_9),
        serde_json::json!({"protocol": "blackhole", "tag": "REJECT"})
    );
    // v26.12.22 infra/conf/blackhole.go:22-28 builds `blackhole` as this rule
    assert_eq!(
        reject_outbound(XrayVersion::V26_12_22),
        serde_json::json!({
            "protocol": "freedom", "tag": "REJECT",
            "settings": {"firewall": [{"action": "block", "delay": 0, "logLevel": "none"}]}
        })
    );
}

// metacubex/ssh v0.1.1 testdata/keys.go: MLDSA44Ed25519OpenSSHKey's public
// half, as an OpenSSH private key file carries it (the private part is not
// read, so it is left out of this fixture)
fn mldsa_private_key() -> String {
    use base64::Engine;
    let mut b = b"openssh-key-v1\0".to_vec();
    let s = |b: &mut Vec<u8>, v: &[u8]| {
        b.extend((v.len() as u32).to_be_bytes());
        b.extend(v);
    };
    s(&mut b, b"none");
    s(&mut b, b"none");
    s(&mut b, b"");
    b.extend(1u32.to_be_bytes());
    let mut public = Vec::new();
    s(&mut public, b"ssh-mldsa44-ed25519");
    s(&mut public, &[7; 32]);
    s(&mut b, &public);
    let body = base64::engine::general_purpose::STANDARD.encode(b);
    format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n")
}

#[test]
fn sing_box_leaves_out_ml_dsa_ssh_keys_it_cannot_parse() {
    let ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGQbJ0b1wJXyW8vYp1zU6pH0n1m8s9oYv4hQd0o2k3l5";
    let pq = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA";
    let y = format!(
        r#"proxies:
  - {{name: mixed, type: ssh, server: h.example.com, port: 22, username: root, password: pw, host-key: ["{ed}", "{pq}"], host-key-algorithms: [ssh-mldsa44-ed25519, ssh-ed25519]}}
  - {{name: only-pq, type: ssh, server: h.example.com, port: 22, username: root, password: pw, host-key: ["{pq}"]}}
  - {{name: pq-algos, type: ssh, server: h.example.com, port: 22, username: root, password: pw, host-key-algorithms: [ssh-mldsa44-ed25519-cert, ssh-mldsa44-ed25519]}}
"#
    );
    let (j, d) = sing_box(&y, SingBoxVersion::V1_12);
    let outs = j["outbounds"].as_array().unwrap();
    let m = outs.iter().find(|o| o["tag"] == "mixed").unwrap();
    assert_eq!(m["host_key"], serde_json::json!([ed]));
    assert_eq!(m["host_key_algorithms"], serde_json::json!(["ssh-ed25519"]));
    assert!(has(&d, "proxy \"mixed\"", Some("host-key"), "ML-DSA"));
    assert!(has(
        &d,
        "proxy \"mixed\"",
        Some("host-key-algorithms"),
        "ML-DSA"
    ));
    // leaving out every host key would accept any server
    assert!(!outs.iter().any(|o| o["tag"] == "only-pq"));
    assert!(has(
        &d,
        "proxy \"only-pq\"",
        None,
        "node dropped: its host keys are all ML-DSA"
    ));
    assert!(!outs.iter().any(|o| o["tag"] == "pq-algos"));

    // an ML-DSA private key: dropped with the node unless a password is left
    let key = mldsa_private_key().replace('\n', "\\n");
    let y = format!(
        "proxies:\n  - {{name: k, type: ssh, server: h.example.com, port: 22, username: root, private-key: \"{key}\"}}\n  - {{name: kp, type: ssh, server: h.example.com, port: 22, username: root, password: pw, private-key: \"{key}\"}}\n"
    );
    let (j, d) = sing_box(&y, SingBoxVersion::V1_12);
    let outs = j["outbounds"].as_array().unwrap();
    assert!(!outs.iter().any(|o| o["tag"] == "k"));
    assert!(has(&d, "proxy \"k\"", None, "its private key is ML-DSA"));
    let kp = outs.iter().find(|o| o["tag"] == "kp").unwrap();
    assert!(kp.get("private_key").is_none());
    assert_eq!(kp["password"], "pw");
    assert!(has(
        &d,
        "proxy \"kp\"",
        Some("private-key"),
        "the password is used"
    ));
    // mihomo itself takes them as written
    let (doc, d) = mihomo(&y, MihomoVersion::V1_19_34);
    assert_eq!(names(&doc, "proxies"), ["k", "kp"]);
    assert!(!d.items.iter().any(|x| x.severity == Severity::Error));
}

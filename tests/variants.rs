//! A node that sources of different formats write differently: merged into
//! one node, each target written from the form of its own format, and the
//! other forms carried through mihomo YAML (`x-variants`).

use submorph::{ConvertOptions, Severity, convert, convert_sources};

/// What a provider answers mihomo: its groups and rules, and two nodes.
const AS_MIHOMO: &str = "\
proxies:
  - {name: HK, type: vless, server: hk.example.com, port: 443, uuid: 5f6e2a1c-2c3a-4f7e-9a51-4b8f0d6c9e21, tls: true, servername: hk.example.com, client-fingerprint: chrome, network: ws, ws-opts: {path: /ws}}
  - {name: Relay, type: trojan, server: relay.example.com, port: 443, password: pw}
  - {name: Exit, type: trojan, server: exit.example.com, port: 443, password: pw, dialer-proxy: Relay}
proxy-groups:
  - {name: Proxy, type: select, proxies: [HK, Exit, DIRECT]}
rules:
  - MATCH,Proxy
";

/// What the same provider answers sing-box: other names, another SNI for HK,
/// and a setting mihomo's answer leaves out.
const AS_SING_BOX: &str = r#"{"outbounds":[
  {"type":"vless","tag":"🇭🇰 HK","server":"hk.example.com","server_port":443,"uuid":"5f6e2a1c-2c3a-4f7e-9a51-4b8f0d6c9e21","packet_encoding":"xudp","tls":{"enabled":true,"server_name":"cdn.example.com","utls":{"enabled":true,"fingerprint":"chrome"}},"transport":{"type":"ws","path":"/ws"}},
  {"type":"trojan","tag":"relay","server":"relay.example.com","server_port":443,"password":"pw"},
  {"type":"trojan","tag":"exit","server":"exit.example.com","server_port":443,"password":"pw","detour":"relay"},
  {"type":"selector","tag":"select","outbounds":["🇭🇰 HK","exit"]}
]}"#;

fn merged(target: &str) -> submorph::Converted {
    convert_sources(
        &[AS_MIHOMO.as_bytes(), AS_SING_BOX.as_bytes()],
        target,
        &ConvertOptions::default(),
    )
    .unwrap()
}

fn json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

fn outbound<'a>(v: &'a serde_json::Value, tag: &str) -> &'a serde_json::Value {
    v["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == tag)
        .unwrap_or_else(|| panic!("no outbound {tag}"))
}

#[test]
fn the_same_endpoints_stay_one_node_each() {
    let r = merged("sing-box");
    assert_eq!(r.nodes_in, 3);
    let v = json(&r.output);
    let tags: Vec<&str> = v["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["server"].is_string())
        .map(|o| o["tag"].as_str().unwrap())
        .collect();
    assert_eq!(tags, ["HK", "Relay", "Exit"]);
    // the chain still goes through the kept relay
    assert_eq!(outbound(&v, "Exit")["detour"], "Relay");
    assert!(
        r.diagnostics
            .items
            .iter()
            .all(|d| d.severity != Severity::Warning || d.location == "source #2"),
        "{:?}",
        r.diagnostics.items
    );
}

#[test]
fn sing_box_gets_the_form_its_own_format_wrote() {
    let r = merged("sing-box");
    let v = json(&r.output);
    let hk = outbound(&v, "HK");
    assert_eq!(hk["tls"]["server_name"], "cdn.example.com");
    assert_eq!(hk["packet_encoding"], "xudp");
    assert!(!r.output.contains("x-variants"));
    let note = r
        .diagnostics
        .items
        .iter()
        .find(|d| d.location == "proxy \"HK\"")
        .unwrap();
    assert_eq!(note.severity, Severity::Info);
    assert!(
        note.message.contains("wrote its sing-box form"),
        "{}",
        note.message
    );
}

#[test]
fn other_targets_get_the_first_sources_form_with_what_it_lacked() {
    for target in ["surge", "xray"] {
        let r = merged(target);
        assert!(r.output.contains("hk.example.com"), "{target}");
        assert!(!r.output.contains("cdn.example.com"), "{target}");
    }
    let r = merged("surge");
    let note = r
        .diagnostics
        .items
        .iter()
        .find(|d| d.location == "proxy \"HK\"")
        .unwrap();
    assert!(
        note.message.contains("its own clash form"),
        "{}",
        note.message
    );
    let m = merged("mihomo").output;
    assert!(m.contains("servername: hk.example.com"), "{m}");
    assert!(m.contains("packet-encoding: xudp"), "{m}");
}

#[test]
fn mihomo_keeps_the_other_forms_and_reads_them_back() {
    let m = merged("mihomo").output;
    assert!(
        m.contains("x-variants:\n      sing-box:\n        servername: cdn.example.com"),
        "{m}"
    );
    // a round trip changes nothing
    let again = convert(&m, "mihomo", &ConvertOptions::default()).unwrap();
    assert_eq!(again.output, m);
    // and the sing-box form is still there for sing-box
    let sb = convert(&m, "sing-box", &ConvertOptions::default()).unwrap();
    assert_eq!(
        outbound(&json(&sb.output), "HK")["tls"]["server_name"],
        "cdn.example.com"
    );
}

#[test]
fn sing_box_json_carries_forms_for_the_web_pipeline() {
    // the web UI merges sing-box JSON and hands it back with these keys
    let input = r#"{"outbounds":[
      {"type":"trojan","tag":"A","server":"a.example.com","server_port":443,"password":"pw",
       "tls":{"enabled":true,"server_name":"a.example.com"},
       "x-origin":"clash",
       "x-variants":{"sing-box":{"tls":{"server_name":"cdn.example.com"}},"nope":{},"surge":"x"}}
    ]}"#;
    let sb = convert(input, "sing-box", &ConvertOptions::default()).unwrap();
    assert_eq!(
        outbound(&json(&sb.output), "A")["tls"]["server_name"],
        "cdn.example.com"
    );
    let warned: Vec<&str> = sb
        .diagnostics
        .items
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .filter_map(|d| d.field.as_deref())
        .collect();
    assert_eq!(warned, ["x-variants.nope", "x-variants.surge"]);
    let m = convert(input, "mihomo", &ConvertOptions::default()).unwrap();
    assert!(m.output.contains("sni: a.example.com"), "{}", m.output);
    assert!(
        m.output.contains("servername: cdn.example.com")
            || m.output.contains("sni: cdn.example.com"),
        "{}",
        m.output
    );
    // the form that is the node's own came from Clash input, as in a Clash file
    assert!(!m.output.contains("x-origin"), "{}", m.output);
}

#[test]
fn a_mihomo_file_names_an_own_form_read_from_another_format() {
    // neither form was read from Clash input: mihomo gets the node's own
    // (sing-box) form and says where it came from
    let sb = r#"{"outbounds":[{"type":"trojan","tag":"HK2","server":"hk2.example.com","server_port":443,"password":"pw","tls":{"enabled":true,"server_name":"cdn.example.com"}}]}"#;
    let surge = "[Proxy]\nHK2 = trojan, hk2.example.com, 443, password=pw, sni=hk2.example.com\n\n[Proxy Group]\nG = select, HK2\n";
    let m = convert_sources(
        &[sb.as_bytes(), surge.as_bytes()],
        "mihomo",
        &ConvertOptions::default(),
    )
    .unwrap()
    .output;
    assert!(m.contains("sni: cdn.example.com"), "{m}");
    assert!(m.contains("x-origin: sing-box"), "{m}");
    assert!(m.contains("surge:\n        sni: hk2.example.com"), "{m}");
    let back = |target: &str| {
        convert(&m, target, &ConvertOptions::default())
            .unwrap()
            .output
    };
    assert!(
        back("surge").contains("sni=hk2.example.com"),
        "{}",
        back("surge")
    );
    assert_eq!(
        outbound(&json(&back("sing-box")), "HK2")["tls"]["server_name"],
        "cdn.example.com"
    );
    assert_eq!(back("mihomo"), m);
}

/// Snell as mihomo and sing-box (from 1.14) write it: the same v6 endpoint,
/// with a shaping mode set differently and a user key only one sets.
const SNELL_MIHOMO: &str = "\
proxies:
  - {name: S, type: snell, server: s.example.com, port: 446, psk: a-long-enough-psk, version: 6, mode: unshaped, reuse: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [S]}
rules:
  - MATCH,Proxy
";
const SNELL_SING_BOX: &str = r#"{"outbounds":[
  {"type":"snell","tag":"S6","server":"S.example.com","server_port":446,"psk":"a-long-enough-psk","version":6,"mode":"default","userkey":"alice"}
]}"#;

fn snell_merged(target: &str, v: submorph::SingBoxVersion) -> submorph::Converted {
    let opts = ConvertOptions {
        sing_box_version: v,
        ..Default::default()
    };
    convert_sources(
        &[SNELL_MIHOMO.as_bytes(), SNELL_SING_BOX.as_bytes()],
        target,
        &opts,
    )
    .unwrap()
}

#[test]
fn snell_forms_merge_and_each_target_gets_its_own() {
    use submorph::SingBoxVersion;
    let sb = snell_merged("sing-box", SingBoxVersion::V1_14);
    let v = json(&sb.output);
    let snell: Vec<_> = v["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["type"] == "snell")
        .collect();
    assert_eq!(snell.len(), 1, "{}", sb.output);
    let s = snell[0];
    assert_eq!(s["tag"], "S");
    // sing-box's own mode, mihomo's reuse and the user key both carry
    assert_eq!(s["mode"], "default", "{s}");
    assert_eq!(s["userkey"], "alice", "{s}");
    assert_eq!(s["reuse"], true, "{s}");

    // mihomo writes its own mode and keeps sing-box's under x-variants
    let m = snell_merged("mihomo", SingBoxVersion::V1_14).output;
    assert!(m.contains("mode: unshaped"), "{m}");
    assert!(m.contains("userkey: alice"), "{m}");
    assert!(
        m.contains("x-variants:\n      sing-box:\n        mode: default"),
        "{m}"
    );
    assert_eq!(
        convert(&m, "mihomo", &ConvertOptions::default())
            .unwrap()
            .output,
        m
    );

    // a release without Snell drops the node whichever form it is in
    let old = snell_merged("sing-box", SingBoxVersion::V1_12);
    let v = json(&old.output);
    assert!(
        v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["type"] != "snell"),
        "{}",
        old.output
    );
    assert!(
        old.diagnostics
            .items
            .iter()
            .any(|d| d.severity == Severity::Error && d.message.contains("1.14")),
        "{:?}",
        old.diagnostics.items
    );
}

#[test]
fn a_setting_both_formats_write_the_same_is_not_a_difference() {
    // `userkey: alice` is a plain YAML scalar in one and a JSON string in
    // the other; only the mode differs
    let yaml = "proxies:\n  - {name: S, type: snell, server: s.example.com, port: 446, psk: k, version: 6, mode: unshaped, userkey: alice, reuse: true}\n";
    let same = r#"{"outbounds":[{"type":"snell","tag":"S","server":"s.example.com","server_port":446,"psk":"k","version":6,"mode":"unshaped","userkey":"alice","reuse":true}]}"#;
    let r = convert_sources(
        &[yaml.as_bytes(), same.as_bytes()],
        "mihomo",
        &ConvertOptions::default(),
    )
    .unwrap();
    assert!(!r.output.contains("x-variants"), "{}", r.output);
    assert!(
        r.diagnostics
            .items
            .iter()
            .any(|d| d.message.contains("not added again")),
        "{:?}",
        r.diagnostics.items
    );
    let other = same.replace(r#""mode":"unshaped""#, r#""mode":"default""#);
    let m = convert_sources(
        &[yaml.as_bytes(), other.as_bytes()],
        "mihomo",
        &ConvertOptions::default(),
    )
    .unwrap()
    .output;
    assert!(
        m.contains("x-variants:\n      sing-box:\n        mode: default\n"),
        "{m}"
    );
    assert!(!m.contains("sing-box:\n        userkey"), "{m}");
    // and a mihomo file with it converts to itself
    assert_eq!(
        convert(&m, "mihomo", &ConvertOptions::default())
            .unwrap()
            .output,
        m
    );
}

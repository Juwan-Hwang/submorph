//! sing-box: mihomo `listeners`, `tunnels` and other top-level settings,
//! the default inbound, the Clash API and the cache file.

use serde_json::{Value as J, json};
use submorph::{ConvertOptions, Diagnostics, Severity, convert};

fn sb(input: &str) -> (J, Diagnostics) {
    let out = convert(input, "sing-box", &ConvertOptions::default()).expect("conversion failed");
    (serde_json::from_str(&out.output).unwrap(), out.diagnostics)
}

fn inbound<'a>(j: &'a J, tag: &str) -> &'a J {
    j["inbounds"]
        .as_array()
        .and_then(|a| a.iter().find(|i| i["tag"] == tag))
        .unwrap_or_else(|| panic!("no inbound {tag}: {j:#}"))
}

fn has(d: &Diagnostics, loc: &str, field: Option<&str>, text: &str) -> bool {
    d.items
        .iter()
        .any(|x| x.location == loc && x.field.as_deref() == field && x.message.contains(text))
}

const NODES: &str = "\
proxies:
  - {name: HK, type: trojan, server: hk.example.com, port: 443, password: pw}
proxy-groups:
  - {name: Sel, type: select, proxies: [HK, DIRECT]}
";

#[test]
fn listeners_become_inbounds() {
    let y = NODES.to_string()
        + r#"listeners:
  - {name: s-in, type: socks, port: 10808, listen: 127.0.0.1, users: [{username: a, password: b}]}
  - {name: h-in, type: http, port: 10809}
  - {name: m-in, type: mixed, port: 10810, certificate: ./c.pem, private-key: ./k.pem}
  - {name: r-in, type: redir, port: 10811}
  - {name: t-in, type: tproxy, port: 10812, udp: false}
  - {name: ss-in, type: shadowsocks, port: 10813, cipher: 2022-blake3-aes-128-gcm, password: "AAAAAAAAAAAAAAAAAAAAAA=="}
  - name: vm-in
    type: vmess
    port: 10814
    users: [{username: u1, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, alterId: 0}]
    ws-path: /ws
  - {name: tun-in2, type: tun, stack: gvisor, inet4-address: [198.19.0.1/30], auto-route: false}
  - {name: tn-in, type: tunnel, port: 10815, network: [udp], target: "1.1.1.1:53"}
rules:
  - MATCH,Sel
"#;
    let (j, d) = sb(&y);
    let s = inbound(&j, "s-in");
    assert_eq!(s["type"], "socks");
    assert_eq!(s["listen"], "127.0.0.1");
    assert_eq!(s["listen_port"], 10808);
    assert_eq!(s["users"], json!([{"username": "a", "password": "b"}]));
    // mihomo listeners listen on every address unless told otherwise
    assert_eq!(inbound(&j, "h-in")["listen"], "0.0.0.0");
    assert_eq!(
        inbound(&j, "m-in")["tls"],
        json!({"enabled": true, "certificate_path": "./c.pem", "key_path": "./k.pem"})
    );
    assert_eq!(inbound(&j, "r-in")["type"], "redirect");
    assert_eq!(inbound(&j, "t-in")["network"], "tcp");
    let ss = inbound(&j, "ss-in");
    assert_eq!(ss["method"], "2022-blake3-aes-128-gcm");
    assert_eq!(ss["password"], "AAAAAAAAAAAAAAAAAAAAAA==");
    let vm = inbound(&j, "vm-in");
    assert_eq!(vm["users"][0]["name"], "u1");
    assert_eq!(vm["users"][0]["alterId"], 0);
    assert_eq!(vm["transport"], json!({"type": "ws", "path": "/ws"}));
    let tun = inbound(&j, "tun-in2");
    assert_eq!(tun["type"], "tun");
    assert_eq!(tun["address"], json!(["198.19.0.1/30"]));
    assert_eq!(tun["stack"], "gvisor");
    let tn = inbound(&j, "tn-in");
    assert_eq!(tn["type"], "direct");
    assert_eq!(tn["network"], "udp");
    assert_eq!(tn["override_address"], "1.1.1.1");
    assert_eq!(tn["override_port"], 53);
    // listeners are inbounds: no default port is added next to them
    assert_eq!(j["inbounds"].as_array().unwrap().len(), 9);
    assert!(!d.items.iter().any(|x| x.message.contains("7890")), "{d:?}");
    assert!(
        !d.items.iter().any(|x| x.location == "general"),
        "listeners must not be reported as dropped: {d:?}"
    );
}

#[test]
fn listener_proxy_and_rule_route_before_everything_else() {
    let y = NODES.to_string()
        + r#"external-controller: 127.0.0.1:9090
listeners:
  - {name: via-hk, type: mixed, port: 10808, proxy: HK}
  - {name: via-sub, type: socks, port: 10809, rule: sub1}
  - {name: plain, type: http, port: 10810}
sub-rules:
  sub1:
    - DOMAIN-SUFFIX,google.com,Sel
    - DOMAIN,ads.example.com,REJECT
rules:
  - IN-NAME,plain,HK
  - MATCH,DIRECT
"#;
    let (j, d) = sb(&y);
    let rules = j["route"]["rules"].as_array().unwrap();
    let pos = |pred: &dyn Fn(&J) -> bool| rules.iter().position(pred).unwrap();
    let via_hk = pos(&|r| r["inbound"] == json!(["via-hk"]) && r["outbound"] == "HK");
    let sub_google = pos(&|r| {
        r["type"] == "logical"
            && r["rules"][0]["inbound"] == json!(["via-sub"])
            && r["rules"][1]["domain_suffix"] == json!(["google.com"])
            && r["outbound"] == "Sel"
    });
    let sub_reject = pos(&|r| {
        r["type"] == "logical"
            && r["rules"][1]["domain"] == json!(["ads.example.com"])
            && r["action"] == "reject"
    });
    // what the sub-rule does not match goes DIRECT, as in mihomo
    let sub_rest = pos(&|r| r["inbound"] == json!(["via-sub"]) && r["outbound"] == "DIRECT");
    let hijack = pos(&|r| r["action"] == "hijack-dns");
    let mode = pos(&|r| r.get("clash_mode").is_some());
    let in_name = pos(&|r| r["inbound"] == json!(["plain"]));
    assert!(via_hk < hijack && sub_google < sub_reject && sub_reject < sub_rest);
    assert!(sub_rest < hijack && hijack < mode && mode < in_name);
    assert!(
        !d.items.iter().any(|x| x.severity >= Severity::Warning),
        "{d:?}"
    );
}

#[test]
fn tunnels_become_direct_inbounds_with_a_fixed_destination() {
    let y = NODES.to_string()
        + r#"tunnels:
  - tcp/udp,127.0.0.1:6553,114.114.114.114:53,HK
  - {network: [tcp], address: "127.0.0.1:7777", target: "target.example.com:80"}
  - udp,nonsense,1.1.1.1:53
rules:
  - MATCH,Sel
"#;
    let (j, d) = sb(&y);
    let t1 = inbound(&j, "tunnel-1");
    assert_eq!(
        t1,
        &json!({"type": "direct", "tag": "tunnel-1", "listen": "127.0.0.1", "listen_port": 6553,
                "override_address": "114.114.114.114", "override_port": 53})
    );
    let t2 = inbound(&j, "tunnel-2");
    assert_eq!(t2["network"], "tcp");
    assert_eq!(t2["override_address"], "target.example.com");
    // a tunnel with a proxy is routed to it, ahead of DNS hijacking (a
    // tunnel to port 53 forwards DNS rather than answering it)
    let rules = j["route"]["rules"].as_array().unwrap();
    let bound = rules
        .iter()
        .position(|r| r["inbound"] == json!(["tunnel-1"]) && r["outbound"] == "HK")
        .expect("tunnel rule");
    let hijack = rules
        .iter()
        .position(|r| r["action"] == "hijack-dns")
        .unwrap();
    assert!(bound < hijack);
    assert!(!rules.iter().any(|r| r["inbound"] == json!(["tunnel-2"])));
    assert!(has(&d, "tunnels[2]", None, "tunnel dropped"), "{d:?}");
}

#[test]
fn unconvertible_listeners_are_reported_and_tags_stay_unique() {
    let y = NODES.to_string()
        + r#"mixed-port: 7890
listeners:
  - {name: v, type: vless, port: 1}
  - {name: mixed-in, type: mixed, port: 2, foo: bar}
  - {name: noport, type: socks}
  - {name: weak, type: shadowsocks, port: 3, cipher: rc4-md5, password: x}
  - {name: p, type: http, port: 4, proxy: Nope}
rules:
  - MATCH,Sel
"#;
    let (j, d) = sb(&y);
    assert!(has(
        &d,
        "listener \"v\"",
        Some("type"),
        "\"vless\" listeners are not converted"
    ));
    assert!(has(&d, "listener \"noport\"", None, "`port`"));
    assert!(has(&d, "listener \"weak\"", None, "no cipher \"rc4-md5\""));
    assert!(has(
        &d,
        "listener \"mixed-in\"",
        Some("foo"),
        "no `foo` setting"
    ));
    assert!(has(
        &d,
        "listener \"mixed-in\"",
        Some("name"),
        "renamed to \"mixed-in-2\""
    ));
    assert!(has(&d, "listener \"p\"", None, "\"Nope\" does not exist"));
    assert_eq!(inbound(&j, "mixed-in")["listen_port"], 7890);
    assert_eq!(inbound(&j, "mixed-in-2")["listen_port"], 2);
    assert_eq!(j["inbounds"].as_array().unwrap().len(), 3);
}

#[test]
fn default_inbound_is_added_only_when_nothing_listens() {
    let (j, d) = sb("trojan://pw@hk.example.com:443#HK");
    assert_eq!(inbound(&j, "mixed-in")["listen_port"], 7890);
    assert!(has(
        &d,
        "inbounds",
        None,
        "the input has no listening ports"
    ));

    // a listener alone is enough
    let (j, d) = sb(&(NODES.to_string()
        + "listeners:\n  - {name: only, type: mixed, port: 1080}\nrules:\n  - MATCH,Sel\n"));
    assert_eq!(j["inbounds"].as_array().unwrap().len(), 1);
    assert!(!d.items.iter().any(|x| x.location == "inbounds"), "{d:?}");

    // listeners that all fail still leave a working config, said truthfully
    let (j, d) = sb(&(NODES.to_string()
        + "listeners:\n  - {name: x, type: vless, port: 1}\nrules:\n  - MATCH,Sel\n"));
    assert_eq!(inbound(&j, "mixed-in")["listen_port"], 7890);
    assert!(has(
        &d,
        "inbounds",
        None,
        "none of the input's listening ports"
    ));
}

#[test]
fn authentication_applies_to_ports_and_listeners_without_their_own_users() {
    let y = NODES.to_string()
        + r#"socks-port: 1080
authentication: ["alice:pw1", "broken"]
listeners:
  - {name: inherit, type: http, port: 8080}
  - {name: own, type: mixed, port: 8081, users: [{username: bob, password: pw2}]}
  - {name: open, type: socks, port: 8082, users: []}
  - {name: ss, type: shadowsocks, port: 8083, cipher: aes-128-gcm, password: x}
rules:
  - MATCH,Sel
"#;
    let (j, d) = sb(&y);
    let alice = json!([{"username": "alice", "password": "pw1"}]);
    assert_eq!(inbound(&j, "socks-in")["users"], alice);
    assert_eq!(inbound(&j, "inherit")["users"], alice);
    assert_eq!(
        inbound(&j, "own")["users"],
        json!([{"username": "bob", "password": "pw2"}])
    );
    assert!(inbound(&j, "open").get("users").is_none());
    assert!(inbound(&j, "ss").get("users").is_none());
    assert!(has(&d, "general", Some("authentication"), "\"broken\""));
}

#[test]
fn in_type_matches_every_inbound_of_that_type() {
    let y = NODES.to_string()
        + r#"socks-port: 1080
listeners:
  - {name: s2, type: socks, port: 1081}
  - {name: t1, type: tunnel, port: 1082, target: "1.1.1.1:53"}
rules:
  - IN-TYPE,SOCKS5,HK
  - IN-TYPE,TUNNEL,DIRECT
  - MATCH,Sel
"#;
    let (j, _) = sb(&y);
    let rules = j["route"]["rules"].as_array().unwrap();
    assert!(
        rules
            .iter()
            .any(|r| r["inbound"] == json!(["socks-in", "s2"]) && r["outbound"] == "HK")
    );
    assert!(
        rules
            .iter()
            .any(|r| r["inbound"] == json!(["t1"]) && r["outbound"] == "DIRECT")
    );
}

#[test]
fn every_other_top_level_key_is_reported() {
    let y = NODES.to_string()
        + r#"unified-delay: true
tcp-concurrent: true
sniffer: {enable: true}
external-ui: ui
profile: {store-selected: true, tracing: true}
rules:
  - MATCH,Sel
"#;
    let (_, d) = sb(&y);
    for k in ["unified-delay", "tcp-concurrent", "sniffer"] {
        assert!(has(&d, "general", Some(k), "sing-box has no"), "{k}: {d:?}");
    }
    // a dashboard needs the Clash API
    assert!(has(
        &d,
        "general",
        Some("external-ui"),
        "external-controller"
    ));
    assert!(has(&d, "profile", Some("tracing"), "no `profile.tracing`"));
    assert!(!has(&d, "profile", Some("store-selected"), ""));
}

#[test]
fn clash_api_mode_is_lower_case_and_carries_the_dashboard() {
    for (mode, want) in [("Rule", "rule"), ("global", "global"), ("DIRECT", "direct")] {
        let y = NODES.to_string()
            + &format!(
                "mode: {mode}\nexternal-controller: 127.0.0.1:9090\nsecret: s\nexternal-ui: ui\nexternal-ui-url: https://example.com/ui.zip\nrules:\n  - MATCH,Sel\n"
            );
        let (j, d) = sb(&y);
        let api = &j["experimental"]["clash_api"];
        assert_eq!(api["default_mode"], want);
        assert_eq!(api["external_ui"], "ui");
        assert_eq!(
            api["external_ui_download_url"],
            "https://example.com/ui.zip"
        );
        assert!(!d.items.iter().any(|x| x.location == "general"), "{d:?}");
    }
}

#[test]
fn cache_file_keeps_selections_unless_store_selected_is_off() {
    // selectors are remembered across restarts, with or without the Clash API
    let (j, _) = sb(&(NODES.to_string() + "rules:\n  - MATCH,Sel\n"));
    assert_eq!(j["experimental"]["cache_file"], json!({"enabled": true}));
    let (j, _) = sb("trojan://pw@hk.example.com:443#HK");
    assert_eq!(j["experimental"]["cache_file"]["enabled"], true);

    let off = NODES.to_string() + "profile: {store-selected: false}\nrules:\n  - MATCH,Sel\n";
    let (j, _) = sb(&off);
    assert!(j.get("experimental").is_none(), "{j:#}");

    // fake-ip: stored unless profile.store-fake-ip is off
    let fakeip = "dns: {enable: true, enhanced-mode: fake-ip, nameserver: [223.5.5.5]}\n";
    let (j, _) = sb(&(NODES.to_string() + fakeip + "rules:\n  - MATCH,Sel\n"));
    assert_eq!(
        j["experimental"]["cache_file"],
        json!({"enabled": true, "store_fakeip": true})
    );
    let (j, _) = sb(&(NODES.to_string()
        + fakeip
        + "profile: {store-fake-ip: false}\nrules:\n  - MATCH,Sel\n"));
    assert_eq!(j["experimental"]["cache_file"], json!({"enabled": true}));

    // a config without selectors has nothing to remember
    let y = "proxies:\n  - {name: HK, type: trojan, server: h.example.com, port: 443, password: p}\nproxy-groups:\n  - {name: Auto, type: url-test, proxies: [HK]}\nrules:\n  - MATCH,Auto\n";
    let (j, _) = sb(y);
    assert!(j.get("experimental").is_none(), "{j:#}");
}

#[test]
fn a_tun_listener_bound_to_a_proxy_still_answers_its_dns_like_mihomo() {
    let (j, _) = sb(r#"proxies:
  - {name: A, type: trojan, server: a.example.com, port: 443, password: p}
listeners:
  - {name: t, type: tun, proxy: A, dns-hijack: ["any:53", "1.1.1.1:5353"], inet4-address: [198.19.0.1/30]}
  - {name: plain, type: tun, device: utun9, dns-hijack: ["any:53"], inet4-address: [198.20.0.1/30]}
rules:
  - MATCH,DIRECT
"#);
    let rules = j["route"]["rules"].as_array().unwrap();
    // mihomo answers a TUN's DNS before the listener's proxy sees it
    assert_eq!(
        rules[1],
        json!({"port": 53, "action": "hijack-dns", "inbound": ["t"]})
    );
    assert_eq!(
        rules[2],
        json!({"ip_cidr": ["1.1.1.1/32"], "port": 5353, "action": "hijack-dns", "inbound": ["t"]})
    );
    assert_eq!(rules[3], json!({"inbound": ["t"], "outbound": "A"}));
    // an unbound one keeps the shared rule
    assert_eq!(rules[4], json!({"protocol": "dns", "action": "hijack-dns"}));
}

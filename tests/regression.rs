//! Regression tests: the sample truth files and every bug fixed so far.

use serde_json::Value as J;
use submorph::{ConvertOptions, Severity, convert};

fn conv(input: &str, target: &str) -> submorph::Converted {
    convert(input, target, &ConvertOptions::default()).expect("conversion failed")
}

fn sb(input: &str) -> (J, submorph::Diagnostics) {
    let out = conv(input, "sing-box");
    (serde_json::from_str(&out.output).unwrap(), out.diagnostics)
}

fn outbound<'a>(j: &'a J, tag: &str) -> Option<&'a J> {
    j["outbounds"].as_array()?.iter().find(|o| o["tag"] == tag)
}

fn sample(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/bench/samples/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

#[test]
fn links_truth_every_link_parses_with_its_fields() {
    let truth: Vec<J> = serde_json::from_str(&sample("links.truth.json")).unwrap();
    let out = conv(&sample("links.txt"), "mihomo");
    for t in &truth {
        let name = t["name"].as_str().unwrap();
        assert!(out.output.contains(name), "missing node {name}");
        for key in ["server", "cipher", "password", "uuid"] {
            if let Some(v) = t.get(key).and_then(J::as_str) {
                assert!(out.output.contains(v), "{name}: {key} {v} not carried over");
            }
        }
    }
    assert_eq!(out.nodes_in, truth.len());
}

#[test]
fn base64_subscription_equals_plain_links() {
    let a = conv(&sample("links.txt"), "sing-box");
    let b = conv(&sample("links.b64"), "sing-box");
    assert_eq!(a.nodes_in, b.nodes_in);
}

#[test]
fn messy_truth_valid_kept_invalid_reported() {
    let truth: J = serde_json::from_str(&sample("messy.truth.json")).unwrap();
    let out = conv(&sample("messy.yaml"), "mihomo");
    for n in truth["valid"].as_array().unwrap() {
        let n = n.as_str().unwrap();
        let shown = n.replace('\t', "\\t");
        assert!(
            out.output.contains(n) || out.output.contains(&shown),
            "valid node {n:?} missing"
        );
    }
    for n in truth["invalid"].as_array().unwrap() {
        let n = n.as_str().unwrap();
        assert!(
            out.diagnostics.items.iter().any(|d| d.location.contains(n)),
            "invalid node {n:?} not reported"
        );
    }
    // the rule pointing at a group that does not exist is dropped and reported
    assert!(!out.output.contains("NoSuchGroup"));
}

#[test]
fn error_inputs_explain_themselves() {
    let kw: J = serde_json::from_str(&sample("errors.keywords.json")).unwrap();
    for (file, words) in kw.as_object().unwrap() {
        let text = sample(&format!("errors/{file}"));
        let msg = match convert(&text, "sing-box", &ConvertOptions::default()) {
            Err(e) => e.to_string(),
            Ok(o) => o
                .diagnostics
                .items
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n"),
        }
        .to_lowercase();
        assert!(
            words
                .as_array()
                .unwrap()
                .iter()
                .any(|w| msg.contains(w.as_str().unwrap())),
            "{file}: message {msg:?} has none of {words}"
        );
    }
}

#[test]
fn direct_outbound_named_proxy_is_kept() {
    let y = "proxies:\n  - {name: Home, type: direct}\n  - {name: A, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: p}\nproxy-groups:\n  - {name: P, type: select, proxies: [Home, A]}\nrules:\n  - MATCH,P\n";
    let m = conv(y, "mihomo");
    assert!(
        m.diagnostics
            .items
            .iter()
            .all(|d| d.severity != Severity::Error)
    );
    assert!(m.output.contains("type: direct"));
    assert!(!m.output.contains("server: \"\""));
    let (j, _) = sb(y);
    assert_eq!(outbound(&j, "Home").unwrap()["type"], "direct");
    assert!(outbound(&j, "Home").unwrap().get("server").is_none());
}

#[test]
fn network_only_on_outbounds_that_accept_it() {
    let y = "proxies:\n  - {name: A, type: anytls, server: 203.0.113.1, port: 443, password: p, udp: false}\n  - {name: B, type: trojan, server: 203.0.113.2, port: 443, password: p, udp: false}\n  - {name: C, type: http, server: 203.0.113.3, port: 80, udp: false}\n";
    let (j, d) = sb(y);
    assert!(outbound(&j, "A").unwrap().get("network").is_none());
    assert!(outbound(&j, "C").unwrap().get("network").is_none());
    assert_eq!(outbound(&j, "B").unwrap()["network"], "tcp");
    assert!(d.items.iter().any(|x| x.field.as_deref() == Some("udp")));
}

#[test]
fn hysteria2_with_only_server_ports() {
    let j = r#"{"outbounds":[{"type":"hysteria2","tag":"H","server":"203.0.113.9","server_ports":["20000:30000"],"password":"p","tls":{"enabled":true,"server_name":"example.com"}},{"type":"selector","tag":"S","outbounds":["H"]}],"route":{"final":"S"}}"#;
    let m = conv(j, "mihomo");
    assert!(m.output.contains("20000-30000"), "{}", m.output);
    assert!(m.output.contains("port: 20000"));
    let (o, _) = sb(j);
    assert_eq!(outbound(&o, "H").unwrap()["server_ports"][0], "20000:30000");
}

#[test]
fn mieru_without_transport_gets_tcp() {
    let y = "proxies:\n  - {name: M, type: mieru, server: 203.0.113.7, port: 443, username: u, password: p}\n";
    let m = conv(y, "mihomo");
    assert!(m.output.contains("transport: TCP"));
    assert!(
        m.diagnostics
            .items
            .iter()
            .any(|d| d.field.as_deref() == Some("transport"))
    );
}

#[test]
fn uuid_rules_match_the_kernels() {
    let long = "x".repeat(31);
    let y = format!(
        "proxies:\n  - {{name: ok-map, type: vless, server: 203.0.113.1, port: 443, uuid: short-id}}\n  - {{name: bad-long, type: vmess, server: 203.0.113.2, port: 443, uuid: {long}, alterId: 0, cipher: auto}}\n  - {{name: bad-tuic, type: tuic, server: 203.0.113.3, port: 443, uuid: not-a-uuid, password: p}}\n  - {{name: ok-tuic, type: tuic, server: 203.0.113.4, port: 443, uuid: 2b1d2e64-0c3e-4a8f-9a4e-6d8f1f0b7c11, password: p}}\n"
    );
    let m = conv(&y, "mihomo");
    assert!(m.output.contains("ok-map") && m.output.contains("ok-tuic"));
    assert!(!m.output.contains("bad-long") && !m.output.contains("bad-tuic"));
    let errs: Vec<_> = m
        .diagnostics
        .items
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert_eq!(errs.len(), 2);
}

#[test]
fn dangling_members_and_rules_are_removed() {
    let y = "proxies:\n  - {name: X, type: vless, server: 203.0.113.1, port: 443}\n  - {name: A, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: p}\nproxy-groups:\n  - {name: P, type: select, proxies: [X, A, Ghost]}\n  - {name: Q, type: select, proxies: [X]}\nrules:\n  - DOMAIN,a.example.com,Nobody\n  - MATCH,P\n";
    let m = conv(y, "mihomo");
    assert!(!m.output.contains("Ghost") && !m.output.contains("Nobody"));
    assert!(m.output.contains("name: Q"));
    for t in ["mihomo", "sing-box"] {
        let o = conv(y, t);
        assert!(
            o.diagnostics
                .items
                .iter()
                .any(|d| d.message.contains("Ghost"))
        );
    }
}

#[test]
fn srs_rule_sets_become_mrs_for_mihomo() {
    let m = conv(&sample("singbox.json"), "mihomo");
    assert!(!m.output.contains(".srs"), "{}", m.output);
    assert!(m.output.contains("format: mrs"));
    let j = r#"{"outbounds":[{"type":"direct","tag":"d"},{"type":"socks","tag":"S","server":"203.0.113.1","server_port":1080}],"route":{"rule_set":[{"type":"remote","tag":"mine","format":"binary","url":"https://example.com/private.srs"}],"rules":[{"rule_set":"mine","outbound":"S"}],"final":"S"}}"#;
    let m = conv(j, "mihomo");
    assert!(!m.output.contains("private.srs"));
    assert!(!m.output.contains("RULE-SET,mine"));
    assert!(
        m.diagnostics
            .items
            .iter()
            .any(|d| d.location.contains("mine"))
    );
}

#[test]
fn full_config_keeps_groups_and_rules() {
    let src = sample("full.yaml");
    let m = conv(&src, "mihomo");
    let groups_in = src.matches("type: select").count() + src.matches("type: url-test").count();
    let groups_out =
        m.output.matches("type: select").count() + m.output.matches("type: url-test").count();
    assert_eq!(groups_in, groups_out);
    let (j, _) = sb(&src);
    assert!(j["route"]["rules"].as_array().unwrap().len() >= 10);
    assert!(
        j["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s.get("address").is_none())
    );
}

#[test]
fn singbox_rules_are_compacted_in_order() {
    let y = "proxies:\n  - {name: A, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: p}\nrules:\n  - DOMAIN-SUFFIX,a.com,A\n  - DOMAIN-SUFFIX,b.com,A\n  - DOMAIN,c.com,A\n  - IP-CIDR,10.0.0.0/8,A,no-resolve\n  - DOMAIN-SUFFIX,d.com,DIRECT\n  - DOMAIN-SUFFIX,e.com,A\n  - PROCESS-NAME,x,A\n  - PROCESS-NAME,y,A\n  - MATCH,DIRECT\n";
    let (j, _) = sb(y);
    let rules: Vec<&J> = j["route"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r.get("outbound").is_some())
        .collect();
    assert_eq!(rules.len(), 4, "{rules:#?}");
    assert_eq!(
        rules[0]["domain_suffix"],
        serde_json::json!(["a.com", "b.com"])
    );
    assert_eq!(rules[0]["domain"], serde_json::json!(["c.com"]));
    assert_eq!(rules[0]["ip_cidr"], serde_json::json!(["10.0.0.0/8"]));
    assert_eq!(rules[1]["domain_suffix"], serde_json::json!(["d.com"]));
    assert_eq!(rules[2]["domain_suffix"], serde_json::json!(["e.com"]));
    assert_eq!(rules[3]["process_name"], serde_json::json!(["x", "y"]));
}

#[test]
fn singbox_rules_that_cannot_convert_are_reported() {
    let j = r#"{"outbounds":[{"type":"direct","tag":"D"},{"type":"shadowsocks","tag":"A","server":"203.0.113.1","server_port":8388,"method":"aes-256-gcm","password":"p"}],"route":{"rules":[
      {"action":"sniff"},
      {"clash_mode":"Direct","outbound":"D"},
      {"protocol":"stun","action":"reject"},
      {"domain":["x.com"],"outbound":"D"}]}}"#;
    let m = conv(j, "mihomo");
    let msgs: Vec<&str> = m
        .diagnostics
        .items
        .iter()
        .map(|d| d.message.as_str())
        .collect();
    assert!(msgs.iter().any(|s| s.contains("clash_mode")), "{msgs:?}");
    assert!(msgs.iter().any(|s| s.contains("stun")), "{msgs:?}");
    assert!(m.output.contains("DOMAIN,x.com"));
}

#[test]
fn legacy_singbox_dns_keeps_rules_detour_and_strategy() {
    let j = r#"{"dns":{"servers":[{"tag":"cn","address":"223.5.5.5","detour":"direct"},
      {"tag":"remote","address":"https://8.8.8.8/dns-query","detour":"Home"}],
      "rules":[{"geosite":"cn","server":"cn"}],"final":"remote","strategy":"ipv4_only"},
      "outbounds":[{"type":"direct","tag":"direct"},
      {"type":"shadowsocks","tag":"Home","server":"203.0.113.1","server_port":8388,"method":"aes-256-gcm","password":"p"}],
      "route":{"rules":[{"geoip":"cn","outbound":"direct"}]}}"#;
    let m = conv(j, "mihomo");
    assert!(m.output.contains("ipv6: false"), "{}", m.output);
    assert!(m.output.contains("https://8.8.8.8/dns-query#Home"));
    assert!(m.output.contains("geosite:cn"));
    let (s, _) = sb(j);
    let servers = s["dns"]["servers"].as_array().unwrap();
    assert!(servers.iter().any(|x| x["detour"] == "Home"));
    assert_eq!(s["dns"]["strategy"], "ipv4_only");
    assert!(!s["dns"]["rules"].as_array().unwrap().is_empty());
}

#[test]
fn singbox_hosts_drop_domain_aliases() {
    let y = "dns:\n  enable: true\n  nameserver: [223.5.5.5]\nhosts:\n  alias.example.com: origin.example.com\n  a.example.com: 192.0.2.1\nproxies:\n  - {name: A, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: p}\n";
    let (s, c) = sb(y);
    let txt = s.to_string();
    assert!(!txt.contains("origin.example.com"), "{txt}");
    assert!(txt.contains("192.0.2.1"));
    assert!(c.items.iter().any(|d| d.message.contains("alias")));
}

#[test]
fn panel_error_json_is_explained() {
    let e = submorph::convert(
        r#"{"ret":0,"msg":"\u8ba2\u9605\u94fe\u63a5\u65e0\u6548"}"#,
        "mihomo",
        &submorph::ConvertOptions::default(),
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("error message instead of a subscription"), "{e}");
    assert!(e.contains("订阅链接无效"), "{e}");
}

#[test]
fn singbox_log_level_maps_to_mihomo() {
    let j = r#"{"log":{"level":"warn"},"outbounds":[{"type":"shadowsocks","tag":"A","server":"203.0.113.1","server_port":8388,"method":"aes-256-gcm","password":"p"}]}"#;
    let m = conv(j, "mihomo");
    assert!(m.output.contains("log-level: warning"), "{}", m.output);
}

#[test]
fn stash_provider_without_type_gets_one() {
    let y = "proxy-providers:\n  sub:\n    url: https://example.com/sub\n    interval: 3600\nproxy-groups:\n  - {name: G, type: select, use: [sub]}\nrules:\n  - MATCH,G\n";
    let m = conv(y, "mihomo");
    assert!(m.output.contains("type: http"), "{}", m.output);
}

#[test]
fn mihomo_pass_rule_survives_reference_checks_and_round_trip() {
    let input =
        "proxies: [{name: A, type: http, server: a.example.com, port: 80, dialer-proxy: PASS-RULE}]
proxy-groups: [{name: G, type: select, proxies: [A, PASS, PASS-RULE]}]
rules: ['DOMAIN,a.example.com,PASS-RULE', 'MATCH,G']";
    let output = conv(input, "mihomo");
    for text in [input, &output.output] {
        let (cfg, report) = submorph::parse(text, &Default::default()).unwrap();
        assert!(report.items.is_empty(), "{:?}", report.items);
        assert_eq!(cfg.groups[0].members, ["A", "PASS", "PASS-RULE"]);
        assert_eq!(cfg.rules[0].target, "PASS-RULE");
        assert_eq!(cfg.proxies[0].dial.detour.as_deref(), Some("PASS-RULE"));
    }
    let bad = input.replace("PASS-RULE", "PASS-RULE-typo");
    let (cfg, report) = submorph::parse(&bad, &Default::default()).unwrap();
    assert!(report.has_errors());
    assert_eq!(cfg.groups[0].members, ["A", "PASS"]);
    assert_eq!(cfg.rules.len(), 1);
    assert!(cfg.proxies[0].dial.detour.is_none());
}

#[test]
fn pass_rule_is_removed_with_its_reason_where_the_client_lacks_it() {
    let input = "proxies:
  - {name: A, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: p}
  - {name: B, type: ss, server: 203.0.113.2, port: 8388, cipher: aes-256-gcm, password: p, dialer-proxy: PASS-RULE}
proxy-groups:
  - {name: G, type: select, proxies: [A, B, PASS-RULE]}
rules:
  - DOMAIN,a.example.com,PASS-RULE
  - MATCH,G
";
    for t in [
        "sing-box",
        "xray",
        "clash",
        "stash",
        "surge",
        "surfboard",
        "quantumultx",
        "loon",
        "shadowrocket",
        "egern",
    ] {
        let out = conv(input, t);
        assert!(!out.output.contains("PASS-RULE"), "{t}: {}", out.output);
        let items = &out.diagnostics.items;
        let why = |loc: &str| {
            items
                .iter()
                .any(|i| i.location.starts_with(loc) && i.message.contains("exists only in mihomo"))
        };
        assert!(why("group \"G\""), "{t}: {items:?}");
        assert!(why("proxy \"B\""), "{t}: {items:?}");
        assert!(why("rule #1 "), "{t}: {items:?}");
        assert!(
            !items
                .iter()
                .any(|i| i.message.contains("\"PASS-RULE\" does not exist")),
            "{t}: {items:?}"
        );
    }
}

#[test]
fn reject_variants_survive_every_target() {
    let y = "proxies:\n  - {name: A, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: p}\nproxy-groups:\n  - {name: G, type: select, proxies: [A, REJECT-TINYGIF]}\nrules:\n  - DOMAIN,a.example.com,REJECT-TINYGIF\n  - DOMAIN,b.example.com,REJECT-NO-DROP\n  - MATCH,G\n";
    for t in submorph::targets() {
        let c = conv(y, t.id());
        assert!(
            !c.diagnostics
                .items
                .iter()
                .any(|d| d.message.contains("does not exist")),
            "{}: {:?}",
            t.id(),
            c.diagnostics.items
        );
    }
    let m = conv(y, "mihomo");
    assert!(!m.output.contains("TINYGIF") && !m.output.contains("NO-DROP"));
}

#[test]
fn geosite_maps_to_blackmatrix7_on_ios_targets() {
    let y = "proxies:\n  - {name: A, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: p}\nrules:\n  - GEOSITE,openai,A\n  - GEOSITE,cn,DIRECT\n  - MATCH,A\n";
    for (t, dir) in [
        ("quantumultx", "QuantumultX"),
        ("shadowrocket", "Shadowrocket"),
        ("egern", "Surge"),
    ] {
        let c = conv(y, t);
        assert!(
            c.output.contains(&format!("rule/{dir}/OpenAI/OpenAI.list")),
            "{t}: {}",
            c.output
        );
        assert!(
            c.output.contains(&format!("rule/{dir}/China/China.list")),
            "{t}: {}",
            c.output
        );
    }
}

#[test]
fn surge_with_bypass_tun_is_not_loon() {
    let t = "[General]\nbypass-tun = 192.168.0.0/16\n\n[Proxy]\nA = ss, 203.0.113.1, 8388, encrypt-method=aes-256-gcm, password=fakepass\n\n[Proxy Group]\nP = select, A\n\n[Rule]\nFINAL,P\n";
    let m = conv(t, "mihomo");
    assert!(m.output.contains("cipher: aes-256-gcm"), "{}", m.output);
    assert!(m.output.contains("password: fakepass"), "{}", m.output);
}

#[test]
fn surge_keyed_ss_node_list_is_surge() {
    let t = "[Proxy]\nA = ss, 203.0.113.1, 8388, encrypt-method=aes-256-gcm, password=fakepass\n";
    let m = conv(t, "mihomo");
    assert!(m.output.contains("cipher: aes-256-gcm"), "{}", m.output);
}

#[test]
fn surge_direct_line_is_the_builtin_policy() {
    let t = "[Proxy]\nDIRECT = direct\nA = ss, 203.0.113.1, 8388, encrypt-method=aes-256-gcm, password=fakepass\n\n[Proxy Group]\nP = select, A, DIRECT\n\n[Rule]\nFINAL,P\n";
    let m = conv(t, "mihomo");
    assert!(!m.output.contains("name: DIRECT"), "{}", m.output);
    assert!(m.output.contains("DIRECT"));
}

#[test]
fn stash_hysteria_speeds_are_read() {
    let y = "proxies:\n  - {name: H, type: hysteria, server: 203.0.113.9, port: 443, auth-str: fakeauth, up-speed: 50, down-speed: 200, protocol: udp, sni: h.example.com}\n";
    let m = conv(y, "mihomo");
    assert!(!m.output.contains("up-speed"), "{}", m.output);
    assert!(
        m.output.contains("up: ") && m.output.contains("down: "),
        "{}",
        m.output
    );
}

#[test]
fn loon_vmess_ietf_chacha_is_normalised() {
    let t = "[Proxy]\nV = vmess, 203.0.113.2, 443, chacha20-ietf-poly1305, \"11111111-2222-3333-4444-555555555555\", transport=tcp\n";
    let m = conv(t, "mihomo");
    assert!(
        m.output.contains("cipher: chacha20-poly1305"),
        "{}",
        m.output
    );
}

#[test]
fn merged_sources_keep_their_own_chains_and_add_a_repeated_node_once() {
    let base = "\
proxies:
  - {name: Relay, type: trojan, server: base-relay.example.com, port: 443, password: p}
  - {name: HK, type: trojan, server: hk.example.com, port: 443, password: p}
proxy-groups:
  - {name: All, type: select, proxies: [Relay, HK]}
rules:
  - MATCH,All
";
    let later = "\
proxies:
  - {name: Relay, type: trojan, server: relay.example.com, port: 443, password: q}
  - {name: Exit, type: trojan, server: exit.example.com, port: 443, password: q, dialer-proxy: Relay}
  - {name: HK (copy), type: trojan, server: hk.example.com, port: 443, password: p}
";
    let out = submorph::convert_sources(
        &[base.as_bytes(), b"not a subscription", later.as_bytes()],
        "sing-box",
        &ConvertOptions::default(),
    )
    .unwrap();
    let j: J = serde_json::from_str(&out.output).unwrap();
    // the chain uses the later source's relay, renamed, not the base's
    assert_eq!(outbound(&j, "Exit").unwrap()["detour"], "Relay 2");
    assert!(outbound(&j, "HK (copy)").is_none());
    assert_eq!(
        outbound(&j, "All").unwrap()["outbounds"],
        serde_json::json!(["Relay", "HK", "Relay 2", "Exit"])
    );
    let d = &out.diagnostics;
    assert!(
        d.items
            .iter()
            .any(|x| x.location == "source #2" && x.severity == Severity::Error)
    );
    assert!(d.items.iter().any(|x| x.location == "proxy \"HK (copy)\""
        && x.severity == Severity::Info
        && x.message.starts_with("source #3: the same node as \"HK\"")));
}

/// A repeated name is renamed to a number no node is written with, so a
/// group or chain that lists the literal `"A 2"` keeps reaching that node.
#[test]
fn a_duplicate_rename_never_takes_a_name_another_node_has() {
    let yaml = "\
proxies:
  - {name: A, type: trojan, server: a1.example.com, port: 443, password: p}
  - {name: A, type: trojan, server: a2.example.com, port: 443, password: p}
  - {name: A 2, type: trojan, server: literal.example.com, port: 443, password: p}
  - {name: X, type: trojan, server: x.example.com, port: 443, password: p, dialer-proxy: A 2}
proxy-groups:
  - {name: Pick, type: select, proxies: [A 2]}
rules:
  - MATCH,Pick
";
    let links = "trojan://p@a1.example.com:443#A\ntrojan://p@a2.example.com:443#A\ntrojan://p@literal.example.com:443#A%202\n";
    for input in [yaml, links] {
        let (j, d) = sb(input);
        assert_eq!(outbound(&j, "A").unwrap()["server"], "a1.example.com");
        assert_eq!(
            outbound(&j, "A 2").unwrap()["server"],
            "literal.example.com"
        );
        assert_eq!(outbound(&j, "A 3").unwrap()["server"], "a2.example.com");
        assert!(
            d.items.iter().any(|x| x.location == "proxy \"A\""
                && x.message == "duplicate name, renamed to \"A 3\"")
        );
    }
    let (j, _) = sb(yaml);
    assert_eq!(
        outbound(&j, "Pick").unwrap()["outbounds"],
        serde_json::json!(["A 2"])
    );
    assert_eq!(outbound(&j, "X").unwrap()["detour"], "A 2");
}

/// References to a node skipped as invalid say so, instead of suggesting
/// the name never existed.
#[test]
fn references_to_a_skipped_node_say_why_it_is_gone() {
    let yaml = "\
proxies:
  - {name: Bad, type: tuic, server: t.example.com, port: 443, uuid: not-a-uuid, password: p}
  - {name: Good, type: trojan, server: g.example.com, port: 443, password: p}
proxy-groups:
  - {name: All, type: select, proxies: [Bad, Good, Missing]}
rules:
  - MATCH,All
";
    let (_, d) = sb(yaml);
    let removed = |m: &str| {
        d.items
            .iter()
            .any(|x| x.location == "group \"All\"" && x.message == m)
    };
    assert!(removed(
        "member \"Bad\" removed: the node was skipped above because no client accepts its credentials"
    ));
    // a name that was never there keeps the general message
    assert!(removed(
        "member \"Missing\" removed: no proxy or group has that name (it may have been skipped above)"
    ));
}

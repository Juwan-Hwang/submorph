//! Proxy providers for clients that cannot read them: nodes written into the
//! config from caller-supplied content or `inline` payloads, with mihomo's
//! filters and overrides, and a clear report when they cannot be.

use serde_json::{Value as J, json};
use submorph::{ConvertOptions, Diagnostics, Kind, Severity, convert};

/// Every target that reads no proxy provider at all.
const NO_PROVIDERS: [&str; 7] = [
    "sing-box",
    "xray",
    "surge",
    "surfboard",
    "shadowrocket",
    "v2ray",
    "uri",
];

const BODY: &str = "\
proxies:
  - {name: HK 01, type: trojan, server: hk1.example.com, port: 443, password: pw, sni: hk1.example.com}
  - {name: HK 02, type: trojan, server: hk2.example.com, port: 443, password: pw}
  - {name: JP 01, type: trojan, server: jp1.example.com, port: 443, password: pw}
  - {name: HK SS, type: ss, server: hk3.example.com, port: 8388, cipher: aes-128-gcm, password: pw}
  - {name: Info expire 2030, type: trojan, server: x.example.com, port: 443, password: pw}
";

const CONFIG: &str = r#"proxies:
  - {name: Home, type: trojan, server: home.example.com, port: 443, password: pw}
proxy-providers:
  sub:
    type: http
    url: https://example.com/sub
    interval: 3600
    exclude-filter: "expire"
    override:
      skip-cert-verify: true
      additional-prefix: "Sub "
proxy-groups:
  - {name: Proxy, type: select, proxies: [Auto, Home, DIRECT], use: [sub]}
  - {name: Auto, type: url-test, use: [sub], filter: "HK", exclude-type: Shadowsocks}
  - {name: Mine, type: select, include-all-proxies: true}
  - {name: All, type: select, include-all: true, filter: "JP|Home"}
rules:
  - MATCH,Proxy
"#;

fn with_body(body: &str) -> ConvertOptions {
    let mut opts = ConvertOptions::default();
    opts.proxy_provider_contents = vec![("sub".into(), body.as_bytes().to_vec())];
    opts
}

fn sb(input: &str, opts: &ConvertOptions) -> (J, Diagnostics) {
    let out = convert(input, "sing-box", opts).unwrap();
    (serde_json::from_str(&out.output).unwrap(), out.diagnostics)
}

fn members(j: &J, tag: &str) -> Vec<String> {
    let g = j["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == tag)
        .unwrap_or_else(|| panic!("no outbound {tag}"));
    serde_json::from_value(g["outbounds"].clone()).unwrap()
}

fn has(d: &Diagnostics, loc: &str, text: &str) -> bool {
    d.items
        .iter()
        .any(|x| x.location == loc && x.message.contains(text))
}

#[test]
fn fetched_nodes_are_written_in_with_mihomo_filters_and_overrides() {
    let (j, d) = sb(CONFIG, &with_body(BODY));
    // provider filters see the provider's names; the override renames after
    assert_eq!(
        members(&j, "Proxy"),
        [
            "Auto",
            "Home",
            "DIRECT",
            "Sub HK 01",
            "Sub HK 02",
            "Sub JP 01",
            "Sub HK SS"
        ]
    );
    // group filters see the final names; exclude-type takes adapter names
    assert_eq!(members(&j, "Auto"), ["Sub HK 01", "Sub HK 02"]);
    // include-all-proxies is the config's own nodes only ...
    assert_eq!(members(&j, "Mine"), ["Home"]);
    // ... include-all takes provider nodes too, through the group filter
    assert_eq!(members(&j, "All"), ["Home", "Sub JP 01"]);
    let hk1 = j["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "Sub HK 01")
        .unwrap();
    assert_eq!(hk1["tls"]["insecure"], true);
    assert!(has(
        &d,
        "proxy-provider \"sub\"",
        "its 4 node(s) as of this conversion"
    ));
    assert!(
        !d.items.iter().any(|x| x.severity >= Severity::Warning),
        "{:#?}",
        d.items
    );
}

#[test]
fn every_target_without_providers_gets_the_nodes() {
    let opts = with_body(BODY);
    for t in NO_PROVIDERS {
        let out = convert(CONFIG, t, &opts).unwrap();
        let text = if t == "v2ray" {
            use base64::Engine;
            String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(out.output.trim())
                    .unwrap(),
            )
            .unwrap()
        } else {
            out.output.clone()
        };
        assert!(text.contains("hk2.example.com"), "{t}:\n{text}");
        assert!(
            !text.contains("x.example.com"),
            "{t}: exclude-filter ignored"
        );
        assert!(
            !out.diagnostics
                .items
                .iter()
                .any(|x| x.location == "proxy-provider \"sub\"" && x.severity >= Severity::Warning),
            "{t}: {:#?}",
            out.diagnostics.items
        );
    }
}

#[test]
fn clients_that_read_providers_keep_them() {
    // mihomo reads every kind; Stash and Clash read http; the content is not used
    for t in ["mihomo", "stash", "clash", "loon", "quantumultx", "egern"] {
        let out = convert(CONFIG, t, &with_body(BODY)).unwrap();
        assert!(!out.output.contains("hk2.example.com"), "{t}");
        assert!(out.output.contains("https://example.com/sub"), "{t}");
    }
}

#[test]
fn inline_providers_need_no_download() {
    let y = r#"proxy-providers:
  local:
    type: inline
    payload:
      - {name: A, type: trojan, server: a.example.com, port: 443, password: pw}
      - {name: B, type: trojan, server: b.example.com, port: 443, password: pw}
proxy-groups:
  - {name: G, type: select, use: [local]}
rules:
  - MATCH,G
"#;
    let (j, _) = sb(y, &ConvertOptions::default());
    assert_eq!(members(&j, "G"), ["A", "B"]);
    // mihomo keeps it as written
    let m = convert(y, "mihomo", &ConvertOptions::default()).unwrap();
    assert!(m.output.contains("proxy-providers:"));
    // Clash Premium has no inline providers: the nodes are listed instead
    let c = convert(y, "clash", &ConvertOptions::default()).unwrap();
    assert!(c.output.contains("a.example.com") && !c.output.contains("payload"));
    assert!(
        !c.diagnostics
            .items
            .iter()
            .any(|x| x.severity == Severity::Error),
        "{:#?}",
        c.diagnostics.items
    );
}

#[test]
fn a_bare_provider_list_fills_the_default_group() {
    let y = "proxy-providers:\n  sub: {type: http, url: 'https://example.com/sub'}\n";
    let (j, _) = sb(y, &with_body(BODY));
    let all = members(&j, "PROXY");
    assert_eq!(all.len(), 6, "{all:?}");
    assert!(all.contains(&"HK 01".to_string()) && all.contains(&"DIRECT".to_string()));
}

#[test]
fn names_that_collide_with_the_config_are_renamed() {
    let y = "proxies:\n  - {name: Home, type: trojan, server: home.example.com, port: 443, password: pw}\nproxy-providers:\n  sub: {type: http, url: 'https://example.com/sub'}\nproxy-groups:\n  - {name: G, type: select, proxies: [Home], use: [sub]}\nrules:\n  - MATCH,G\n";
    let body = "trojan://pw@other.example.com:443#Home";
    let (j, d) = sb(y, &with_body(body));
    assert_eq!(members(&j, "G"), ["Home", "Home 2"]);
    assert!(
        d.items
            .iter()
            .any(|x| x.kind == Kind::Renamed && x.message.contains("\"Home 2\""))
    );
}

#[test]
fn unreadable_content_is_reported_and_the_provider_stays_unresolved() {
    let (j, d) = sb(CONFIG, &with_body("<html>blocked</html>"));
    assert!(has(
        &d,
        "proxy-provider \"sub\"",
        "its content could not be read"
    ));
    assert!(has(
        &d,
        "proxy-provider \"sub\"",
        "sing-box cannot read proxy providers"
    ));
    assert_eq!(members(&j, "Proxy"), ["Auto", "Home", "DIRECT"]);
}

#[test]
fn groups_left_with_only_direct_are_reported() {
    let y = r#"proxy-providers:
  sub: {type: http, url: "https://example.com/sub"}
proxy-groups:
  - {name: Only, type: select, use: [sub]}
  - {name: WithDirect, type: select, proxies: [DIRECT], use: [sub]}
  - {name: WithPassRule, type: select, proxies: [PASS-RULE], use: [sub]}
  - {name: Mixed, type: select, proxies: [Only], use: [sub]}
rules:
  - MATCH,WithDirect
"#;
    for t in ["sing-box", "xray", "surge", "surfboard", "shadowrocket"] {
        let out = convert(y, t, &ConvertOptions::default()).unwrap();
        let d = &out.diagnostics;
        for g in ["Only", "WithDirect", "WithPassRule"] {
            let x = d
                .items
                .iter()
                .find(|x| x.location == format!("group {g:?}") && x.message.contains("only DIRECT"))
                .unwrap_or_else(|| panic!("{t}: no DIRECT-only report for {g}: {:#?}", d.items));
            assert_eq!((x.severity, x.kind), (Severity::Warning, Kind::Unsupported));
            assert!(x.message.contains("submorph serve"));
        }
        // a group that still reaches another group is not left with only DIRECT
        assert!(
            !has(d, "group \"Mixed\"", "only DIRECT"),
            "{t}: {:#?}",
            d.items
        );
    }
    // a client that reads the provider has nothing to report
    let m = convert(y, "mihomo", &ConvertOptions::default()).unwrap();
    assert!(
        !m.diagnostics
            .items
            .iter()
            .any(|x| x.message.contains("only DIRECT"))
    );
    // nor once the nodes are written in
    let (j, d) = sb(y, &with_body(BODY));
    assert!(!d.items.iter().any(|x| x.message.contains("only DIRECT")));
    assert_eq!(members(&j, "WithDirect")[0], "DIRECT");
    assert_eq!(members(&j, "WithDirect").len(), 6);
    assert_eq!(json!(members(&j, "Only").len()), json!(5));
}

#[test]
fn web_and_wasm_get_the_same_reports() {
    // the JSON API (used by the web UI and its WebAssembly build) never
    // downloads; it reports the provider and the group left with only DIRECT
    let y = "proxy-providers:\n  sub: {type: http, url: 'https://example.com/sub'}\nproxy-groups:\n  - {name: G, type: select, use: [sub]}\nrules:\n  - MATCH,G\n";
    let r: J =
        serde_json::from_str(&submorph::api::convert_json(y, "sing-box", "{}", &|| 0.0)).unwrap();
    let diags = r["result"]["diagnostics"].as_array().unwrap();
    assert!(diags.iter().any(|x| x["location"] == "group \"G\""
        && x["message"].as_str().unwrap().contains("only DIRECT")));
    assert!(
        diags
            .iter()
            .any(|x| x["location"] == "proxy-provider \"sub\"")
    );
}

#[test]
fn a_rename_never_takes_the_name_a_later_provider_node_has() {
    let y = r#"proxies:
  - {name: Home, type: trojan, server: home.example.com, port: 443, password: pw}
proxy-providers:
  one:
    type: inline
    payload:
      - {name: Home, type: trojan, server: one.example.com, port: 443, password: pw}
  two:
    type: inline
    payload:
      - {name: Home 2, type: trojan, server: two.example.com, port: 443, password: pw}
proxy-groups:
  - {name: One, type: select, use: [one]}
  - {name: Two, type: select, use: [two]}
rules:
  - MATCH,One
"#;
    let (j, _) = sb(y, &ConvertOptions::default());
    assert_eq!(members(&j, "One"), ["Home 3"]);
    assert_eq!(members(&j, "Two"), ["Home 2"]);
}

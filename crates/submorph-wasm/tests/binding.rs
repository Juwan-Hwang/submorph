//! The JSON the web UI receives must match the library and CLI exactly.

use serde_json::Value;
use submorph_wasm::{UI_ORDER, convert_json, matrix_json, options_json, targets_json};

const SAMPLES: [&str; 6] = [
    "full.yaml",
    "full.json",
    "messy.yaml",
    "singbox.json",
    "links.txt",
    "links.b64",
];

fn sample(name: &str) -> String {
    let p = format!("{}/../../bench/samples/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn call(input: &str, target: &str, opts: &str) -> Value {
    serde_json::from_str(&convert_json(input, target, opts, &|| 0.0)).unwrap()
}

#[test]
fn output_equals_library_for_every_target_and_sample() {
    for s in SAMPLES {
        let input = sample(s);
        for t in UI_ORDER {
            let r = call(&input, t, "{}");
            assert_eq!(r["ok"], true, "{s} -> {t}: {r}");
            let lib = submorph::convert(&input, t, &submorph::ConvertOptions::default()).unwrap();
            assert_eq!(
                r["result"]["output"].as_str().unwrap(),
                lib.output,
                "{s} -> {t}"
            );
            assert_eq!(
                r["result"]["diagnostics"].as_array().unwrap().len(),
                lib.diagnostics.len(),
                "{s} -> {t}"
            );
            assert_eq!(r["result"]["nodes"].as_array().unwrap().len(), lib.nodes_in);
            let ext = submorph::target_by_id(t).unwrap().extension();
            assert_eq!(r["result"]["fileExt"], ext);
        }
    }
}

#[test]
fn source_formats() {
    let cases = [
        ("full.yaml", "clash"),
        ("full.json", "clash"),
        ("singbox.json", "sing-box"),
        ("links.txt", "uri"),
        ("links.b64", "base64"),
    ];
    for (s, want) in cases {
        assert_eq!(
            call(&sample(s), "mihomo", "")["result"]["sourceFormat"],
            want,
            "{s}"
        );
    }
}

#[test]
fn every_dropped_node_has_an_error_naming_it_and_kept_nodes_are_in_the_output() {
    for s in SAMPLES {
        let input = sample(s);
        for t in UI_ORDER {
            let r = &call(&input, t, "{}")["result"];
            let out = r["output"].as_str().unwrap();
            let diags = r["diagnostics"].as_array().unwrap();
            for n in r["nodes"].as_array().unwrap() {
                let name = n["name"].as_str().unwrap();
                if n["keptByTarget"] == false {
                    assert!(
                        diags
                            .iter()
                            .any(|d| d["level"] == "error" && d["node"] == name),
                        "{s} -> {t}: {name} dropped without an error"
                    );
                } else if !matches!(t, "v2ray" | "uri") && !name.contains('\t') {
                    assert!(
                        out.contains(name),
                        "{s} -> {t}: kept {name} missing from output"
                    );
                }
            }
        }
    }
}

#[test]
fn matrix_agrees_with_single_conversions() {
    for s in SAMPLES {
        let input = sample(s);
        let m: Value = serde_json::from_str(&matrix_json(&input, "{}")).unwrap();
        let m = &m["result"];
        let targets: Vec<&str> = m["targets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .collect();
        assert_eq!(targets, UI_ORDER);
        for (ti, t) in targets.iter().enumerate() {
            let r = &call(&input, t, "{}")["result"];
            let nodes = r["nodes"].as_array().unwrap();
            let kept = nodes.iter().filter(|n| n["keptByTarget"] == true).count();
            assert_eq!(m["totals"][ti], kept, "{s} -> {t}");
            for (row, n) in m["rows"].as_array().unwrap().iter().zip(nodes) {
                assert_eq!(row["name"], n["name"]);
                assert_eq!(
                    row["cells"][ti].is_null(),
                    n["keptByTarget"] == true,
                    "{s} -> {t}"
                );
            }
        }
    }
}

#[test]
fn options_are_applied() {
    let links = "trojan://pw@example.com:443?sni=example.com#A";
    let with = call(links, "mihomo", "{}")["result"]["output"]
        .as_str()
        .unwrap()
        .to_string();
    let without = call(links, "mihomo", r#"{"add_defaults":false}"#)["result"]["output"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(with.contains("MATCH,"));
    assert!(!without.contains("MATCH,"));
    // strict fails when something is dropped
    let s = call(&sample("full.yaml"), "clash", r#"{"strict":true}"#);
    assert_eq!(s["ok"], false);
    assert_eq!(s["code"], "strict");
    assert_eq!(
        call(&sample("full.yaml"), "mihomo", r#"{"strict":true}"#)["ok"],
        true
    );
    // wrong option types are rejected, unknown keys ignored
    assert_eq!(
        call(links, "mihomo", r#"{"strict":"yes"}"#)["code"],
        "internal"
    );
    assert_eq!(call(links, "mihomo", r#"{"other":1}"#)["ok"], true);
    // the sing-box release decides which node types sing-box output keeps
    let snell = "proxies:\n  - {name: S, type: snell, server: s.example.com, port: 443, psk: a-long-enough-psk, version: 6}\n";
    let kept =
        |opts: &str| call(snell, "sing-box", opts)["result"]["nodes"][0]["keptByTarget"].clone();
    assert_eq!(kept("{}"), false);
    assert_eq!(kept(r#"{"sing_box_version":"1.13"}"#), false);
    assert_eq!(kept(r#"{"sing_box_version":"1.14"}"#), true);
    let bad = call(snell, "sing-box", r#"{"sing_box_version":"1.9"}"#);
    assert_eq!(bad["code"], "internal");
    assert!(
        bad["message"]
            .as_str()
            .unwrap()
            .starts_with("options.sing_box_version: sing-box 1.9 is not supported")
    );
    // and the mihomo release which proxy types mihomo output keeps
    let naive = "proxies:\n  - {name: N, type: naive, server: n.example.com, port: 443, username: u, password: p}\n";
    let kept =
        |opts: &str| call(naive, "mihomo", opts)["result"]["nodes"][0]["keptByTarget"].clone();
    assert_eq!(kept("{}"), false);
    assert_eq!(kept(r#"{"mihomo_version":"1.19.35"}"#), false);
    assert_eq!(kept(r#"{"mihomo_version":"1.19.36"}"#), true);
    let bad = call(naive, "mihomo", r#"{"mihomo_version":"1.19.20"}"#);
    assert_eq!(bad["code"], "internal");
    assert!(
        bad["message"]
            .as_str()
            .unwrap()
            .starts_with("options.mihomo_version: mihomo 1.19.20 is not supported")
    );
    let bad = call(naive, "xray", r#"{"xray_version":"26.10.31"}"#);
    assert!(
        bad["message"]
            .as_str()
            .unwrap()
            .starts_with("options.xray_version: Xray 26.10.31 is not supported")
    );
}

#[test]
fn provider_contents_are_inlined() {
    let y = "proxies:\n  - {name: A, type: trojan, server: example.com, port: 443, password: pw}\nrule-providers:\n  ads: {type: http, behavior: domain, url: 'https://example.com/ads.yaml', path: ./ads.yaml}\nrules:\n  - RULE-SET,ads,REJECT\n  - MATCH,A\n";
    let r = call(
        y,
        "sing-box",
        r#"{"providers":{"ads":"payload:\n  - '+.ads.example.com'\n"}}"#,
    );
    assert!(
        r["result"]["output"]
            .as_str()
            .unwrap()
            .contains("ads.example.com"),
        "{r}"
    );
}

#[test]
fn proxy_provider_contents_are_written_in() {
    let y = "proxy-providers:\n  sub: {type: http, url: 'https://example.com/sub', path: ./sub.yaml}\nproxy-groups:\n  - {name: P, type: select, use: [sub]}\nrules:\n  - MATCH,P\n";
    let body = "trojan://pw@hk.example.com:443#HK";
    let opts = serde_json::json!({ "proxy_providers": { "sub": body } }).to_string();
    let r = call(y, "sing-box", &opts);
    let out = r["result"]["output"].as_str().unwrap();
    assert!(out.contains("hk.example.com"), "{r}");
    let bad = call(y, "sing-box", r#"{"proxy_providers":{"sub":1}}"#);
    assert_eq!(bad["code"], "internal");
}

#[test]
fn error_codes() {
    assert_eq!(call("   ", "mihomo", "")["code"], "empty");
    assert_eq!(call("x", "nope", "")["code"], "unknown-target");
    assert_eq!(call("hello world", "mihomo", "")["code"], "parse");
    assert_eq!(call("<html></html>", "mihomo", "")["code"], "parse");
    // aliases resolve like the CLI
    assert_eq!(
        call(&sample("links.txt"), " QX ", "")["result"]["fileExt"],
        "conf"
    );
}

#[test]
fn diagnostics_have_ui_fields() {
    let r = call(&sample("full.yaml"), "clash", "");
    let d = r["result"]["diagnostics"].as_array().unwrap();
    assert!(!d.is_empty());
    for x in d {
        assert!(matches!(
            x["level"].as_str(),
            Some("info" | "warning" | "error")
        ));
        assert!(matches!(
            x["kind"].as_str(),
            Some(
                "repaired"
                    | "invalid"
                    | "unsupported"
                    | "approximated"
                    | "field-dropped"
                    | "renamed"
            )
        ));
        assert!(x["message"].is_string());
    }
}

#[test]
fn targets_and_options_lists() {
    let t: Value = serde_json::from_str(&targets_json()).unwrap();
    assert_eq!(t.as_array().unwrap().len(), 13);
    assert_eq!(t[1]["id"], "sing-box");
    assert_eq!(t[1]["fileExt"], "json");
    assert_eq!(t[2]["id"], "xray");
    assert_eq!(t[2]["fileExt"], "json");
    let o: Value = serde_json::from_str(&options_json()).unwrap();
    let keys: Vec<&str> = o
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["key"].as_str().unwrap())
        .collect();
    assert_eq!(
        keys,
        [
            "add_defaults",
            "strict",
            "sing_box_version",
            "mihomo_version",
            "xray_version",
            "providers"
        ]
    );
    let v = &o[2];
    assert_eq!(v["type"], "enum");
    assert_eq!(v["default"], "1.12");
    assert_eq!(v["choices"], serde_json::json!(["1.12", "1.13", "1.14"]));
    assert_eq!(v["targets"], serde_json::json!(["sing-box"]));
    let v = &o[3];
    assert_eq!(v["default"], "1.19.34");
    assert_eq!(v["choices"], serde_json::json!(["1.19.34", "1.19.36"]));
    assert_eq!(v["targets"], serde_json::json!(["mihomo"]));
    let v = &o[4];
    assert_eq!(v["default"], "26.11.9");
    assert_eq!(v["choices"], serde_json::json!(["26.11.9", "26.12.22"]));
    assert_eq!(v["targets"], serde_json::json!(["xray"]));
}

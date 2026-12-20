//! The `clash` target (original Clash / Clash Premium): every sample
//! protocol, groups, rules, providers, DNS, the splits Clash needs, and every
//! diagnostic the target can emit.

use std::collections::HashSet;

use submorph::value::Value;
use submorph::{ConvertOptions, Diagnostic, Kind, Severity, convert, parse};

const TARGET: &str = "clash";

fn sample(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/bench/samples/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

struct Out {
    text: String,
    doc: Value,
    diags: Vec<Diagnostic>,
}

fn run(input: &str) -> Out {
    let c = convert(input, TARGET, &ConvertOptions::default()).expect("conversion failed");
    let (doc, _) = submorph::yaml::parse(&c.output, Default::default())
        .unwrap_or_else(|e| panic!("output is not YAML: {e:?}\n{}", c.output));
    Out {
        text: c.output,
        doc,
        diags: c.diagnostics.items,
    }
}

impl Out {
    fn list(&self, key: &str) -> Vec<&Value> {
        self.doc
            .get(key)
            .and_then(Value::as_seq)
            .map(|v| v.iter().collect())
            .unwrap_or_default()
    }
    fn named(&self, key: &str, name: &str) -> Option<&Value> {
        self.list(key)
            .into_iter()
            .find(|p| p.get("name").and_then(Value::as_text) == Some(name))
    }
    fn proxy(&self, name: &str) -> &Value {
        self.named("proxies", name)
            .unwrap_or_else(|| panic!("proxy {name:?} missing\n{}", self.text))
    }
    fn has_proxy(&self, name: &str) -> bool {
        self.named("proxies", name).is_some()
    }
    fn group(&self, name: &str) -> &Value {
        self.named("proxy-groups", name)
            .unwrap_or_else(|| panic!("group {name:?} missing\n{}", self.text))
    }
    fn has_group(&self, name: &str) -> bool {
        self.named("proxy-groups", name).is_some()
    }
    fn rules(&self) -> Vec<String> {
        self.doc
            .get("rules")
            .map(Value::as_str_list)
            .unwrap_or_default()
    }
    fn section(&self, key: &str) -> &Value {
        self.doc
            .get(key)
            .unwrap_or_else(|| panic!("section {key:?} missing\n{}", self.text))
    }
    fn dns(&self) -> &Value {
        self.section("dns")
    }
    fn provider(&self, key: &str, name: &str) -> Option<&Value> {
        self.doc.get(key).and_then(|m| m.get(name))
    }
    /// Finds a diagnostic by location, field and a piece of its message.
    fn diag(&self, loc: &str, field: Option<&str>, msg: &str) -> &Diagnostic {
        self.diags
            .iter()
            .find(|d| d.location == loc && d.field.as_deref() == field && d.message.contains(msg))
            .unwrap_or_else(|| {
                panic!(
                    "no diagnostic {loc} {field:?} containing {msg:?}; got:\n{}",
                    self.diags
                        .iter()
                        .map(|d| d.to_string())
                        .collect::<Vec<_>>()
                        .join("\n")
                )
            })
    }
    fn expect(&self, sev: Severity, kind: Kind, loc: &str, field: Option<&str>, msg: &str) {
        let d = self.diag(loc, field, msg);
        assert_eq!((d.severity, d.kind), (sev, kind), "{d}");
    }
}

fn s<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_text)
}

fn p(name: &str) -> String {
    format!("proxy {name:?}")
}

fn g(name: &str) -> String {
    format!("group {name:?}")
}

use Kind::{Approximated, FieldDropped, Repaired, Unsupported};
use Severity::{Error, Info, Warning};

/// The policy a rule line sends to (last field, ignoring options).
fn rule_target(r: &str) -> String {
    let parts: Vec<&str> = r.split(',').collect();
    let mut i = parts.len() - 1;
    while i > 0 && matches!(parts[i], "no-resolve" | "src") {
        i -= 1;
    }
    parts[i].to_string()
}

/// What makes a Clash config load: every group member, rule policy,
/// dialer-proxy and RULE-SET resolves.
fn assert_references_resolve(o: &Out) {
    let mut names: HashSet<String> = HashSet::new();
    for k in ["proxies", "proxy-groups"] {
        for v in o.list(k) {
            assert!(
                names.insert(s(v, "name").unwrap().to_string()),
                "duplicate name"
            );
        }
    }
    let builtins = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "REJECT-NO-DROP",
        "REJECT-TINYGIF",
    ];
    let ok = |n: &str| names.contains(n) || builtins.contains(&n);
    for grp in o.list("proxy-groups") {
        let members = grp
            .get("proxies")
            .map(Value::as_str_list)
            .unwrap_or_default();
        let dynamic = grp.get("use").is_some() || grp.get("include-all").is_some();
        assert!(!members.is_empty() || dynamic, "empty group {grp:?}");
        for m in members {
            assert!(ok(&m), "group member {m:?} does not resolve\n{}", o.text);
        }
    }
    for px in o.list("proxies") {
        if let Some(d) = s(px, "dialer-proxy") {
            assert!(ok(d), "dialer-proxy {d:?} does not resolve");
        }
    }
    let providers: HashSet<String> = o
        .doc
        .get("rule-providers")
        .and_then(Value::as_map)
        .map(|m| m.iter().map(|(k, _)| k.clone()).collect())
        .unwrap_or_default();
    for r in o.rules() {
        assert!(ok(&rule_target(&r)), "rule {r:?} has no policy\n{}", o.text);
        if let Some(rest) = r.strip_prefix("RULE-SET,") {
            let n = rest.split(',').next().unwrap();
            assert!(providers.contains(n), "rule {r:?} names a missing rule set");
        }
    }
}

/// No node, group or rule provider disappears without an error naming it.
fn assert_nothing_silently_lost(input: &str, o: &Out) {
    let (cfg, _) = parse(input, &Default::default()).unwrap();
    let lost = |loc: String| {
        o.diags
            .iter()
            .any(|d| d.location == loc && d.severity == Error)
    };
    for px in &cfg.proxies {
        assert!(
            o.has_proxy(&px.name) || o.has_group(&px.name) || lost(p(&px.name)),
            "node {:?} vanished without an error",
            px.name
        );
    }
    for grp in &cfg.groups {
        assert!(
            o.has_group(&grp.name) || lost(g(&grp.name)),
            "group {:?} vanished without an error",
            grp.name
        );
    }
    for rp in &cfg.rule_providers {
        assert!(
            o.provider("rule-providers", &rp.name).is_some()
                || lost(format!("rule-provider {:?}", rp.name)),
            "rule provider {:?} vanished without an error",
            rp.name
        );
    }
    // a provider the client cannot read may instead have its nodes written in
    let inlined = |name: &str| {
        o.diags.iter().any(|d| {
            d.location == format!("proxy-provider {name:?}")
                && d.message.contains("written into the config")
        })
    };
    for (name, _) in &cfg.proxy_providers {
        assert!(
            o.provider("proxy-providers", name).is_some()
                || lost(format!("proxy-provider {name:?}"))
                || inlined(name),
            "proxy provider {name:?} vanished without an error"
        );
    }
}

// ------------------------------------------------------------ samples

const SAMPLES: [&str; 6] = [
    "full.yaml",
    "full.json",
    "messy.yaml",
    "singbox.json",
    "links.txt",
    "links.b64",
];

#[test]
fn every_sample_loads_and_loses_nothing_silently() {
    for f in SAMPLES {
        let input = sample(f);
        let o = run(&input);
        assert!(!o.list("proxies").is_empty(), "{f}: no proxies");
        assert!(!o.rules().is_empty(), "{f}: no rules");
        assert_references_resolve(&o);
        assert_nothing_silently_lost(&input, &o);
        // test groups need url and interval in Clash
        for grp in o.list("proxy-groups") {
            if matches!(
                s(grp, "type"),
                Some("url-test" | "fallback" | "load-balance")
            ) {
                assert!(
                    grp.get("url").is_some() && grp.get("interval").is_some(),
                    "{f}: {grp:?}"
                );
            }
            for k in [
                "include-all",
                "include-all-proxies",
                "include-all-providers",
                "exclude-filter",
                "exclude-type",
                "hidden",
                "icon",
            ] {
                assert!(grp.get(k).is_none(), "{f}: Clash has no {k}");
            }
        }
        for r in o.rules() {
            for bad in [
                "GEOSITE,",
                "AND,",
                "OR,",
                "NOT,",
                "DOMAIN-REGEX,",
                "SUB-RULE,",
            ] {
                assert!(!r.starts_with(bad), "{f}: {r}");
            }
        }
    }
}

/// Our own Clash output read back and converted again changes nothing and
/// reports nothing beyond notes.
#[test]
fn output_is_a_fixed_point() {
    for f in SAMPLES {
        let first = run(&sample(f));
        let second = run(&first.text);
        assert_eq!(first.text, second.text, "{f}");
        let loud: Vec<_> = second.diags.iter().filter(|d| d.severity != Info).collect();
        assert!(loud.is_empty(), "{f}: {loud:#?}");
    }
}

#[test]
fn full_yaml_protocols() {
    let o = run(&sample("full.yaml"));
    for (name, ty) in [
        ("SS obfs JP", "ss"),
        ("SS v2ray-plugin", "ss"),
        ("VMess WS TLS", "vmess"),
        ("VMess gRPC", "vmess"),
        ("VMess H2", "vmess"),
        ("VMess HTTP obfs", "vmess"),
        ("Trojan gRPC", "trojan"),
        ("SOCKS5", "socks5"),
        ("HTTP TLS", "http"),
        ("WireGuard", "wireguard"),
    ] {
        assert_eq!(s(o.proxy(name), "type"), Some(ty), "{name}");
    }
    let alt = "use the mihomo, Stash or sing-box target";
    for (name, why) in [
        (
            "SS-2022 HK",
            "Shadowsocks cipher \"2022-blake3-aes-128-gcm\"",
        ),
        ("VLESS Reality Vision", "Clash has no vless proxy"),
        ("VLESS WS", "Clash has no vless proxy"),
        ("Hysteria2 hop", "Clash has no hysteria2 proxy"),
        ("TUIC v5", "Clash has no tuic proxy"),
        ("AnyTLS", "Clash has no anytls proxy"),
        ("SSH", "Clash has no ssh proxy"),
    ] {
        assert!(!o.has_proxy(name));
        o.expect(Error, Unsupported, &p(name), None, why);
        assert!(o.diag(&p(name), None, why).message.contains(alt));
    }
    assert_eq!(o.list("proxies").len(), 10);
    let ws = o.proxy("VMess WS TLS");
    assert_eq!(s(ws.get("ws-opts").unwrap(), "path"), Some("/vmws?ed=2048"));
    assert_eq!(s(ws, "servername"), Some("vm.example.com"));
    assert_eq!(s(o.proxy("Trojan gRPC"), "sni"), Some("tj.example.com"));
    assert_eq!(
        s(
            o.proxy("SS v2ray-plugin").get("plugin-opts").unwrap(),
            "mode"
        ),
        Some("websocket")
    );
}

#[test]
fn full_yaml_groups_rules_providers_dns() {
    let o = run(&sample("full.yaml"));
    // groups kept by name and order; dropped members reported
    let names: Vec<&str> = o
        .list("proxy-groups")
        .iter()
        .map(|x| s(x, "name").unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "节点选择",
            "自动选择",
            "故障转移",
            "负载均衡",
            "香港",
            "漏网之鱼"
        ]
    );
    assert_eq!(
        o.group("自动选择").get("proxies").unwrap().as_str_list(),
        ["VMess WS TLS"]
    );
    o.expect(
        Warning,
        FieldDropped,
        &g("自动选择"),
        Some("proxies"),
        "member \"Hysteria2 hop\" does not exist or was dropped",
    );
    assert_eq!(
        o.group("故障转移").get("proxies").unwrap().as_str_list(),
        ["DIRECT"]
    );
    o.expect(
        Warning,
        Approximated,
        &g("故障转移"),
        None,
        "no usable members left; DIRECT added",
    );
    assert_eq!(
        s(o.group("负载均衡"), "strategy"),
        Some("consistent-hashing")
    );

    // include-all with a filter: expanded now; it matched only a dropped node
    let hk = o.group("香港");
    assert_eq!(hk.get("proxies").unwrap().as_str_list(), ["DIRECT"]);
    assert!(hk.get("filter").is_none());
    o.expect(
        Info,
        Approximated,
        &g("香港"),
        Some("include-all"),
        "the 0 matching nodes were listed",
    );
    o.expect(
        Warning,
        Approximated,
        &g("香港"),
        Some("include-all"),
        "matched no nodes at conversion time and there are no providers; DIRECT added",
    );

    // rule providers: MRS without a known YAML build is dropped with its rule
    assert!(o.provider("rule-providers", "ads").is_none());
    o.expect(
        Error,
        Unsupported,
        "rule-provider \"ads\"",
        None,
        "cannot read MRS rule sets and no YAML or text build",
    );
    o.expect(
        Error,
        Unsupported,
        "rule #1 (RULE-SET,ads,REJECT)",
        None,
        "its rule set \"ads\" does not exist or was dropped",
    );
    let tg = o.provider("rule-providers", "telegram-ip").unwrap();
    assert_eq!(s(tg, "type"), Some("http"));
    assert_eq!(s(tg, "path"), Some("./ruleset/telegram.yaml"));

    // GEOSITE -> RULE-SET with the same list from meta-rules-dat
    let rules = o.rules();
    assert!(rules.contains(&"RULE-SET,geosite-openai,自动选择".to_string()));
    assert!(rules.contains(&"RULE-SET,geosite-cn,DIRECT".to_string()));
    let gs = o.provider("rule-providers", "geosite-cn").unwrap();
    assert_eq!(s(gs, "behavior"), Some("domain"));
    assert_eq!(s(gs, "format"), Some("yaml"));
    assert_eq!(
        s(gs, "url"),
        Some("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.yaml")
    );
    assert_eq!(s(gs, "path"), Some("./ruleset/geosite-cn.yaml"));
    o.expect(
        Warning,
        Approximated,
        "rule #14 (GEOSITE,cn,DIRECT)",
        None,
        "Clash has no GEOSITE; uses rule provider \"geosite-cn\"",
    );
    o.expect(
        Error,
        Unsupported,
        "rule #5 (DOMAIN-REGEX,^ads\\d+\\.example\\.net$,REJECT)",
        None,
        "no DOMAIN-REGEX",
    );
    o.expect(
        Error,
        Unsupported,
        "rule #9 (AND,((DOMAIN-SUFFIX,example.org),(NETWORK,UDP)),REJECT)",
        None,
        "no AND/NOT logical rules",
    );
    assert_eq!(rules.len(), 13);
    assert_eq!(rules.last().unwrap(), "MATCH,漏网之鱼");

    // TUN: Premium has no mixed stack
    let tun = o.section("tun");
    assert_eq!(s(tun, "stack"), Some("system"));
    o.expect(
        Warning,
        Approximated,
        "tun",
        Some("stack"),
        "no mixed stack; system used",
    );

    // DNS
    let dns = o.dns();
    assert_eq!(dns.get("enable").and_then(Value::as_bool), Some(true));
    assert_eq!(s(dns, "enhanced-mode"), Some("fake-ip"));
    assert!(dns.get("proxy-server-nameserver").is_none());
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("proxy-server-nameserver"),
        "resolves proxy servers with `nameserver`",
    );
    let pol = dns.get("nameserver-policy").unwrap();
    assert!(pol.get("geosite:cn").is_none());
    assert_eq!(
        pol.get("+.internal.example").and_then(Value::as_text),
        Some("10.0.0.53")
    );
    o.expect(
        Warning,
        Unsupported,
        "dns nameserver-policy \"geosite:cn\"",
        None,
        "matches domains only",
    );

    o.expect(
        Info,
        Approximated,
        "general",
        None,
        "needs the Clash Premium core (rule-providers/RULE-SET, tun, wireguard)",
    );
}

#[test]
fn full_json_renders_like_full_yaml() {
    assert_eq!(
        run(&sample("full.json")).text,
        run(&sample("full.yaml")).text
    );
}

#[test]
fn messy_sample() {
    let o = run(&sample("messy.yaml"));
    for n in [
        "M1 port as string",
        "M2 upper-case type",
        "M3 unknown field",
        "M6 duplicate",
        "M6 duplicate 2",
        "M7 password number",
        "M8 ws-path legacy",
        "M10 tab\tin name",
    ] {
        assert!(o.has_proxy(n), "{n:?} missing");
    }
    o.expect(
        Error,
        Unsupported,
        &p("M5 unknown type"),
        None,
        "Clash has no mieru proxy",
    );
    o.expect(
        Error,
        Unsupported,
        &p("M9 bad uuid"),
        None,
        "Clash has no vless proxy",
    );
    o.expect(
        Warning,
        FieldDropped,
        &p("M3 unknown field"),
        Some("some-new-field"),
        "Clash has no `some-new-field` option for trojan",
    );
    assert!(o.proxy("M3 unknown field").get("some-new-field").is_none());
    // mode `Rule` is accepted case-insensitively
    assert!(o.doc.get("mode").is_some());
}

#[test]
fn singbox_sample() {
    let o = run(&sample("singbox.json"));
    for n in [
        "SB SS",
        "SB SS obfs",
        "SB VMess WS",
        "SB Trojan WS",
        "SB SOCKS",
        "SB WireGuard",
    ] {
        assert!(o.has_proxy(n), "{n}");
    }
    for n in [
        "SB VLESS Reality",
        "SB VLESS gRPC",
        "SB Hysteria2",
        "SB TUIC",
        "SB AnyTLS",
    ] {
        assert!(!o.has_proxy(n), "{n}");
    }
    o.expect(
        Warning,
        FieldDropped,
        &p("SB VMess WS"),
        Some("client-fingerprint"),
        "no uTLS client fingerprint",
    );
    // .srs -> .mrs -> the YAML build Clash can read, with a cache path
    let cn = o.provider("rule-providers", "geosite-cn").unwrap();
    assert!(s(cn, "url").unwrap().ends_with("geosite/cn.yaml"));
    assert_eq!(s(cn, "format"), Some("yaml"));
    assert_eq!(s(cn, "path"), Some("./ruleset/geosite-cn.yaml"));
    let loc = "rule-provider \"geosite-cn\"";
    o.expect(
        Info,
        Approximated,
        loc,
        Some("format"),
        "used the YAML build of the same list",
    );
    o.expect(Info, Repaired, loc, Some("path"), "needs a cache path");
    o.expect(
        Warning,
        Unsupported,
        "dns nameserver-policy \"rule-set:geosite-cn\"",
        None,
        "matches domains only",
    );
}

#[test]
fn share_links() {
    let o = run(&sample("links.txt"));
    assert_eq!(o.text, run(&sample("links.b64")).text);
    for n in [
        "SS AEAD",
        "SS legacy",
        "SSR 节点",
        "VMess WS",
        "VMess gRPC",
        "VMess H2",
        "Trojan TCP",
        "SOCKS5",
        "HTTPS proxy",
        "WireGuard",
    ] {
        assert!(o.has_proxy(n), "{n} missing\n{}", o.text);
    }
    let ssr = o.proxy("SSR 节点");
    assert_eq!(s(ssr, "cipher"), Some("aes-256-cfb"));
    assert_eq!(s(ssr, "obfs"), Some("tls1.2_ticket_auth"));
    for n in [
        "SS 2022",
        "VLESS Reality",
        "VLESS HTTPUpgrade",
        "Hysteria",
        "HY2 short",
        "TUIC v5",
        "AnyTLS",
    ] {
        assert!(!o.has_proxy(n));
        assert!(
            o.diags
                .iter()
                .any(|d| d.location == p(n) && d.severity == Error),
            "{n}"
        );
    }
    let vm = o.proxy("VMess WS");
    assert!(vm.get("alpn").is_none() && vm.get("client-fingerprint").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("VMess WS"),
        Some("alpn"),
        "ALPN on Trojan only",
    );
}

// ------------------------------------------------------------ proxies

const PROXIES: &str = r#"
proxies:
  - {name: ss-ok, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p}
  - {name: ss-chacha20, type: ss, server: a.example.com, port: 1, cipher: chacha20, password: p}
  - {name: ss-v2-quic, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p, plugin: v2ray-plugin, plugin-opts: {mode: quic}}
  - {name: ss-stls, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p, plugin: shadow-tls, plugin-opts: {host: x.com, password: q, version: 3}}
  - {name: ss-restls, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p, plugin: restls, plugin-opts: {host: x.com, password: q, version-hint: tls13}}
  - {name: ss-uot, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p, udp-over-tcp: true, udp-over-tcp-version: 2}
  - {name: ssr-ok, type: ssr, server: a.example.com, port: 1, cipher: aes-256-cfb, password: p, obfs: plain, protocol: origin}
  - {name: ssr-gcm, type: ssr, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p, obfs: plain, protocol: origin}
  - {name: ssr-badobfs, type: ssr, server: a.example.com, port: 1, cipher: aes-256-cfb, password: p, obfs: weird, protocol: origin}
  - {name: ssr-badproto, type: ssr, server: a.example.com, port: 1, cipher: aes-256-cfb, password: p, obfs: plain, protocol: weird}
  - {name: vm-zero, type: vmess, server: a.example.com, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: zero, global-padding: true, authenticated-length: true, packet-encoding: xudp}
  - {name: vm-badcipher, type: vmess, server: a.example.com, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: aes-256-cfb}
  - {name: vm-tls, type: vmess, server: a.example.com, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, tls: true, ech-opts: {enable: true}, fingerprint: abcdef, alpn: [h2], certificate: c.pem, private-key: k.pem, client-fingerprint: chrome}
  - {name: vm-hu, type: vmess, server: a.example.com, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, network: ws, ws-opts: {path: /, v2ray-http-upgrade: true}}
  - {name: tj-reality, type: trojan, server: a.example.com, port: 1, password: p, reality-opts: {public-key: k, short-id: "01"}}
  - {name: tj-alpn, type: trojan, server: a.example.com, port: 1, password: p, alpn: [h2], tfo: true, mptcp: true, ip-version: ipv4, routing-mark: 3, interface-name: eth0}
  - {name: tj-ws, type: trojan, server: a.example.com, port: 1, password: p, network: ws, ws-opts: {path: /t}}
  - {name: tj-h2, type: trojan, server: a.example.com, port: 1, password: p, network: h2, h2-opts: {host: [a]}}
  - {name: http-h, type: http, server: a.example.com, port: 1, headers: {X: y}}
  - {name: socks-sni, type: socks5, server: a.example.com, port: 1, tls: true, sni: s.example.com}
  - {name: snell3, type: snell, server: a.example.com, port: 1, psk: p, version: 3, obfs-opts: {mode: http}}
  - {name: snell4, type: snell, server: a.example.com, port: 1, psk: p, version: 4}
  - {name: juicity1, type: juicity, server: a.example.com, port: 1, uuid: u, password: p}
  - {name: direct-if, type: direct, interface-name: en0, routing-mark: 5}
  - {name: chained, type: trojan, server: a.example.com, port: 1, password: p, dialer-proxy: tj-alpn}
  - {name: extra, type: trojan, server: a.example.com, port: 1, password: p, benchmark-url: "http://cp.example.com", smux: {enabled: true}}
proxy-groups:
  - {name: sel, type: select, proxies: [direct-if, ss-ok, chained]}
rules:
  - MATCH,sel
"#;

#[test]
fn proxies_capabilities_and_diagnostics() {
    let o = run(PROXIES);
    assert_references_resolve(&o);
    assert_nothing_silently_lost(PROXIES, &o);
    for (name, why) in [
        ("ss-chacha20", "Shadowsocks cipher \"chacha20\""),
        ("ss-v2-quic", "v2ray-plugin supports websocket mode only"),
        ("ss-stls", "Clash has no shadow-tls plugin"),
        ("ss-restls", "Clash has no Shadowsocks plugin \"restls\""),
        ("ssr-gcm", "ShadowsocksR cipher \"aes-128-gcm\""),
        ("ssr-badobfs", "ShadowsocksR obfs \"weird\""),
        ("ssr-badproto", "ShadowsocksR protocol \"weird\""),
        ("vm-badcipher", "VMess cipher \"aes-256-cfb\""),
        (
            "vm-hu",
            "Clash cannot carry vmess over the httpupgrade transport",
        ),
        ("tj-reality", "Clash has no Reality"),
        ("tj-h2", "Clash cannot carry trojan over the h2 transport"),
        (
            "snell4",
            "Snell v1 to v3, not v4; use the Stash or mihomo target",
        ),
        ("juicity1", "Clash has no proxy type \"juicity\""),
    ] {
        assert!(!o.has_proxy(name), "{name}");
        o.expect(Error, Unsupported, &p(name), None, why);
    }
    for n in ["ss-ok", "ssr-ok", "tj-ws", "snell3"] {
        assert!(o.has_proxy(n), "{n}");
    }

    let uot = o.proxy("ss-uot");
    assert!(uot.get("udp-over-tcp").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("ss-uot"),
        Some("udp-over-tcp"),
        "no UDP over TCP",
    );
    o.expect(
        Info,
        FieldDropped,
        &p("ss-uot"),
        Some("udp-over-tcp-version"),
        "no UDP over TCP",
    );

    let vz = o.proxy("vm-zero");
    assert_eq!(s(vz, "cipher"), Some("none"));
    for k in ["global-padding", "authenticated-length", "packet-encoding"] {
        assert!(vz.get(k).is_none(), "{k}");
        o.expect(
            Warning,
            FieldDropped,
            &p("vm-zero"),
            Some(k),
            "Clash has no VMess",
        );
    }
    o.expect(
        Warning,
        Approximated,
        &p("vm-zero"),
        Some("cipher"),
        "`none` used",
    );

    // TLS extras Clash lacks on VMess
    let vt = o.proxy("vm-tls");
    for k in [
        "fingerprint",
        "ech-opts",
        "certificate",
        "private-key",
        "alpn",
        "client-fingerprint",
    ] {
        assert!(vt.get(k).is_none(), "{k}");
    }
    let loc = p("vm-tls");
    o.expect(
        Warning,
        FieldDropped,
        &loc,
        Some("fingerprint"),
        "cannot pin a certificate fingerprint",
    );
    o.expect(
        Warning,
        FieldDropped,
        &loc,
        Some("ech-opts"),
        "Clash has no ECH for vmess",
    );
    o.expect(
        Warning,
        FieldDropped,
        &loc,
        Some("certificate"),
        "no TLS client certificates",
    );
    o.expect(
        Warning,
        FieldDropped,
        &loc,
        Some("alpn"),
        "ALPN on Trojan only, not vmess",
    );
    o.expect(
        Warning,
        FieldDropped,
        &loc,
        Some("client-fingerprint"),
        "no uTLS client fingerprint",
    );

    // Trojan keeps ALPN, routing mark and interface; drops tfo/mptcp/ip-version
    let ta = o.proxy("tj-alpn");
    assert_eq!(ta.get("alpn").unwrap().as_str_list(), ["h2"]);
    assert_eq!(ta.get("routing-mark").and_then(Value::as_u64), Some(3));
    assert_eq!(s(ta, "interface-name"), Some("eth0"));
    o.expect(
        Info,
        FieldDropped,
        &p("tj-alpn"),
        Some("tfo"),
        "TCP Fast Open",
    );
    o.expect(Info, FieldDropped, &p("tj-alpn"), Some("mptcp"), "MPTCP");
    o.expect(
        Warning,
        FieldDropped,
        &p("tj-alpn"),
        Some("ip-version"),
        "per-proxy IP version",
    );

    assert!(o.proxy("http-h").get("headers").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("http-h"),
        Some("headers"),
        "cannot send custom headers",
    );
    assert!(o.proxy("socks-sni").get("sni").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("socks-sni"),
        Some("sni"),
        "no SNI setting",
    );

    // a direct proxy becomes a select group holding DIRECT with its interface
    assert!(!o.has_proxy("direct-if"));
    let dg = o.group("direct-if");
    assert_eq!(s(dg, "type"), Some("select"));
    assert_eq!(dg.get("proxies").unwrap().as_str_list(), ["DIRECT"]);
    assert_eq!(s(dg, "interface-name"), Some("en0"));
    assert_eq!(dg.get("routing-mark").and_then(Value::as_u64), Some(5));
    o.expect(
        Info,
        Approximated,
        &p("direct-if"),
        None,
        "written as a select group holding DIRECT",
    );
    assert_eq!(
        o.group("sel").get("proxies").unwrap().as_str_list(),
        ["direct-if", "ss-ok", "chained"]
    );
    assert_eq!(s(o.list("proxy-groups")[0], "name"), Some("direct-if"));

    // no dialer-proxy in Clash
    assert!(o.proxy("chained").get("dialer-proxy").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("chained"),
        Some("dialer-proxy"),
        "put both in a relay group instead",
    );

    let ex = o.proxy("extra");
    assert!(ex.get("benchmark-url").is_none() && ex.get("smux").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("extra"),
        Some("benchmark-url"),
        "Clash has no `benchmark-url` option for trojan",
    );
}

// ------------------------------------------------------------ general, groups, providers, rules, dns

const MISC: &str = r#"
mixed-port: 7890
find-process-mode: strict
mode: script
log-level: verbose
geodata-mode: true
profile: {store-selected: true}
script:
  engine: starlark
  code: "def main(ctx, md): return 'DIRECT'"
  shortcuts:
    quic: network == 'udp' and dst_port == 443
  foo: bar
hosts:
  multi.example: [1.1.1.1, 2.2.2.2]
  one.example: 3.3.3.3
tun:
  enable: true
  stack: lwip
  strict-route: true
  mtu: 9000
  device: utun9
  inet4-address: [172.19.0.1/30]
  auto-redir: true
  endpoint-independent-nat: true
sub-rules:
  sr1: ["DOMAIN,x.com,DIRECT"]
proxies:
  - {name: n1, type: trojan, server: a.example.com, port: 1, password: p}
  - {name: HK n2, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p}
  - {name: HK n3, type: trojan, server: a.example.com, port: 1, password: p}
  - {name: vless-only, type: vless, server: a.example.com, port: 1, uuid: 11111111-2222-3333-4444-555555555555, tls: true}
proxy-providers:
  prov1: {type: http, url: "https://example.com/p.yaml", interval: 3600, health-check: {enable: true, url: "https://www.gstatic.com/generate_204", interval: 300, expected-status: 204}, override: {udp: true}, header: {User-Agent: [x]}}
  prov3: {type: inline, payload: [{name: x, type: ss, server: a, port: 1, cipher: aes-128-gcm, password: p}]}
proxy-groups:
  - {name: lb, type: load-balance, strategy: sticky-sessions, proxies: [n1], timeout: 5000}
  - {name: smart1, type: smart, proxies: [n1]}
  - {name: rel, type: relay, proxies: [n1, vless-only]}
  - {name: rel-ok, type: relay, proxies: [n1, HK n3]}
  - {name: ut, type: url-test, proxies: [n1, REJECT-DROP, PASS, COMPATIBLE]}
  - {name: hk, type: select, include-all-proxies: true, filter: "HK", exclude-filter: "n3", exclude-type: "Shadowsocks", hidden: true, icon: "https://x.example.com/i.png", disable-udp: true, expected-status: 204}
  - {name: hkp, type: select, include-all: true, filter: "HK", exclude-filter: "n3"}
  - {name: allp, type: select, include-all-providers: true, use: [prov3]}
  - {name: emptyx, type: select, include-all-proxies: true, filter: "^zzz"}
  - {name: excl-all, type: select, proxies: [HK n3], exclude-filter: "n3"}
  - {name: gone, type: select, proxies: [vless-only]}
rule-providers:
  inl: {type: inline, behavior: domain, payload: [a.com]}
  mrs-meta: {type: http, behavior: domain, format: mrs, url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/google.mrs"}
  mrs-cls: {type: http, behavior: classical, format: mrs, url: "https://example.com/c.mrs"}
  weirdb: {type: http, behavior: weird, url: "https://example.com/w.yaml"}
  txt: {type: http, behavior: classical, format: text, url: "https://example.com/c.txt", proxy: n1, size-limit: 10}
  ipc: {type: http, behavior: ipcidr, url: "https://example.com/i.yaml", headers: {a: [b]}}
  geosite-cn: {type: http, behavior: domain, url: "https://example.com/cn.yaml", path: ./cn.yaml}
rules:
  - SCRIPT,quic,REJECT-DROP
  - SCRIPT,nosuch,DIRECT
  - RULE-SET,inl,DIRECT
  - RULE-SET,mrs-meta,lb
  - RULE-SET,txt,n1
  - DST-PORT,80/443,n1
  - SRC-PORT,1000-2000,n1
  - SRC-IP-CIDR,10.0.0.0/8,DIRECT
  - OR,((DOMAIN,a.com),(GEOSITE,google),(DST-PORT,8080/8443)),n1
  - NOT,((DOMAIN,b.com)),DIRECT
  - DOMAIN-WILDCARD,*.c.com,DIRECT
  - PROCESS-NAME-REGEX,.*chrome.*,n1
  - IN-PORT,7890,DIRECT
  - NETWORK,UDP,n1
  - SUB-RULE,(NETWORK,tcp),sr1
  - DOMAIN,d.com,PASS
  - DOMAIN,e.com,gone
  - GEOIP,CN,DIRECT,src
  - IP-ASN,13335,DIRECT
  - IP-CIDR,10.1.0.0/16,DIRECT,src
  - IPSET,lan,DIRECT
  - GEOSITE,cn,DIRECT
  - GEOSITE,CN,n1
  - RULE-SET,weirdb,DIRECT
  - IP-CIDR,1.1.1.1/32,rel
  - USER-AGENT,curl*,n1
  - MATCH,ut
dns:
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: redir-host
  respect-rules: true
  prefer-h3: true
  use-system-hosts: false
  fake-ip-range6: fdfe::/64
  fake-ip-filter-mode: whitelist
  fake-ip-filter: ['geosite:cn', 'rule-set:inl', '+.lan']
  default-nameserver: [system, dns.google, "https://1.1.1.1/dns-query", "https://dns.google/dns-query", "8.8.8.8"]
  nameserver: ["https://1.1.1.1/dns-query#h3=true", "tls://8.8.8.8#n1", "tls://8.8.4.4#en0", "quic://dns.adguard.com", "system", "dhcp://en0", "https://doh.pub/dns-query#ecs=1.1.1.1/24"]
  fallback: ["sdns://abc", "tcp://1.0.0.1"]
  proxy-server-nameserver: [1.1.1.1]
  direct-nameserver: [223.5.5.5]
  nameserver-policy:
    "+.a.com": ["1.1.1.1", "8.8.8.8"]
    "rule-set:inl": "1.1.1.1"
    "geosite:cn,private": "223.5.5.5"
    "b.com": "sdns://x"
  fallback-filter: {geoip: true, geoip-code: CN, geosite: [gfw], ipcidr: [240.0.0.0/4]}
  search-domains: [lan]
  cache-algorithm: arc
"#;

#[test]
fn general_settings_tun_hosts() {
    let o = run(MISC);
    assert!(o.doc.get("find-process-mode").is_none());
    o.expect(
        Info,
        FieldDropped,
        "general",
        Some("find-process-mode"),
        "always look the process up",
    );
    assert_eq!(o.doc.get("mode").and_then(Value::as_text), Some("script"));
    assert!(o.doc.get("log-level").is_none());
    o.expect(
        Info,
        FieldDropped,
        "general",
        Some("log-level"),
        "unknown log level",
    );
    assert!(o.doc.get("geodata-mode").is_none());
    o.expect(
        Warning,
        FieldDropped,
        "general",
        Some("geodata-mode"),
        "mihomo-only",
    );
    assert!(o.doc.get("profile").is_some(), "Clash has `profile`");
    assert_eq!(o.doc.get("mixed-port").and_then(Value::as_u64), Some(7890));

    let script = o.section("script");
    assert!(script.get("shortcuts").is_some() && script.get("code").is_some());
    assert!(script.get("foo").is_none());
    o.expect(
        Warning,
        FieldDropped,
        "script",
        Some("foo"),
        "not a Clash Premium script setting",
    );

    let tun = o.section("tun");
    assert!(tun.get("stack").is_none());
    o.expect(
        Warning,
        FieldDropped,
        "tun",
        Some("stack"),
        "no \"lwip\" stack",
    );
    for k in [
        "strict-route",
        "mtu",
        "device",
        "inet4-address",
        "endpoint-independent-nat",
    ] {
        assert!(tun.get(k).is_none(), "{k}");
        o.expect(
            Warning,
            FieldDropped,
            "tun",
            Some(k),
            "not a Clash Premium TUN setting",
        );
    }
    assert_eq!(tun.get("auto-redir").and_then(Value::as_bool), Some(true));

    let hosts = o.section("hosts");
    assert_eq!(
        hosts.get("multi.example").unwrap().as_str_list(),
        ["1.1.1.1"]
    );
    assert_eq!(
        hosts.get("one.example").and_then(Value::as_text),
        Some("3.3.3.3")
    );
    o.expect(
        Warning,
        Approximated,
        "hosts \"multi.example\"",
        None,
        "one address",
    );

    assert!(o.doc.get("sub-rules").is_none());
    o.expect(
        Warning,
        Unsupported,
        "sub-rules \"sr1\"",
        None,
        "Clash has no sub-rules",
    );
    o.expect(
        Info,
        Approximated,
        "general",
        None,
        "needs the Clash Premium core (mode: script, rule-providers/RULE-SET, script/SCRIPT, tun)",
    );
}

#[test]
fn groups() {
    let o = run(MISC);
    assert_references_resolve(&o);
    assert_nothing_silently_lost(MISC, &o);

    // test groups get Clash's required url/interval
    let lb = o.group("lb");
    assert_eq!(s(lb, "strategy"), Some("consistent-hashing"));
    assert_eq!(s(lb, "url"), Some("https://www.gstatic.com/generate_204"));
    assert_eq!(lb.get("interval").and_then(Value::as_u64), Some(300));
    assert!(lb.get("timeout").is_none());
    o.expect(
        Warning,
        Approximated,
        &g("lb"),
        Some("strategy"),
        "no \"sticky-sessions\" strategy",
    );
    o.expect(
        Info,
        FieldDropped,
        &g("lb"),
        Some("timeout"),
        "Clash has no group timeout",
    );
    o.expect(Info, Repaired, &g("lb"), Some("url"), "requires a test URL");
    o.expect(
        Info,
        Repaired,
        &g("lb"),
        Some("interval"),
        "requires a test interval",
    );

    assert_eq!(s(o.group("smart1"), "type"), Some("select"));
    o.expect(
        Warning,
        Approximated,
        &g("smart1"),
        Some("type"),
        "no \"smart\" group; converted to select",
    );

    assert!(!o.has_group("rel"));
    o.expect(Error, Unsupported, &g("rel"), None, "relay group dropped");
    o.expect(
        Error,
        Unsupported,
        "rule #25 (IP-CIDR,1.1.1.1/32,rel)",
        None,
        "its policy \"rel\" does not exist or was dropped",
    );
    assert_eq!(s(o.group("rel-ok"), "type"), Some("relay"));

    // REJECT-DROP -> REJECT; PASS / COMPATIBLE removed
    assert_eq!(
        o.group("ut").get("proxies").unwrap().as_str_list(),
        ["n1", "REJECT"]
    );
    o.expect(
        Warning,
        Approximated,
        &g("ut"),
        Some("proxies"),
        "no REJECT-DROP; REJECT used instead",
    );
    o.expect(
        Warning,
        FieldDropped,
        &g("ut"),
        Some("proxies"),
        "member PASS removed",
    );
    o.expect(
        Warning,
        FieldDropped,
        &g("ut"),
        Some("proxies"),
        "member COMPATIBLE removed",
    );

    // include-all + filters expanded at conversion time
    let hk = o.group("hk");
    assert_eq!(hk.get("proxies").unwrap().as_str_list(), ["DIRECT"]);
    o.expect(
        Info,
        Approximated,
        &g("hk"),
        Some("include-all"),
        "the 2 matching nodes were listed",
    );
    o.expect(
        Info,
        Approximated,
        &g("hk"),
        Some("exclude-filter"),
        "applied to the listed nodes at conversion time",
    );
    o.expect(
        Warning,
        Approximated,
        &g("hk"),
        Some("include-all"),
        "matched no nodes",
    );
    o.expect(
        Info,
        FieldDropped,
        &g("hk"),
        Some("hidden"),
        "no hidden groups",
    );
    o.expect(Info, FieldDropped, &g("hk"), Some("icon"), "no group icons");
    assert_eq!(hk.get("disable-udp").and_then(Value::as_bool), Some(true));
    o.expect(
        Warning,
        FieldDropped,
        &g("hk"),
        Some("expected-status"),
        "Clash has no `expected-status` group setting",
    );

    // include-all also pulls in providers; the filter then applies to them
    let hkp = o.group("hkp");
    assert_eq!(hkp.get("proxies").unwrap().as_str_list(), ["HK n2"]);
    assert_eq!(hkp.get("use").unwrap().as_str_list(), ["prov1"]);
    assert_eq!(s(hkp, "filter"), Some("HK"));
    o.expect(
        Info,
        Approximated,
        &g("hkp"),
        Some("exclude-filter"),
        "nodes from providers are not excluded",
    );

    let allp = o.group("allp");
    assert_eq!(allp.get("use").unwrap().as_str_list(), ["prov1"]);
    o.expect(
        Info,
        Approximated,
        &g("allp"),
        Some("include-all-providers"),
        "listed under `use`",
    );
    assert!(
        allp.get("proxies")
            .unwrap()
            .as_str_list()
            .contains(&"x".to_string())
    );

    // nothing matched and no providers: DIRECT, with a warning
    assert_eq!(
        o.group("emptyx").get("proxies").unwrap().as_str_list(),
        ["DIRECT"]
    );
    o.expect(
        Warning,
        Approximated,
        &g("emptyx"),
        Some("include-all"),
        "matched no nodes at conversion time and there are no providers; DIRECT added",
    );
    assert_eq!(
        o.group("excl-all").get("proxies").unwrap().as_str_list(),
        ["DIRECT"]
    );
    o.expect(
        Warning,
        Approximated,
        &g("excl-all"),
        Some("include-all"),
        "matched no nodes",
    );

    assert_eq!(
        o.group("gone").get("proxies").unwrap().as_str_list(),
        ["DIRECT"]
    );
    o.expect(
        Warning,
        Approximated,
        &g("gone"),
        None,
        "no usable members left; DIRECT added",
    );
}

#[test]
fn providers() {
    let o = run(MISC);
    let p1 = o.provider("proxy-providers", "prov1").unwrap();
    assert_eq!(s(p1, "type"), Some("http"));
    assert_eq!(s(p1, "path"), Some("./proxy_providers/prov1.yaml"));
    let hc = p1.get("health-check").unwrap();
    assert!(hc.get("expected-status").is_none() && hc.get("url").is_some());
    let loc = "proxy-provider \"prov1\"";
    o.expect(Info, Repaired, loc, Some("path"), "needs a cache path");
    o.expect(
        Warning,
        FieldDropped,
        loc,
        Some("health-check.expected-status"),
        "not a Clash health-check setting",
    );
    o.expect(
        Warning,
        FieldDropped,
        loc,
        Some("override"),
        "no `override` setting",
    );
    o.expect(
        Warning,
        FieldDropped,
        loc,
        Some("header"),
        "no `header` setting",
    );
    // an inline provider is written into the config instead
    assert!(o.has_proxy("x"));
    o.expect(
        Info,
        Approximated,
        "proxy-provider \"prov3\"",
        None,
        "its 1 node(s) as of this conversion were written into the config",
    );

    let rp = |n: &str| o.provider("rule-providers", n);
    assert!(rp("inl").is_none());
    o.expect(
        Error,
        Unsupported,
        "rule-provider \"inl\"",
        None,
        "no inline rule sets",
    );
    o.expect(
        Error,
        Unsupported,
        "rule #3 (RULE-SET,inl,DIRECT)",
        None,
        "its rule set \"inl\" does not exist or was dropped",
    );
    let mm = rp("mrs-meta").unwrap();
    assert_eq!(
        s(mm, "url"),
        Some(
            "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/google.yaml"
        )
    );
    assert_eq!(s(mm, "format"), Some("yaml"));
    assert_eq!(s(mm, "path"), Some("./ruleset/mrs-meta.yaml"));
    o.expect(
        Info,
        Approximated,
        "rule-provider \"mrs-meta\"",
        Some("format"),
        "used the YAML build",
    );
    assert!(rp("mrs-cls").is_none());
    o.expect(
        Error,
        Unsupported,
        "rule-provider \"mrs-cls\"",
        None,
        "no YAML or text build",
    );
    assert!(rp("weirdb").is_none());
    o.expect(
        Error,
        Unsupported,
        "rule-provider \"weirdb\"",
        None,
        "Clash has no \"weird\" behavior",
    );
    let txt = rp("txt").unwrap();
    assert_eq!(s(txt, "path"), Some("./ruleset/txt.txt"));
    assert!(txt.get("proxy").is_none() && txt.get("size-limit").is_none());
    o.expect(
        Warning,
        FieldDropped,
        "rule-provider \"txt\"",
        Some("proxy"),
        "downloads rule sets directly",
    );
    o.expect(
        Warning,
        FieldDropped,
        "rule-provider \"txt\"",
        Some("size-limit"),
        "no `size-limit`",
    );
    o.expect(
        Info,
        Approximated,
        "rule-provider \"txt\"",
        None,
        "lines with rule types Clash lacks",
    );
    assert!(rp("ipc").unwrap().get("headers").is_none());
    o.expect(
        Warning,
        FieldDropped,
        "rule-provider \"ipc\"",
        Some("headers"),
        "no `headers` setting",
    );
}

#[test]
fn rules_split_and_drop() {
    let o = run(MISC);
    let rules = o.rules();
    let want = [
        "SCRIPT,quic,REJECT",
        "RULE-SET,mrs-meta,lb",
        "RULE-SET,txt,n1",
        // multi-port: one rule per port
        "DST-PORT,80,n1",
        "DST-PORT,443,n1",
        "SRC-IP-CIDR,10.0.0.0/8,DIRECT",
        // OR: one rule per branch, GEOSITE as a rule set
        "DOMAIN,a.com,n1",
        "RULE-SET,geosite-google,n1",
        "DST-PORT,8080,n1",
        "DST-PORT,8443,n1",
        // IN-PORT is INBOUND-PORT in original Clash
        "INBOUND-PORT,7890,DIRECT",
        // the emptied group still exists (it falls back to DIRECT)
        "DOMAIN,e.com,gone",
        "SRC-IP-CIDR,10.1.0.0/16,DIRECT",
        "IPSET,lan,DIRECT",
        // the user already has a provider named geosite-cn
        "RULE-SET,geosite-cn_,DIRECT",
        "RULE-SET,geosite-cn_,n1",
        "MATCH,ut",
    ];
    assert_eq!(rules, want);
    o.expect(
        Warning,
        Approximated,
        "rule #1 (SCRIPT,quic,REJECT-DROP)",
        None,
        "no REJECT-DROP; REJECT used instead",
    );
    o.expect(
        Warning,
        Approximated,
        "rule #6 (DST-PORT,80/443,n1)",
        None,
        "split into 2 DST-PORT rules",
    );
    let or = "rule #9 (OR,((DOMAIN,a.com),(GEOSITE,google),(DST-PORT,8080/8443)),n1)";
    o.expect(
        Warning,
        Approximated,
        or,
        None,
        "Clash has no OR; split into 4 rules with the same policy",
    );
    o.expect(
        Warning,
        Approximated,
        or,
        None,
        "Clash has no GEOSITE; uses rule provider \"geosite-google\"",
    );
    o.expect(
        Warning,
        Approximated,
        "rule #22 (GEOSITE,cn,DIRECT)",
        None,
        "\"geosite-cn_\"",
    );
    o.expect(
        Warning,
        Approximated,
        "rule #21 (IPSET,lan,DIRECT)",
        None,
        "only loads it on Linux with an existing ipset named \"lan\"",
    );
    // the two GEOSITE,cn rules share one provider; the user's is untouched
    let gs = o.provider("rule-providers", "geosite-cn_").unwrap();
    assert!(s(gs, "url").unwrap().ends_with("/geosite/cn.yaml"));
    assert_eq!(
        s(o.provider("rule-providers", "geosite-cn").unwrap(), "path"),
        Some("./cn.yaml")
    );
    let n_geo = o
        .doc
        .get("rule-providers")
        .and_then(Value::as_map)
        .unwrap()
        .iter()
        .filter(|(k, _)| k.starts_with("geosite-"))
        .count();
    assert_eq!(n_geo, 3);

    for (loc, why) in [
        (
            "rule #2 (SCRIPT,nosuch,DIRECT)",
            "SCRIPT shortcut \"nosuch\" is not defined",
        ),
        ("rule #4 (RULE-SET,mrs-meta,lb)", ""),
        (
            "rule #7 (SRC-PORT,1000-2000,n1)",
            "SRC-PORT takes single ports, not \"1000-2000\"",
        ),
        (
            "rule #10 (NOT,((DOMAIN,b.com)),DIRECT)",
            "no AND/NOT logical rules",
        ),
        (
            "rule #11 (DOMAIN-WILDCARD,*.c.com,DIRECT)",
            "no DOMAIN-REGEX/DOMAIN-WILDCARD",
        ),
        (
            "rule #12 (PROCESS-NAME-REGEX,.*chrome.*,n1)",
            "Clash has no PROCESS-NAME-REGEX rule",
        ),
        // written as INBOUND-PORT, original Clash's name for it
        ("rule #13 (IN-PORT,7890,DIRECT)", ""),
        ("rule #14 (NETWORK,UDP,n1)", "Clash has no NETWORK rule"),
        (
            "rule #15 (SUB-RULE,(NETWORK,tcp),sr1)",
            "Clash has no SUB-RULE",
        ),
        ("rule #16 (DOMAIN,d.com,PASS)", "Clash has no PASS policy"),
        ("rule #18 (GEOIP,CN,DIRECT,src)", "no source GEOIP rule"),
        ("rule #19 (IP-ASN,13335,DIRECT)", "Clash has no IP-ASN rule"),
        (
            "rule #24 (RULE-SET,weirdb,DIRECT)",
            "its rule set \"weirdb\" does not exist",
        ),
        (
            "rule #26 (USER-AGENT,curl*,n1)",
            "Clash has no USER-AGENT rule",
        ),
    ] {
        if why.is_empty() {
            assert!(
                !o.diags
                    .iter()
                    .any(|d| d.location == loc && d.severity == Error),
                "{loc}"
            );
        } else {
            o.expect(Error, Unsupported, loc, None, why);
        }
    }
}

#[test]
fn dns_settings() {
    let o = run(MISC);
    let dns = o.dns();
    assert_eq!(s(dns, "listen"), Some("0.0.0.0:53"));
    // both Clash cores refuse redir-host
    assert!(dns.get("enhanced-mode").is_none());
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("enhanced-mode"),
        "Clash removed redir-host",
    );
    assert!(dns.get("respect-rules").is_none());
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("respect-rules"),
        "cannot follow rules",
    );

    assert_eq!(
        dns.get("default-nameserver").unwrap().as_str_list(),
        ["1.1.1.1", "8.8.8.8"]
    );
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("default-nameserver"),
        "\"system\" removed: Clash has no `system` DNS server",
    );
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("default-nameserver"),
        "\"dns.google\" removed: Clash needs plain IP servers here (no host names, no DoH)",
    );
    o.expect(
        Warning,
        Approximated,
        "dns",
        Some("default-nameserver"),
        "bootstraps with plain DNS only; written as \"1.1.1.1\"",
    );
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("default-nameserver"),
        "\"https://dns.google/dns-query\" removed",
    );

    assert_eq!(
        dns.get("nameserver").unwrap().as_str_list(),
        [
            "https://1.1.1.1/dns-query",
            "tls://8.8.8.8",
            "tls://8.8.4.4#en0",
            "dhcp://en0",
            "https://doh.pub/dns-query"
        ]
    );
    o.expect(
        Warning,
        Approximated,
        "dns",
        Some("nameserver"),
        "no DNS over HTTP/3; plain DoH used",
    );
    o.expect(
        Warning,
        Approximated,
        "dns",
        Some("nameserver"),
        "`#n1` removed: in Clash the part after # names an interface",
    );
    o.expect(
        Warning,
        Approximated,
        "dns",
        Some("nameserver"),
        "`#ecs=1.1.1.1/24` removed",
    );
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("nameserver"),
        "\"quic://dns.adguard.com\" removed: Clash has no quic:// DNS servers",
    );
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("nameserver"),
        "\"system\" removed",
    );
    assert_eq!(
        dns.get("fallback").unwrap().as_str_list(),
        ["tcp://1.0.0.1"]
    );
    o.expect(Warning, FieldDropped, "dns", Some("fallback"), "sdns://");
    assert!(dns.get("proxy-server-nameserver").is_none());
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("proxy-server-nameserver"),
        "resolves proxy servers with `nameserver`",
    );
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("direct-nameserver"),
        "no direct-nameserver",
    );

    let pol = dns.get("nameserver-policy").unwrap();
    assert_eq!(
        pol.get("+.a.com")
            .and_then(|v| v.as_str_list().first().cloned()),
        Some("1.1.1.1".into())
    );
    assert_eq!(pol.get("+.a.com").unwrap().as_str_list().len(), 1);
    o.expect(
        Warning,
        Approximated,
        "dns nameserver-policy \"+.a.com\"",
        None,
        "one server per domain",
    );
    for k in ["rule-set:inl", "geosite:cn,private"] {
        assert!(pol.get(k).is_none());
        o.expect(
            Warning,
            Unsupported,
            &format!("dns nameserver-policy {k:?}"),
            None,
            "matches domains only",
        );
    }
    o.expect(
        Warning,
        Unsupported,
        "dns nameserver-policy \"b.com\"",
        None,
        "none of its servers are usable",
    );

    assert_eq!(dns.get("fake-ip-filter").unwrap().as_str_list(), ["+.lan"]);
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("fake-ip-filter"),
        "\"geosite:cn\" removed: Clash's fake-ip-filter takes domains only",
    );
    for (k, sev) in [
        ("fake-ip-range6", Warning),
        ("fake-ip-filter-mode", Warning),
        ("prefer-h3", Info),
        ("use-system-hosts", Info),
        ("cache-algorithm", Warning),
    ] {
        assert!(dns.get(k).is_none(), "{k}");
        o.expect(sev, FieldDropped, "dns", Some(k), "Clash has no");
    }
    assert!(dns.get("search-domains").is_some());
    let ff = dns.get("fallback-filter").unwrap();
    assert!(ff.get("geosite").is_none() && ff.get("ipcidr").is_some());
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("fallback-filter.geosite"),
        "geoip, geoip-code, ipcidr and domain only",
    );
}

#[test]
fn dns_on_without_nameserver_is_filled() {
    let o = run(
        "proxies: [{name: n1, type: trojan, server: a.example.com, port: 1, password: p}]\n\
         dns: {enable: true, default-nameserver: [223.5.5.5], nameserver: [system]}\n",
    );
    assert_eq!(
        o.dns().get("nameserver").unwrap().as_str_list(),
        ["223.5.5.5"]
    );
    o.expect(
        Warning,
        Repaired,
        "dns",
        Some("nameserver"),
        "needs a nameserver when DNS is on",
    );
    let o = run(
        "proxies: [{name: n1, type: trojan, server: a.example.com, port: 1, password: p}]\n\
         dns: {enable: true, enhanced-mode: normal, nameserver: [quic://x.example.com]}\n",
    );
    assert_eq!(
        o.dns().get("nameserver").unwrap().as_str_list(),
        ["114.114.114.114", "8.8.8.8"]
    );
    assert!(o.dns().get("enhanced-mode").is_none());
    assert!(
        !o.diags
            .iter()
            .any(|d| d.field.as_deref() == Some("enhanced-mode"))
    );
}

#[test]
fn open_source_core_needs_no_premium_note() {
    let o = run(
        "proxies: [{name: n1, type: trojan, server: a.example.com, port: 1, password: p}]\nrules: [\"MATCH,n1\"]\n",
    );
    assert!(
        !o.diags.iter().any(|d| d.message.contains("Premium")),
        "{:#?}",
        o.diags
    );
}

// ------------------------------------------------------------ WireGuard

const WIREGUARD: &str = r#"
proxies:
  - {name: wg-full, type: wireguard, server: wg.example.com, port: 51820, ip: 172.16.0.2, ipv6: "fd01::2", private-key: eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=, public-key: Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=, pre-shared-key: 31aIhAPwktDGpH4JDhA8GNvjFXEf/a6+UaQRyOAiyfM=, allowed-ips: ['0.0.0.0/0', '::/0'], mtu: 1280, dns: [1.1.1.1], remote-dns-resolve: true, udp: true}
  - {name: wg-premium-psk, type: wireguard, server: wg.example.com, port: 51820, ip: 172.16.0.2, private-key: eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=, public-key: Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=, preshared-key: 31aIhAPwktDGpH4JDhA8GNvjFXEf/a6+UaQRyOAiyfM=}
  - {name: wg-warp, type: wireguard, server: wg.example.com, port: 2408, ip: 172.16.0.2, private-key: eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=, public-key: Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=, allowed-ips: ['10.0.0.0/8'], reserved: [1, 2, 3], persistent-keepalive: 25}
  - name: wg-peers
    type: wireguard
    server: a.example.com
    port: 1
    ip: 172.16.0.3
    private-key: eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=
    peers:
      - {server: a.example.com, port: 1, public-key: Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=}
      - {server: b.example.com, port: 2, public-key: Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=}
  - {name: wg-amnezia, type: wireguard, server: c.example.com, port: 1, ip: 172.16.0.4, private-key: eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=, public-key: Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=, amnezia-wg-option: {jc: 4}}
  - {name: wg-extra, type: wireguard, server: c.example.com, port: 1, ip: 172.16.0.5, private-key: eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=, public-key: Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=, refresh-server-ip-interval: 60}
proxy-groups:
  - {name: sel, type: select, proxies: [wg-full, wg-premium-psk, wg-warp, wg-peers, wg-extra]}
rules:
  - MATCH,sel
"#;

#[test]
fn wireguard_premium_fields() {
    let o = run(WIREGUARD);
    assert_references_resolve(&o);
    assert_nothing_silently_lost(WIREGUARD, &o);
    let w = o.proxy("wg-full");
    assert_eq!(s(w, "type"), Some("wireguard"));
    // Premium spells it `preshared-key`
    assert_eq!(
        s(w, "preshared-key"),
        Some("31aIhAPwktDGpH4JDhA8GNvjFXEf/a6+UaQRyOAiyfM=")
    );
    assert!(w.get("pre-shared-key").is_none() && w.get("allowed-ips").is_none());
    for (k, v) in [
        ("ip", "172.16.0.2"),
        ("ipv6", "fd01::2"),
        ("server", "wg.example.com"),
    ] {
        assert_eq!(s(w, k), Some(v), "{k}");
    }
    assert_eq!(w.get("mtu").and_then(Value::as_i64), Some(1280));
    assert_eq!(
        w.get("remote-dns-resolve").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(w.get("udp").and_then(Value::as_bool), Some(true));
    assert_eq!(
        w.get("dns").map(Value::as_str_list),
        Some(vec!["1.1.1.1".to_string()])
    );
    // a full-tunnel allowed-ips needs no diagnostic
    assert!(!o.diags.iter().any(|d| d.location == p("wg-full")));
    // a Premium profile's own spelling is read back
    assert_eq!(
        s(o.proxy("wg-premium-psk"), "preshared-key"),
        Some("31aIhAPwktDGpH4JDhA8GNvjFXEf/a6+UaQRyOAiyfM=")
    );

    let warp = o.proxy("wg-warp");
    assert!(warp.get("reserved").is_none() && warp.get("persistent-keepalive").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("wg-warp"),
        Some("reserved"),
        "no reserved bytes",
    );
    o.expect(
        Info,
        FieldDropped,
        &p("wg-warp"),
        Some("persistent-keepalive"),
        "no keepalive",
    );
    o.expect(
        Warning,
        FieldDropped,
        &p("wg-warp"),
        Some("allowed-ips"),
        "routes everything",
    );

    let peers = o.proxy("wg-peers");
    assert!(peers.get("peers").is_none());
    assert_eq!(s(peers, "server"), Some("a.example.com"));
    assert_eq!(
        s(peers, "public-key"),
        Some("Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=")
    );
    o.expect(
        Warning,
        FieldDropped,
        &p("wg-peers"),
        Some("peers"),
        "takes one peer",
    );

    assert!(!o.has_proxy("wg-amnezia"));
    o.expect(
        Error,
        Unsupported,
        &p("wg-amnezia"),
        None,
        "no AmneziaWG obfuscation",
    );

    assert!(
        o.proxy("wg-extra")
            .get("refresh-server-ip-interval")
            .is_none()
    );
    o.expect(
        Warning,
        FieldDropped,
        &p("wg-extra"),
        Some("refresh-server-ip-interval"),
        "no `refresh-server-ip-interval` option for wireguard",
    );
    o.expect(
        Info,
        Approximated,
        "general",
        None,
        "needs the Clash Premium core (wireguard)",
    );
}

#[test]
fn inbound_port_and_dummy_cipher() {
    let input = r#"
proxies:
  - {name: n1, type: trojan, server: a.example.com, port: 1, password: p}
  - {name: ss-dummy, type: ss, server: a.example.com, port: 1, cipher: dummy, password: p}
  - {name: ss-none, type: ss, server: a.example.com, port: 1, cipher: none, password: p}
  - {name: ss-plain, type: ss, server: a.example.com, port: 1, cipher: plain, password: p}
proxy-groups:
  - {name: g, type: select, proxies: [n1, ss-dummy, ss-none, ss-plain]}
rules:
  - IN-PORT,7890,n1
  - INBOUND-PORT,7891,DIRECT
  - IN-PORT,7892/7893,g
  - IN-PORT,8000-8010,g
  - MATCH,g
"#;
    let o = run(input);
    assert_references_resolve(&o);
    assert_nothing_silently_lost(input, &o);
    let rules = o.rules();
    for r in [
        "INBOUND-PORT,7890,n1",
        "INBOUND-PORT,7891,DIRECT",
        "INBOUND-PORT,7892,g",
        "INBOUND-PORT,7893,g",
    ] {
        assert!(rules.contains(&r.to_string()), "{r} missing: {rules:?}");
    }
    assert!(!rules.iter().any(|r| r.starts_with("IN-PORT")));
    // an exact rename needs no diagnostic
    assert!(
        !o.diags
            .iter()
            .any(|d| d.location.starts_with("rule #1 ") || d.location.starts_with("rule #2 "))
    );
    o.expect(
        Warning,
        Approximated,
        "rule #3 (IN-PORT,7892/7893,g)",
        None,
        "split into 2 INBOUND-PORT rules",
    );
    o.expect(
        Error,
        Unsupported,
        "rule #4 (IN-PORT,8000-8010,g)",
        None,
        "INBOUND-PORT takes single ports",
    );

    // Clash Premium and Clash 1.18 load `dummy` (no encryption) but refuse
    // `none` and `plain`
    assert_eq!(s(o.proxy("ss-dummy"), "cipher"), Some("dummy"));
    assert!(!o.diags.iter().any(|d| d.location == p("ss-dummy")));
    for n in ["ss-none", "ss-plain"] {
        assert_eq!(s(o.proxy(n), "cipher"), Some("dummy"), "{n}");
        o.expect(
            Warning,
            Approximated,
            &p(n),
            Some("cipher"),
            "written as `dummy`",
        );
    }
}

#[test]
fn target_aliases() {
    for id in ["clash", "Clash", "clash-premium", "clashpremium"] {
        assert_eq!(submorph::target_by_id(id).unwrap().id(), "clash", "{id}");
    }
    // `clash-meta` stays mihomo
    assert_eq!(submorph::target_by_id("clash-meta").unwrap().id(), "mihomo");
}

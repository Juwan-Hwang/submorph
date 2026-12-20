//! The `stash` target: every sample protocol, groups, rules, providers, DNS,
//! the Stash key renames, and every diagnostic the target can emit.

use std::collections::HashSet;

use submorph::value::Value;
use submorph::{ConvertOptions, Diagnostic, Kind, Severity, convert, parse};

const TARGET: &str = "stash";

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
    fn errors(&self) -> Vec<&Diagnostic> {
        self.diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect()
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

/// What makes a Stash profile load: every group member, rule policy,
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
            o.has_proxy(&px.name) || lost(p(&px.name)),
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

#[test]
fn every_sample_loads_and_loses_nothing_silently() {
    for f in [
        "full.yaml",
        "full.json",
        "messy.yaml",
        "singbox.json",
        "links.txt",
        "links.b64",
    ] {
        let input = sample(f);
        let o = run(&input);
        assert!(!o.list("proxies").is_empty(), "{f}: no proxies");
        assert!(!o.rules().is_empty(), "{f}: no rules");
        assert_references_resolve(&o);
        assert_nothing_silently_lost(&input, &o);
        assert!(o.doc.get("tun").is_none(), "{f}: Stash manages TUN itself");
        assert!(o.doc.get("mixed-port").is_none(), "{f}");
    }
}

#[test]
fn full_yaml_keeps_every_protocol_with_stash_spelling() {
    let o = run(&sample("full.yaml"));
    assert!(o.errors().is_empty(), "{:#?}", o.errors());
    let want = [
        ("SS-2022 HK", "ss"),
        ("SS obfs JP", "ss"),
        ("SS v2ray-plugin", "ss"),
        ("VMess WS TLS", "vmess"),
        ("VMess gRPC", "vmess"),
        ("VMess H2", "vmess"),
        ("VMess HTTP obfs", "vmess"),
        ("VLESS Reality Vision", "vless"),
        ("VLESS WS", "vless"),
        ("Trojan gRPC", "trojan"),
        ("Hysteria2 hop", "hysteria2"),
        ("TUIC v5", "tuic"),
        ("AnyTLS", "anytls"),
        ("WireGuard", "wireguard"),
        ("SSH", "ssh"),
        ("SOCKS5", "socks5"),
        ("HTTP TLS", "http"),
    ];
    assert_eq!(o.list("proxies").len(), want.len());
    for (name, ty) in want {
        assert_eq!(s(o.proxy(name), "type"), Some(ty), "{name}");
    }

    // Shadowsocks 2022 and plugins
    assert_eq!(
        s(o.proxy("SS-2022 HK"), "cipher"),
        Some("2022-blake3-aes-128-gcm")
    );
    let obfs = o.proxy("SS obfs JP");
    assert_eq!(s(obfs, "plugin"), Some("obfs"));
    assert_eq!(
        s(obfs.get("plugin-opts").unwrap(), "host"),
        Some("bing.com")
    );
    let v2 = o.proxy("SS v2ray-plugin").get("plugin-opts").unwrap();
    assert_eq!(s(v2, "mode"), Some("websocket"));
    assert_eq!(s(v2, "path"), Some("/ws"));

    // VMess transports
    let ws = o.proxy("VMess WS TLS");
    assert_eq!(s(ws, "network"), Some("ws"));
    assert_eq!(s(ws.get("ws-opts").unwrap(), "path"), Some("/vmws?ed=2048"));
    assert_eq!(s(ws, "servername"), Some("vm.example.com"));
    assert_eq!(
        s(
            o.proxy("VMess gRPC").get("grpc-opts").unwrap(),
            "grpc-service-name"
        ),
        Some("gunservice")
    );
    assert_eq!(s(o.proxy("VMess H2"), "network"), Some("h2"));
    assert_eq!(s(o.proxy("VMess HTTP obfs"), "network"), Some("http"));

    // VLESS: Stash spells servername as sni; Reality and Vision kept
    let vr = o.proxy("VLESS Reality Vision");
    assert_eq!(s(vr, "sni"), Some("www.microsoft.com"));
    assert!(vr.get("servername").is_none());
    assert_eq!(s(vr, "flow"), Some("xtls-rprx-vision"));
    assert_eq!(s(vr, "client-fingerprint"), Some("chrome"));
    assert_eq!(
        s(vr.get("reality-opts").unwrap(), "short-id"),
        Some("0123abcd")
    );
    assert_eq!(s(o.proxy("VLESS WS"), "sni"), Some("vl.example.com"));

    // Hysteria2: password -> auth, up/down -> up-speed/down-speed in Mbps
    let hy2 = o.proxy("Hysteria2 hop");
    assert_eq!(s(hy2, "auth"), Some("fakepass"));
    assert!(hy2.get("password").is_none());
    assert_eq!(hy2.get("up-speed").and_then(Value::as_u64), Some(50));
    assert_eq!(hy2.get("down-speed").and_then(Value::as_u64), Some(200));
    assert!(hy2.get("up").is_none() && hy2.get("down").is_none());
    assert_eq!(s(hy2, "ports"), Some("20000-30000"));
    assert_eq!(s(hy2, "obfs"), Some("salamander"));
    assert!(
        o.text.contains("up-speed: 50,"),
        "speeds are plain integers"
    );

    // TUIC: Stash wants the version
    let tuic = o.proxy("TUIC v5");
    assert_eq!(tuic.get("version").and_then(Value::as_u64), Some(5));
    assert!(tuic.get("udp-relay-mode").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("TUIC v5"),
        Some("udp-relay-mode"),
        "Stash has no TUIC UDP relay mode",
    );

    // AnyTLS: no uTLS
    assert!(o.proxy("AnyTLS").get("client-fingerprint").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("AnyTLS"),
        Some("client-fingerprint"),
        "VLESS only",
    );

    // WireGuard, SSH (username -> user), SOCKS5, HTTP
    let wg = o.proxy("WireGuard");
    assert_eq!(
        s(wg, "public-key"),
        Some("Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=")
    );
    assert_eq!(s(wg, "ip"), Some("172.16.0.2"));
    assert!(wg.get("allowed-ips").is_none());
    let ssh = o.proxy("SSH");
    assert_eq!(s(ssh, "user"), Some("user"));
    assert!(ssh.get("username").is_none());
    assert_eq!(s(o.proxy("SOCKS5"), "username"), Some("u"));
    assert_eq!(
        o.proxy("HTTP TLS").get("tls").and_then(Value::as_bool),
        Some(true)
    );
}

#[test]
fn full_yaml_keeps_groups_rules_providers_and_dns() {
    let o = run(&sample("full.yaml"));
    // groups kept as written, filters and include-all included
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
    let sel = o.group("节点选择");
    assert_eq!(
        sel.get("proxies").unwrap().as_str_list(),
        ["自动选择", "故障转移", "负载均衡", "香港", "DIRECT"]
    );
    let ut = o.group("自动选择");
    assert_eq!(s(ut, "type"), Some("url-test"));
    assert_eq!(ut.get("tolerance").and_then(Value::as_u64), Some(50));
    assert_eq!(s(o.group("故障转移"), "type"), Some("fallback"));
    let lb = o.group("负载均衡");
    assert_eq!(s(lb, "strategy"), Some("consistent-hashing"));
    let hk = o.group("香港");
    assert_eq!(s(hk, "filter"), Some("(?i)HK|香港"));
    assert_eq!(hk.get("include-all").and_then(Value::as_bool), Some(true));

    // rule providers: Stash infers remote from url, so no `type`
    let ads = o.provider("rule-providers", "ads").unwrap();
    assert!(ads.get("type").is_none());
    assert_eq!(s(ads, "format"), Some("mrs"));
    assert_eq!(s(ads, "behavior"), Some("domain"));
    assert!(o.provider("rule-providers", "telegram-ip").is_some());

    // every rule kept; GEOSITE, DOMAIN-REGEX and AND are Stash rules
    let rules = o.rules();
    assert_eq!(rules.len(), 16);
    for r in [
        "RULE-SET,ads,REJECT",
        "DOMAIN-REGEX,^ads\\d+\\.example\\.net$,REJECT",
        "GEOSITE,openai,自动选择",
        "AND,((DOMAIN-SUFFIX,example.org),(NETWORK,udp)),REJECT",
        "RULE-SET,telegram-ip,节点选择,no-resolve",
        "IP-CIDR6,fd00::/8,DIRECT,no-resolve",
        "MATCH,漏网之鱼",
    ] {
        assert!(rules.iter().any(|x| x == r), "rule {r} missing: {rules:?}");
    }

    // DNS: always on in Stash, fake-ip only, no listen; servers kept
    let dns = o.dns();
    assert!(dns.get("enable").is_none());
    assert!(dns.get("enhanced-mode").is_none());
    assert_eq!(
        dns.get("nameserver").unwrap().as_str_list(),
        ["https://dns.alidns.com/dns-query", "tls://dot.pub"]
    );
    assert_eq!(
        dns.get("proxy-server-nameserver").unwrap().as_str_list(),
        ["https://doh.pub/dns-query"]
    );
    let pol = dns.get("nameserver-policy").unwrap();
    assert!(pol.get("geosite:cn").is_some());
    assert!(pol.get("+.internal.example").is_some());
    assert_eq!(
        dns.get("fake-ip-range").and_then(Value::as_text),
        Some("198.18.0.1/16")
    );

    o.expect(
        Info,
        FieldDropped,
        "general",
        Some("mixed-port"),
        "Stash manages this in the app",
    );
    o.expect(Info, FieldDropped, "tun", None, "manages TUN itself");
}

#[test]
fn full_json_renders_like_full_yaml() {
    assert_eq!(
        run(&sample("full.json")).text,
        run(&sample("full.yaml")).text
    );
}

#[test]
fn messy_sample_valid_nodes_survive() {
    let o = run(&sample("messy.yaml"));
    // mieru is a Stash protocol, so only the node without a port is gone
    for n in [
        "M1 port as string",
        "M2 upper-case type",
        "M3 unknown field",
        "M5 unknown type",
        "M6 duplicate",
        "M6 duplicate 2",
        "M7 password number",
        "M8 ws-path legacy",
        "M9 bad uuid",
        "M10 tab\tin name",
    ] {
        assert!(o.has_proxy(n), "{n:?} missing");
    }
    assert!(!o.has_proxy("M4 missing port"));
    assert_eq!(s(o.proxy("M5 unknown type"), "transport"), Some("TCP"));
    o.expect(
        Warning,
        FieldDropped,
        &p("M3 unknown field"),
        Some("some-new-field"),
        "Stash has no `some-new-field` option for trojan",
    );
}

#[test]
fn singbox_sample_every_node_kept() {
    let o = run(&sample("singbox.json"));
    for n in [
        "SB SS",
        "SB SS obfs",
        "SB VMess WS",
        "SB VLESS Reality",
        "SB VLESS gRPC",
        "SB Trojan WS",
        "SB Hysteria2",
        "SB TUIC",
        "SB AnyTLS",
        "SB SOCKS",
        "SB WireGuard",
    ] {
        assert!(o.has_proxy(n), "{n} missing\n{}", o.text);
    }
    assert!(o.errors().is_empty(), "{:#?}", o.errors());
    assert!(s(o.proxy("SB Hysteria2"), "auth").is_some());
    // .srs rule sets point at the mihomo build
    let cn = o.provider("rule-providers", "geosite-cn").unwrap();
    assert!(s(cn, "url").unwrap().ends_with("geosite/cn.mrs"));
}

#[test]
fn share_links_every_protocol() {
    let o = run(&sample("links.txt"));
    let b = run(&sample("links.b64"));
    assert_eq!(o.text, b.text);
    // vless over httpupgrade is the only thing Stash cannot carry
    o.expect(
        Error,
        Unsupported,
        &p("VLESS HTTPUpgrade"),
        None,
        "Stash cannot carry vless over the httpupgrade transport",
    );
    assert_eq!(o.errors().len(), 1, "{:#?}", o.errors());
    let ssr = o.proxy("SSR 节点");
    assert_eq!(s(ssr, "type"), Some("ssr"));
    assert_eq!(s(ssr, "protocol"), Some("auth_aes128_md5"));
    let hy = o.proxy("Hysteria");
    assert_eq!(s(hy, "auth-str"), Some("fakeauth"));
    assert_eq!(hy.get("up-speed").and_then(Value::as_u64), Some(50));
    assert_eq!(hy.get("down-speed").and_then(Value::as_u64), Some(200));
    assert_eq!(s(o.proxy("HY2 short"), "auth"), Some("fakepass"));
    assert_eq!(
        o.proxy("TUIC v5").get("version").and_then(Value::as_u64),
        Some(5)
    );
    assert_eq!(o.rules(), ["MATCH,PROXY"]);
    o.expect(
        Info,
        Repaired,
        "proxy-groups",
        None,
        "added a \"PROXY\" selector",
    );
}

// ------------------------------------------------------------ proxies

const PROXIES: &str = r#"
proxies:
  - {name: ss-badcipher, type: ss, server: a.example.com, port: 1, cipher: 2022-blake3-chacha20-poly1305, password: p}
  - {name: ss-chacha20, type: ss, server: a.example.com, port: 1, cipher: chacha20, password: p}
  - {name: ss-v2-quic, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p, plugin: v2ray-plugin, plugin-opts: {mode: quic}}
  - {name: ss-stls, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p, plugin: shadow-tls, plugin-opts: {host: x.com, password: q, version: 3}}
  - {name: ss-stls1, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p, plugin: shadow-tls, plugin-opts: {host: x.com, password: q, version: 1}}
  - {name: ss-restls, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p, plugin: restls, plugin-opts: {host: x.com, password: q, version-hint: tls13}}
  - {name: ss-uot, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p, udp-over-tcp: true}
  - {name: ssr-gcm, type: ssr, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p, obfs: plain, protocol: origin}
  - {name: ssr-badobfs, type: ssr, server: a.example.com, port: 1, cipher: aes-256-cfb, password: p, obfs: weird, protocol: origin}
  - {name: ssr-badproto, type: ssr, server: a.example.com, port: 1, cipher: aes-256-cfb, password: p, obfs: plain, protocol: weird}
  - {name: ssr-badcipher, type: ssr, server: a.example.com, port: 1, cipher: none2, password: p, obfs: plain, protocol: origin}
  - {name: vm-zero, type: vmess, server: a.example.com, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: zero, global-padding: true, authenticated-length: true, packet-encoding: xudp}
  - {name: vm-badcipher, type: vmess, server: a.example.com, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: aes-256-cfb}
  - {name: vm-ech, type: vmess, server: a.example.com, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, tls: true, ech-opts: {enable: true}, fingerprint: abcdef, alpn: [h2], certificate: c.pem, private-key: k.pem}
  - {name: vm-hu, type: vmess, server: a.example.com, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, network: ws, ws-opts: {path: /, v2ray-http-upgrade: true}}
  - {name: vl-flow, type: vless, server: a.example.com, port: 1, uuid: 11111111-2222-3333-4444-555555555555, flow: weird, tls: true}
  - {name: vl-enc, type: vless, server: a.example.com, port: 1, uuid: 11111111-2222-3333-4444-555555555555, encryption: none, tls: true, servername: v.example.com, fingerprint: abcdef}
  - {name: tj-reality, type: trojan, server: a.example.com, port: 1, password: p, reality-opts: {public-key: k, short-id: "01"}, client-fingerprint: chrome}
  - {name: tj-h2, type: trojan, server: a.example.com, port: 1, password: p, network: h2, h2-opts: {host: [a]}}
  - {name: tj-dial, type: trojan, server: a.example.com, port: 1, password: p, tfo: true, mptcp: true, ip-version: ipv4, routing-mark: 3}
  - {name: any-real, type: anytls, server: a.example.com, port: 1, password: p, reality-opts: {public-key: k}}
  - {name: any-pool, type: anytls, server: a.example.com, port: 1, password: p, idle-session-check-interval: 30, idle-session-timeout: 30, min-idle-session: 1, ech-opts: {enable: true}}
  - {name: http-h, type: http, server: a.example.com, port: 1, headers: {X: y}}
  - {name: snell4, type: snell, server: a.example.com, port: 1, psk: p, version: 4, obfs-opts: {mode: http}}
  - {name: snell9, type: snell, server: a.example.com, port: 1, psk: p, version: 9}
  - {name: hy1, type: hysteria, server: a.example.com, port: 1, auth-str: a, up: "1 Gbps", down: fast, recv-window-conn: 1, recv-window: 2}
  - {name: hy2-badobfs, type: hysteria2, server: a.example.com, port: 1, password: p, obfs: weird}
  - {name: hy2-mb, type: hysteria2, server: a.example.com, port: 1, password: p, up: "10 MB/s", obfs: gecko, ech-opts: {enable: true}}
  - {name: tuic4, type: tuic, server: a.example.com, port: 1, token: t, reduce-rtt: true, heartbeat-interval: 1000, udp-relay-mode: quic}
  - {name: wg-split, type: wireguard, server: 1.2.3.4, port: 1, private-key: k, public-key: K, ip: 10.0.0.2, allowed-ips: [10.0.0.0/8], pre-shared-key: s, persistent-keepalive: 25}
  - {name: wg-peers, type: wireguard, server: 1.2.3.4, port: 1, private-key: k, public-key: K, ip: 10.0.0.2, peers: [{server: 1.2.3.4, port: 1, public-key: K, allowed-ips: [0.0.0.0/0]}, {server: 5.6.7.8, port: 2, public-key: L, allowed-ips: [0.0.0.0/0]}]}
  - {name: mieru1, type: mieru, server: a.example.com, port: 1, username: u, password: p}
  - {name: juicity1, type: juicity, server: a.example.com, port: 1, uuid: u, password: p}
  - {name: weird1, type: weirdproto, server: a.example.com, port: 1}
  - {name: direct-if, type: direct, interface-name: en0, routing-mark: 5}
  - {name: chained, type: trojan, server: a.example.com, port: 1, password: p, dialer-proxy: tj-dial, interface-name: en1}
  - {name: via-dropped, type: trojan, server: a.example.com, port: 1, password: p, dialer-proxy: tj-h2}
  - {name: extra, type: trojan, server: a.example.com, port: 1, password: p, benchmark-url: "http://cp.example.com", smux: {enabled: true}}
  - {name: ssh1, type: ssh, server: a.example.com, port: 22, username: u, password: p}
"#;

#[test]
fn proxies_capabilities_and_diagnostics() {
    let o = run(PROXIES);
    assert_references_resolve(&o);
    assert_nothing_silently_lost(PROXIES, &o);

    let dropped = [
        (
            "ss-badcipher",
            "Stash does not support the Shadowsocks cipher \"2022-blake3-chacha20-poly1305\"; use the mihomo or sing-box target",
        ),
        (
            "ss-v2-quic",
            "v2ray-plugin supports websocket mode only, not \"quic\"",
        ),
        ("ss-stls1", "shadow-tls v2 and v3 only, not v1"),
        ("ss-restls", "Stash has no Shadowsocks plugin \"restls\""),
        ("ssr-badobfs", "ShadowsocksR obfs \"weird\""),
        ("ssr-badproto", "ShadowsocksR protocol \"weird\""),
        ("ssr-badcipher", "ShadowsocksR cipher \"none2\""),
        ("vm-badcipher", "VMess cipher \"aes-256-cfb\""),
        (
            "vm-hu",
            "Stash cannot carry vmess over the httpupgrade transport",
        ),
        ("vl-flow", "Stash has no VLESS flow \"weird\""),
        ("tj-h2", "Stash cannot carry trojan over the h2 transport"),
        (
            "any-real",
            "Reality on VLESS, VMess and Trojan only, not anytls",
        ),
        ("snell9", "Snell v1 to v6, not v9"),
        (
            "hy2-badobfs",
            "Hysteria2 obfs \"weird\" (salamander and gecko only)",
        ),
        ("weird1", "Stash has no proxy type \"weirdproto\""),
    ];
    for (name, why) in dropped {
        assert!(!o.has_proxy(name), "{name} should be dropped");
        o.expect(Error, Unsupported, &p(name), None, why);
    }

    // kept as Stash supports them
    for n in [
        "ss-chacha20",
        "ss-stls",
        "ss-uot",
        "ssr-gcm",
        "snell4",
        "juicity1",
        "ssh1",
    ] {
        assert!(o.has_proxy(n), "{n}");
    }
    assert_eq!(s(o.proxy("juicity1"), "type"), Some("juicity"));
    assert_eq!(
        s(o.proxy("ss-stls").get("plugin-opts").unwrap(), "host"),
        Some("x.com")
    );
    assert_eq!(s(o.proxy("ssh1"), "user"), Some("u"));

    // VMess
    let vz = o.proxy("vm-zero");
    assert_eq!(s(vz, "cipher"), Some("none"));
    assert_eq!(s(vz, "packet-encoding"), Some("xudp"));
    o.expect(
        Warning,
        Approximated,
        &p("vm-zero"),
        Some("cipher"),
        "no VMess cipher `zero`; `none` used",
    );
    o.expect(
        Warning,
        FieldDropped,
        &p("vm-zero"),
        Some("global-padding"),
        "global padding",
    );
    o.expect(
        Warning,
        FieldDropped,
        &p("vm-zero"),
        Some("authenticated-length"),
        "authenticated length",
    );

    // certificate pinning renamed; ECH kept on TLS VMess, dropped without TLS
    let ve = o.proxy("vm-ech");
    assert_eq!(s(ve, "server-cert-fingerprint"), Some("abcdef"));
    assert!(ve.get("fingerprint").is_none());
    assert!(ve.get("ech-opts").is_some());
    assert!(ve.get("certificate").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("vm-ech"),
        Some("certificate"),
        "no TLS client certificates",
    );
    assert!(o.proxy("any-pool").get("ech-opts").is_some());
    assert!(o.proxy("hy2-mb").get("ech-opts").is_some());

    // VLESS: `encryption: none` is implied; sni and fingerprint spelling
    let vl = o.proxy("vl-enc");
    assert!(vl.get("encryption").is_none());
    assert_eq!(s(vl, "sni"), Some("v.example.com"));
    assert_eq!(s(vl, "server-cert-fingerprint"), Some("abcdef"));

    // Trojan Reality kept, its uTLS fingerprint dropped
    let tr = o.proxy("tj-reality");
    assert!(tr.get("reality-opts").is_some());
    assert!(tr.get("client-fingerprint").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("tj-reality"),
        Some("client-fingerprint"),
        "VLESS only",
    );

    // dial options
    let td = o.proxy("tj-dial");
    for k in ["tfo", "mptcp", "ip-version", "routing-mark"] {
        assert!(td.get(k).is_none(), "{k}");
    }
    o.expect(
        Info,
        FieldDropped,
        &p("tj-dial"),
        Some("tfo"),
        "TCP Fast Open",
    );
    o.expect(Info, FieldDropped, &p("tj-dial"), Some("mptcp"), "MPTCP");
    o.expect(
        Warning,
        FieldDropped,
        &p("tj-dial"),
        Some("ip-version"),
        "per-proxy IP version",
    );
    o.expect(
        Warning,
        FieldDropped,
        &p("tj-dial"),
        Some("routing-mark"),
        "Stash has no routing marks",
    );
    o.expect(
        Warning,
        FieldDropped,
        &p("direct-if"),
        Some("routing-mark"),
        "Stash has no routing marks",
    );
    assert_eq!(s(o.proxy("direct-if"), "type"), Some("direct"));
    assert_eq!(s(o.proxy("direct-if"), "interface-name"), Some("en0"));

    // dialer-proxy chains: kept; interface-name cannot go with it
    let ch = o.proxy("chained");
    assert_eq!(s(ch, "dialer-proxy"), Some("tj-dial"));
    assert!(ch.get("interface-name").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("chained"),
        Some("interface-name"),
        "together with dialer-proxy",
    );
    assert!(o.proxy("via-dropped").get("dialer-proxy").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("via-dropped"),
        Some("dialer-proxy"),
        "\"tj-h2\" does not exist or was dropped; the proxy now connects directly",
    );

    // HTTP headers are a Stash option
    assert!(o.proxy("http-h").get("headers").is_some());

    // AnyTLS session pool
    for k in [
        "idle-session-check-interval",
        "idle-session-timeout",
        "min-idle-session",
    ] {
        o.expect(
            Warning,
            FieldDropped,
            &p("any-pool"),
            Some(k),
            "session pool",
        );
    }

    // Hysteria bandwidth in whole Mbps; unknown settings dropped
    let hy = o.proxy("hy1");
    assert_eq!(hy.get("up-speed").and_then(Value::as_u64), Some(1000));
    assert!(hy.get("down-speed").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("hy1"),
        Some("down"),
        "bandwidth \"fast\" not understood",
    );
    o.expect(
        Warning,
        FieldDropped,
        &p("hy1"),
        Some("recv-window-conn"),
        "receive window",
    );
    o.expect(
        Warning,
        FieldDropped,
        &p("hy1"),
        Some("recv-window"),
        "receive window",
    );
    let hm = o.proxy("hy2-mb");
    assert_eq!(hm.get("up-speed").and_then(Value::as_u64), Some(80));
    assert_eq!(s(hm, "obfs"), Some("gecko"));

    // TUIC v4
    let t4 = o.proxy("tuic4");
    assert_eq!(t4.get("version").and_then(Value::as_u64), Some(4));
    assert_eq!(s(t4, "token"), Some("t"));
    o.expect(
        Warning,
        FieldDropped,
        &p("tuic4"),
        Some("udp-relay-mode"),
        "UDP relay mode",
    );
    o.expect(
        Warning,
        FieldDropped,
        &p("tuic4"),
        Some("reduce-rtt"),
        "0-RTT",
    );
    o.expect(
        Warning,
        FieldDropped,
        &p("tuic4"),
        Some("heartbeat-interval"),
        "heartbeat",
    );

    // WireGuard spelling, allowed-ips, one peer
    let wg = o.proxy("wg-split");
    assert_eq!(s(wg, "preshared-key"), Some("s"));
    assert_eq!(wg.get("keepalive").and_then(Value::as_u64), Some(25));
    assert!(wg.get("pre-shared-key").is_none() && wg.get("allowed-ips").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("wg-split"),
        Some("allowed-ips"),
        "use rules to choose",
    );
    assert_eq!(s(o.proxy("wg-peers"), "public-key"), Some("K"));
    assert!(o.proxy("wg-peers").get("peers").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("wg-peers"),
        Some("peers"),
        "takes one peer; only the first was kept",
    );

    // mieru: transport repaired
    assert_eq!(s(o.proxy("mieru1"), "transport"), Some("TCP"));

    // proxy extras: Stash benchmark keys kept, mihomo-only ones dropped
    let ex = o.proxy("extra");
    assert_eq!(s(ex, "benchmark-url"), Some("http://cp.example.com"));
    assert!(ex.get("smux").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &p("extra"),
        Some("smux"),
        "Stash has no `smux` option for trojan",
    );
}

/// Stash has ECH on VMess only with TLS on. The input drops `ech-opts` from
/// a plain VMess node, so this goes through the IR directly.
#[test]
fn vmess_ech_needs_tls() {
    let (mut cfg, _) = parse(PROXIES, &Default::default()).unwrap();
    cfg.proxies.retain(|x| x.name == "vm-ech");
    cfg.proxies[0].tls.as_mut().unwrap().enabled = false;
    let mut d = submorph::Diagnostics::default();
    let out =
        submorph::target_by_id(TARGET)
            .unwrap()
            .render(&cfg, &ConvertOptions::default(), &mut d);
    assert!(!out.contains("ech-opts"), "{out}");
    assert!(d.items.iter().any(|x| x.location == p("vm-ech")
        && x.field.as_deref() == Some("ech-opts")
        && x.message.contains("Stash has no ECH for vmess")));
}

// ------------------------------------------------------------ general, groups, providers, rules, dns

const MISC: &str = r#"
mixed-port: 7890
port: 7891
socks-port: 7892
redir-port: 7893
tproxy-port: 7894
bind-address: "*"
find-process-mode: strict
interface-name: en0
routing-mark: 6666
mode: script
log-level: verbose
allow-lan: true
external-controller: 127.0.0.1:9090
geodata-mode: true
profile: {store-selected: true}
script:
  shortcuts:
    quic: network == 'udp' and dst_port == 443
http:
  mitm: [example.com]
hosts:
  multi.example: [1.1.1.1, 2.2.2.2]
tun:
  enable: true
  stack: mixed
sub-rules:
  sr1: ["DOMAIN,x.com,DIRECT"]
proxies:
  - {name: n1, type: trojan, server: a.example.com, port: 1, password: p}
  - {name: HK n2, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p}
  - {name: bad, type: vless, server: a.example.com, port: 1, uuid: 11111111-2222-3333-4444-555555555555, flow: weird, tls: true}
proxy-providers:
  prov1: {type: http, url: "https://example.com/p.yaml", interval: 3600, health-check: {enable: true, url: "https://cp.example.com/generate_204", interval: 300}, override: {udp: true}, header: {User-Agent: [x]}}
  prov2: {type: file, path: ./p2.yaml, health-check: {enable: true, interval: 60}}
  prov3: {type: inline, payload: [{name: x, type: ss, server: a, port: 1, cipher: aes-128-gcm, password: p}]}
proxy-groups:
  - {name: lb, type: load-balance, strategy: sticky-sessions, proxies: [n1], timeout: 5000}
  - {name: smart1, type: smart, proxies: [n1]}
  - {name: rel, type: relay, proxies: [n1, bad]}
  - {name: ut, type: url-test, proxies: [n1, REJECT-DROP, PASS, COMPATIBLE, ghost]}
  - {name: allf, type: select, include-all: true, filter: "HK", exclude-type: "ss|vmess|hysteria2", hidden: true, icon: "https://x.example.com/i.png", disable-udp: true, policy-priority: "n1:1"}
  - {name: allp, type: select, use: [prov1, prov3]}
  - {name: gone, type: select, proxies: [bad]}
rule-providers:
  inl: {type: inline, behavior: domain, payload: [a.com]}
  mrs-cls: {type: http, behavior: classical, format: mrs, url: "https://example.com/c.mrs"}
  weirdb: {type: http, behavior: weird, url: "https://example.com/w.yaml"}
  txt: {type: http, behavior: classical, format: text, url: "https://example.com/c.txt", proxy: n1, size-limit: 10, headers: {a: [b]}}
rules:
  - SCRIPT,quic,REJECT-DROP
  - SCRIPT,nosuch,DIRECT
  - RULE-SET,inl,DIRECT
  - RULE-SET,mrs-cls,n1
  - RULE-SET,weirdb,n1
  - RULE-SET,txt,n1
  - DST-PORT,80/443,n1
  - SRC-IP-CIDR,10.0.0.0/8,DIRECT
  - IP-CIDR,10.1.0.0/16,DIRECT,src
  - OR,((DOMAIN,a.com),(GEOSITE,google)),n1
  - NOT,((DOMAIN,b.com)),DIRECT
  - DOMAIN-WILDCARD,*.c.com,DIRECT
  - PROCESS-NAME-REGEX,.*chrome.*,n1
  - IN-PORT,7890,DIRECT
  - NETWORK,UDP,n1
  - SUB-RULE,(NETWORK,tcp),sr1
  - DOMAIN,d.com,PASS
  - DOMAIN,e.com,rel
  - GEOIP,CN,DIRECT,src
  - IP-ASN,13335,DIRECT
  - USER-AGENT,curl*,n1
  - URL-REGEX,^http://x,n1
  - PROTOCOL,quic,REJECT
  - IPSET,lan,DIRECT
  - MATCH,ut
dns:
  enable: false
  listen: 0.0.0.0:53
  enhanced-mode: redir-host
  use-hosts: true
  use-system-hosts: false
  respect-rules: true
  prefer-h3: true
  fake-ip-range6: fdfe::/64
  fake-ip-filter-mode: whitelist
  fake-ip-filter: ['geosite:cn', 'rule-set:txt', 'rule-set:nope', '+.lan']
  default-nameserver: [system, dns.google, "https://dns.google/dns-query", "8.8.8.8"]
  nameserver: ["https://1.1.1.1/dns-query#h3=true", "tls://8.8.8.8#n1", "quic://dns.adguard.com", "dhcp://en0", "https://doh.pub/dns-query#ecs=1.1.1.1/24"]
  fallback: ["sdns://abc"]
  direct-nameserver: [223.5.5.5]
  nameserver-policy:
    "+.a.com": ["1.1.1.1", "8.8.8.8"]
    "rule-set:txt": "1.1.1.1"
    "rule-set:nope": "1.1.1.1"
    "b.com": "sdns://x"
  fallback-filter: {geoip: true, geoip-code: CN, geosite: [gfw], ipcidr: [240.0.0.0/4]}
  proxy-server-nameserver-policy: {"a.com": 1.1.1.1}
  cache-algorithm: arc
"#;

#[test]
fn general_settings() {
    let o = run(MISC);
    for (k, why) in [
        ("mixed-port", "Stash manages this in the app"),
        ("redir-port", "Stash manages this in the app"),
        ("tproxy-port", "Stash manages this in the app"),
        ("bind-address", "Stash manages this in the app"),
        ("find-process-mode", "Stash manages this in the app"),
        ("interface-name", "no global outbound interface"),
        ("routing-mark", "no routing marks"),
        ("log-level", "unknown log level \"verbose\""),
    ] {
        assert!(o.doc.get(k).is_none(), "{k}");
        o.expect(Info, FieldDropped, "general", Some(k), why);
    }
    assert!(o.doc.get("mode").is_none());
    o.expect(
        Warning,
        FieldDropped,
        "general",
        Some("mode"),
        "Stash has no mode \"script\"",
    );
    for k in ["geodata-mode", "profile"] {
        assert!(o.doc.get(k).is_none());
        o.expect(Warning, FieldDropped, "general", Some(k), "mihomo-only");
    }
    // Clash-style keys Stash reads, and Stash's own sections
    for k in [
        "port",
        "socks-port",
        "allow-lan",
        "external-controller",
        "script",
        "http",
    ] {
        assert!(o.doc.get(k).is_some(), "{k} should be kept");
    }
    assert!(o.doc.get("tun").is_none());
    o.expect(Info, FieldDropped, "tun", None, "system VPN");
    // Stash maps a host to several addresses
    assert_eq!(
        o.section("hosts")
            .get("multi.example")
            .unwrap()
            .as_str_list(),
        ["1.1.1.1", "2.2.2.2"]
    );
    o.expect(
        Warning,
        Unsupported,
        "sub-rules \"sr1\"",
        None,
        "Stash has no sub-rules",
    );
    assert!(o.doc.get("sub-rules").is_none());
}

#[test]
fn groups() {
    let o = run(MISC);
    assert_references_resolve(&o);
    assert_nothing_silently_lost(MISC, &o);
    let lb = o.group("lb");
    assert_eq!(s(lb, "strategy"), Some("consistent-hashing"));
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
        "benchmark-timeout",
    );
    assert_eq!(s(o.group("smart1"), "type"), Some("smart"));

    // a relay whose hop was dropped is dropped, and so are rules using it
    assert!(!o.has_group("rel"));
    o.expect(Error, Unsupported, &g("rel"), None, "relay group dropped");
    o.expect(
        Warning,
        FieldDropped,
        &g("rel"),
        Some("proxies"),
        "member \"bad\" does not exist or was dropped",
    );
    o.expect(
        Error,
        Unsupported,
        "rule #18 (DOMAIN,e.com,rel)",
        None,
        "its policy \"rel\" does not exist or was dropped",
    );

    let ut = o.group("ut");
    assert_eq!(
        ut.get("proxies").unwrap().as_str_list(),
        ["n1", "REJECT-DROP"]
    );
    o.expect(
        Warning,
        FieldDropped,
        &g("ut"),
        Some("proxies"),
        "member PASS removed: Stash has no PASS policy",
    );
    o.expect(
        Warning,
        FieldDropped,
        &g("ut"),
        Some("proxies"),
        "member COMPATIBLE removed",
    );

    // include-all and filters stay dynamic; exclude-type uses full names
    let allf = o.group("allf");
    assert_eq!(allf.get("include-all").and_then(Value::as_bool), Some(true));
    assert_eq!(s(allf, "exclude-type"), Some("Shadowsocks|VMess|Hysteria2"));
    o.expect(
        Info,
        Repaired,
        &g("allf"),
        Some("exclude-type"),
        "full protocol names",
    );
    assert_eq!(allf.get("hidden").and_then(Value::as_bool), Some(true));
    assert!(s(allf, "icon").is_some());
    assert_eq!(s(allf, "policy-priority"), Some("n1:1"));
    assert!(allf.get("disable-udp").is_none());
    o.expect(
        Warning,
        FieldDropped,
        &g("allf"),
        Some("disable-udp"),
        "Stash has no `disable-udp` group setting",
    );

    // a group left with nothing gets DIRECT and says so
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
fn proxy_providers() {
    let o = run(MISC);
    let p1 = o.provider("proxy-providers", "prov1").unwrap();
    assert!(p1.get("type").is_none(), "Stash infers the type");
    assert_eq!(s(p1, "url"), Some("https://example.com/p.yaml"));
    assert_eq!(
        s(p1, "benchmark-url"),
        Some("https://cp.example.com/generate_204")
    );
    assert!(
        p1.get("headers").is_some(),
        "`header` is written as Stash `headers`"
    );
    assert!(p1.get("health-check").is_none() && p1.get("override").is_none());
    let loc = "proxy-provider \"prov1\"";
    o.expect(
        Info,
        Approximated,
        loc,
        Some("health-check"),
        "written as Stash benchmark-url",
    );
    o.expect(
        Warning,
        FieldDropped,
        loc,
        Some("override"),
        "Stash has no `override` setting",
    );
    o.expect(
        Info,
        Approximated,
        loc,
        None,
        "reads this provider's nodes at run time",
    );
    let p2 = o.provider("proxy-providers", "prov2").unwrap();
    assert_eq!(s(p2, "path"), Some("./p2.yaml"));
    o.expect(
        Info,
        FieldDropped,
        "proxy-provider \"prov2\"",
        Some("health-check"),
        "own schedule",
    );
    assert!(o.provider("proxy-providers", "prov3").is_none());
    // an inline provider is written into the config instead
    assert!(o.has_proxy("x"));
    o.expect(
        Info,
        Approximated,
        "proxy-provider \"prov3\"",
        None,
        "its 1 node(s) as of this conversion were written into the config",
    );
    assert_eq!(o.group("allp").get("use").unwrap().as_str_list(), ["prov1"]);
    assert_eq!(o.group("allp").get("proxies").unwrap().as_str_list(), ["x"]);
}

#[test]
fn rule_providers() {
    let o = run(MISC);
    assert_eq!(
        s(o.provider("rule-providers", "inl").unwrap(), "type"),
        Some("inline")
    );
    assert!(o.provider("rule-providers", "mrs-cls").is_none());
    o.expect(
        Error,
        Unsupported,
        "rule-provider \"mrs-cls\"",
        None,
        "MRS rule sets must be domain or ipcidr",
    );
    assert!(o.provider("rule-providers", "weirdb").is_none());
    o.expect(
        Error,
        Unsupported,
        "rule-provider \"weirdb\"",
        None,
        "Stash has no \"weird\" behavior",
    );
    let txt = o.provider("rule-providers", "txt").unwrap();
    assert!(txt.get("proxy").is_none() && txt.get("size-limit").is_none());
    assert!(txt.get("headers").is_some());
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
}

#[test]
fn rules() {
    let o = run(MISC);
    let rules = o.rules();
    for r in [
        "SCRIPT,quic,REJECT-DROP",
        "RULE-SET,inl,DIRECT",
        "RULE-SET,txt,n1",
        "DST-PORT,80/443,n1",
        // source IP rules are SRC-IP in Stash
        "SRC-IP,10.0.0.0/8,DIRECT",
        "SRC-IP,10.1.0.0/16,DIRECT",
        "OR,((DOMAIN,a.com),(GEOSITE,google)),n1",
        "NOT,((DOMAIN,b.com)),DIRECT",
        "DOMAIN-WILDCARD,*.c.com,DIRECT",
        "NETWORK,udp,n1",
        "IP-ASN,13335,DIRECT",
        "USER-AGENT,curl*,n1",
        "URL-REGEX,^http://x,n1",
        "PROTOCOL,quic,REJECT",
        "MATCH,ut",
    ] {
        assert!(rules.iter().any(|x| x == r), "{r} missing: {rules:?}");
    }
    assert!(!rules.iter().any(|r| r.starts_with("SRC-IP-CIDR")));
    let dropped = [
        (
            "rule #2 (SCRIPT,nosuch,DIRECT)",
            "SCRIPT shortcut \"nosuch\" is not defined",
        ),
        (
            "rule #4 (RULE-SET,mrs-cls,n1)",
            "its rule set \"mrs-cls\" does not exist or was dropped",
        ),
        (
            "rule #5 (RULE-SET,weirdb,n1)",
            "its rule set \"weirdb\" does not exist",
        ),
        (
            "rule #13 (PROCESS-NAME-REGEX,.*chrome.*,n1)",
            "no process regex rules",
        ),
        (
            "rule #14 (IN-PORT,7890,DIRECT)",
            "Stash has no IN-PORT rule",
        ),
        (
            "rule #16 (SUB-RULE,(NETWORK,tcp),sr1)",
            "Stash has no SUB-RULE",
        ),
        ("rule #17 (DOMAIN,d.com,PASS)", "Stash has no PASS policy"),
        (
            "rule #19 (GEOIP,CN,DIRECT,src)",
            "no source GEOIP/IP-ASN rules",
        ),
        ("rule #24 (IPSET,lan,DIRECT)", "Stash has no IPSET rule"),
    ];
    for (loc, why) in dropped {
        o.expect(Error, Unsupported, loc, None, why);
    }
    assert_eq!(
        rules.len(),
        25 - dropped.len() - 1 /* the rule to `rel` */
    );
}

#[test]
fn dns_settings() {
    let o = run(MISC);
    let dns = o.dns();
    o.expect(
        Warning,
        Approximated,
        "dns",
        Some("enable"),
        "cannot be turned off",
    );
    // respect-rules becomes Stash's follow-rule
    assert_eq!(dns.get("follow-rule").and_then(Value::as_bool), Some(true));
    assert!(dns.get("respect-rules").is_none());
    o.expect(
        Warning,
        Approximated,
        "dns",
        Some("respect-rules"),
        "follow-rule: true",
    );
    assert_eq!(
        dns.get("default-nameserver").unwrap().as_str_list(),
        ["system", "8.8.8.8"]
    );
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("default-nameserver"),
        "\"dns.google\" removed: Stash needs plain IP servers",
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
            "https://1.1.1.1/dns-query#h3=true",
            "tls://8.8.8.8",
            "quic://dns.adguard.com",
            "dhcp://en0",
            "https://doh.pub/dns-query"
        ]
    );
    o.expect(
        Warning,
        Approximated,
        "dns",
        Some("nameserver"),
        "`#n1` removed: Stash only understands `#h3=true`",
    );
    o.expect(
        Warning,
        Approximated,
        "dns",
        Some("nameserver"),
        "`#ecs=1.1.1.1/24` removed",
    );
    assert!(
        dns.get("fallback")
            .is_none_or(|f| f.as_str_list().is_empty())
    );
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("fallback"),
        "Stash has no sdns:// DNS servers",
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
        pol.get("+.a.com").unwrap().as_str_list(),
        ["1.1.1.1", "8.8.8.8"]
    );
    assert!(pol.get("rule-set:txt").is_some());
    assert!(pol.get("rule-set:nope").is_none() && pol.get("b.com").is_none());
    o.expect(
        Warning,
        Unsupported,
        "dns nameserver-policy \"rule-set:nope\"",
        None,
        "its rule set does not exist",
    );
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("nameserver-policy.b.com"),
        "sdns",
    );
    o.expect(
        Warning,
        Unsupported,
        "dns nameserver-policy \"b.com\"",
        None,
        "none of its servers are usable",
    );

    assert_eq!(
        dns.get("fake-ip-filter").unwrap().as_str_list(),
        ["geosite:cn", "rule-set:txt", "+.lan"]
    );
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("fake-ip-filter"),
        "\"rule-set:nope\" removed",
    );

    for (k, sev, why) in [
        ("fake-ip-range6", Warning, "no IPv6 fake-ip range"),
        ("fake-ip-filter-mode", Warning, "mode was \"whitelist\""),
        ("prefer-h3", Info, "no prefer-h3"),
        ("use-system-hosts", Info, "no use-system-hosts"),
        ("listen", Info, "no listen address"),
        (
            "enhanced-mode",
            Warning,
            "always answers apps with fake IPs",
        ),
        ("use-hosts", Info, "always uses `hosts`"),
        (
            "cache-algorithm",
            Warning,
            "no dns `cache-algorithm` setting",
        ),
    ] {
        assert!(dns.get(k).is_none(), "{k}");
        o.expect(sev, FieldDropped, "dns", Some(k), why);
    }
    let ff = dns.get("fallback-filter").unwrap();
    assert!(ff.get("geosite").is_none() && ff.get("geoip-code").is_some());
    o.expect(
        Warning,
        FieldDropped,
        "dns",
        Some("fallback-filter.geosite"),
        "geoip, geoip-code, ipcidr and domain only",
    );
    assert!(dns.get("proxy-server-nameserver-policy").is_some());
}

#[test]
fn target_aliases() {
    assert_eq!(submorph::target_by_id("Stash").unwrap().id(), "stash");
    assert_eq!(submorph::target_by_id("stash").unwrap().extension(), "yaml");
}

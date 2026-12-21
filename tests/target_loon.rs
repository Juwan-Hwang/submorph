//! Loon target and Loon input parser.

use submorph::diag::{Kind, Severity};
use submorph::input::loon;
use submorph::model::*;
use submorph::{ConvertOptions, Diagnostics, convert, target_by_id};

fn sample(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/bench/samples/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn loon_sample() -> String {
    std::fs::read_to_string(format!(
        "{}/tests/data/loon_sample.conf",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn ln(input: &str) -> submorph::Converted {
    convert(input, "loon", &ConvertOptions::default()).expect("conversion failed")
}

fn has(d: &Diagnostics, loc: &str, msg: &str) -> bool {
    d.items
        .iter()
        .any(|x| x.location.contains(loc) && x.message.contains(msg))
}

fn has_kind(d: &Diagnostics, loc: &str, kind: Kind) -> bool {
    d.items
        .iter()
        .any(|x| x.location.contains(loc) && x.kind == kind)
}

fn section<'a>(out: &'a str, name: &str) -> Vec<&'a str> {
    out.lines()
        .skip_while(|l| *l != format!("[{name}]"))
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .filter(|l| !l.is_empty())
        .collect()
}

/// The `[Proxy]` line for a node.
fn node<'a>(out: &'a str, name: &str) -> Option<&'a str> {
    section(out, "Proxy")
        .into_iter()
        .find(|l| l.starts_with(&format!("{name} = ")))
}

fn general<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    section(out, "General")
        .into_iter()
        .find_map(|l| l.strip_prefix(&format!("{key} = ")))
}

/// Parses Loon text the way the library would once the parser is wired in.
fn parse_loon(text: &str) -> (Config, Diagnostics) {
    let mut d = Diagnostics::default();
    let mut cfg = loon::parse(text, &mut d).expect("nothing parsed");
    let skipped = submorph::input::validate_proxies(&mut cfg, &mut d);
    submorph::input::fix_references(&mut cfg, &skipped, &mut d);
    (cfg, d)
}

/// Our own output must read back without an error.
fn reparses(out: &str) -> Config {
    assert!(loon::detect(out), "own output is not detected as Loon");
    let (c, d) = parse_loon(out);
    let bad: Vec<String> = d
        .items
        .iter()
        .filter(|x| x.severity == Severity::Error || x.kind == Kind::Invalid)
        .map(ToString::to_string)
        .collect();
    assert!(bad.is_empty(), "own output does not parse: {bad:?}");
    c
}

fn yaml(body: &str) -> String {
    format!("proxies:\n{body}")
}

fn proxy<'a>(c: &'a Config, name: &str) -> &'a Proxy {
    c.proxies
        .iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("no proxy {name:?}"))
}

fn group<'a>(c: &'a Config, name: &str) -> &'a Group {
    c.groups
        .iter()
        .find(|g| g.name == name)
        .unwrap_or_else(|| panic!("no group {name:?}"))
}

// ------------------------------------------------------------------ ids

#[test]
fn ids_and_aliases() {
    let t = target_by_id("loon").unwrap();
    assert_eq!(t.id(), "loon");
    assert_eq!(t.extension(), "conf");
    assert!(target_by_id("Loon").is_some());
    assert!(submorph::targets().iter().any(|t| t.id() == "loon"));
}

// ------------------------------------------------------------------ samples

#[test]
fn full_sample_protocols() {
    let r = ln(&sample("full.yaml"));
    let o = &r.output;
    let d = &r.diagnostics;
    let ss = node(o, "SS-2022 HK").unwrap();
    assert!(ss.starts_with(
        "SS-2022 HK = Shadowsocks,ss.example.com,8388,2022-blake3-aes-128-gcm,\"AAAAAAAAAAAAAAAAAAAAAA==\""
    ));
    assert!(ss.contains("udp=true"));
    assert!(
        node(o, "SS obfs JP")
            .unwrap()
            .contains("obfs-name=http,obfs-host=bing.com")
    );
    let vm = node(o, "VMess WS TLS").unwrap();
    assert!(vm.contains("VMess,vm.example.com,443,auto,\"11111111-2222-3333-4444-555555555555\""));
    assert!(vm.contains("transport=ws,path=/vmws?ed=2048,host=vm.example.com"));
    assert!(vm.contains("over-tls=true,sni=vm.example.com"));
    assert!(
        node(o, "VMess gRPC")
            .unwrap()
            .contains("transport=grpc,grpc-service-name=\"gunservice\"")
    );
    assert!(
        node(o, "VMess HTTP obfs")
            .unwrap()
            .contains("transport=http,path=/,host=www.bing.com")
    );
    let vl = node(o, "VLESS Reality Vision").unwrap();
    assert!(vl.contains("flow=xtls-rprx-vision"));
    assert!(
        vl.contains("public-key=\"cU8Zyhhd2KPM53Bth1s59kIkPBRb-D63eYMPCb_LDTQ\",short-id=0123abcd")
    );
    assert!(vl.contains("tls-profile=chrome"));
    assert!(
        node(o, "VLESS WS")
            .unwrap()
            .contains("transport=ws,path=/vlws")
    );
    assert!(
        node(o, "Trojan gRPC")
            .unwrap()
            .starts_with("Trojan gRPC = Trojan,tj.example.com,443,\"fakepass\",transport=grpc")
    );
    let hy = node(o, "Hysteria2 hop").unwrap();
    assert!(hy.contains("salamander-password=obfsfake"));
    assert!(hy.contains("server-ports=\"20000-30000\""));
    assert!(hy.contains("download-bandwidth=200"));
    assert!(
        node(o, "AnyTLS")
            .unwrap()
            .contains("AnyTLS,any.example.com,443,\"fakepass\",sni=any.example.com")
    );
    let wg = node(o, "WireGuard").unwrap();
    assert!(wg.contains("interface-ip=172.16.0.2,interface-ipv6=fd01::2"));
    assert!(wg.contains("peers=[{public-key=\"Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=\",allowed-ips=\"0.0.0.0/0,::/0\",endpoint=203.0.113.30:51820}]"));
    assert!(
        node(o, "SOCKS5")
            .unwrap()
            .contains("socks5,203.0.113.50,1080,u,\"p\"")
    );
    assert!(
        node(o, "HTTP TLS")
            .unwrap()
            .contains("https,203.0.113.51,443,u,\"p\"")
    );
    // nodes Loon cannot carry are reported, never silent
    for (n, why) in [
        ("SS v2ray-plugin", "v2ray-plugin"),
        ("VMess H2", "h2 transport"),
        ("TUIC v5", "TUIC"),
        ("SSH", "SSH"),
    ] {
        assert!(node(o, n).is_none());
        assert!(has(d, &format!("proxy \"{n}\""), why), "{n}");
    }
    // every node is written or reported
    let (cfg, _) = submorph::parse(&sample("full.yaml"), &Default::default()).unwrap();
    for p in &cfg.proxies {
        let written = node(o, &p.name).is_some();
        let reported = d
            .items
            .iter()
            .any(|x| x.location == format!("proxy {:?}", p.name) && x.severity == Severity::Error);
        assert!(written || reported, "{} silently lost", p.name);
    }
    reparses(o);
}

#[test]
fn full_sample_groups_rules_dns() {
    let r = ln(&sample("full.yaml"));
    let o = &r.output;
    let d = &r.diagnostics;
    let groups = section(o, "Proxy Group");
    assert!(groups.contains(&"节点选择 = select,自动选择,故障转移,负载均衡,香港,DIRECT"));
    assert!(
        groups
            .iter()
            .any(|l| l.starts_with("自动选择 = url-test,")
                && l.contains("interval=300,tolerance=50"))
    );
    assert!(groups.iter().any(|l| l.starts_with("故障转移 = fallback,")));
    assert!(
        groups
            .iter()
            .any(|l| l.starts_with("负载均衡 = load-balance,") && l.contains("algorithm=pcc"))
    );
    assert!(has(d, "group \"故障转移\"", "TUIC v5"));
    let rules = section(o, "Rule");
    assert_eq!(*rules.last().unwrap(), "FINAL,漏网之鱼");
    assert!(rules.contains(&"DOMAIN-SUFFIX,google.com,节点选择"));
    assert!(rules.contains(&"IP-CIDR6,fd00::/8,DIRECT,no-resolve"));
    assert!(rules.contains(&"GEOIP,CN,DIRECT"));
    assert!(
        rules
            .iter()
            .any(|l| l.starts_with("OR,((IP-CIDR,0.0.0.0/8,no-resolve)"))
    );
    assert!(
        rules
            .iter()
            .any(|l| l.contains("(PROTOCOL,UDP),(PROTOCOL,QUIC),(PROTOCOL,STUN)"))
    );
    let remote = section(o, "Remote Rule");
    assert!(
        remote
            .iter()
            .any(|l| l.contains("geosite/classical/openai.list,policy=自动选择"))
    );
    assert!(has(d, "GEOSITE,openai", "moved to [Remote Rule]"));
    assert!(has(d, "DOMAIN-REGEX", "no DOMAIN-REGEX"));
    assert!(has(d, "RULE-SET,ads", "binary mrs"));
    assert!(has(d, "RULE-SET,telegram-ip", "ipcidr-behaviour"));
    assert!(has(d, "GEOIP,LAN", "no LAN entry"));
    // DNS
    assert_eq!(general(o, "dns-server"), Some("223.5.5.5"));
    assert_eq!(
        general(o, "doh-server"),
        Some("https://dns.alidns.com/dns-query")
    );
    assert_eq!(
        general(o, "real-ip"),
        Some("*.lan,local,*.local,time.*.com")
    );
    assert_eq!(general(o, "hijack-dns"), Some("*:53"));
    assert_eq!(general(o, "ip-mode"), Some("dual"));
    assert!(has(d, "dns", "DNS over TLS is not supported"));
    assert!(has(d, "dns", "no fallback resolvers"));
    assert!(has(d, "dns", "\"geosite:cn\" not written"));
    assert!(
        node(o, "SS-2022 HK")
            .unwrap()
            .contains("server-dns=\"https://doh.pub/dns-query\"")
    );
    let host = section(o, "Host");
    assert!(host.contains(&"internal.example = server:\"10.0.0.53\""));
    assert!(host.contains(&"*.internal.example = server:\"10.0.0.53\""));
}

#[test]
fn other_samples_convert_and_reparse() {
    for f in [
        "full.json",
        "messy.yaml",
        "singbox.json",
        "links.txt",
        "links.b64",
    ] {
        let r = ln(&sample(f));
        assert!(!section(&r.output, "Proxy").is_empty(), "{f}");
        assert!(
            section(&r.output, "Rule")
                .last()
                .unwrap()
                .starts_with("FINAL,"),
            "{f}"
        );
        reparses(&r.output);
    }
    let r = ln(&sample("singbox.json"));
    assert!(has(&r.diagnostics, "SB TUIC", "TUIC"));
    assert!(has(&r.diagnostics, "SB VMess WS", "early data"));
    let r = ln(&sample("links.txt"));
    assert!(has(
        &r.diagnostics,
        "VLESS HTTPUpgrade",
        "httpupgrade transport"
    ));
    assert!(has(&r.diagnostics, "\"Hysteria\"", "Hysteria v1"));
    let r = ln(&sample("messy.yaml"));
    assert!(has(&r.diagnostics, "M10 tab", "renamed"));
    assert!(has(&r.diagnostics, "Empty", "DIRECT added"));
}

// ------------------------------------------------------------------ protocols

#[test]
fn protocol_details_and_diagnostics() {
    let r = ln(&yaml(
        r#"  - {name: rc4, type: ss, server: a, port: 1, cipher: "rc4-md5-bogus", password: p}
  - {name: ssr, type: ssr, server: a, port: 1, cipher: aes-256-cfb, password: p, protocol: auth_aes128_md5, protocol-param: "1:x", obfs: http_simple, obfs-param: b.com}
  - {name: ssr-bad, type: ssr, server: a, port: 1, cipher: aes-256-cfb, password: p, protocol: auth_chain_z, obfs: plain}
  - {name: vm-bad, type: vmess, server: a, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: zero}
  - {name: vl-flow, type: vless, server: a, port: 1, uuid: 11111111-2222-3333-4444-555555555555, flow: xtls-rprx-direct, tls: true}
  - {name: tj-xhttp, type: trojan, server: a, port: 1, password: p, network: xhttp, xhttp-opts: {path: "/x", mode: stream-one, no-grpc-header: true, bogus-key: 1}}
  - {name: snell3, type: snell, server: a, port: 1, psk: k, version: 3}
  - {name: snell4, type: snell, server: a, port: 1, psk: k, version: 4, obfs-opts: {mode: http, host: b.com}}
  - {name: mieru, type: mieru, server: a, port: 1, username: u, password: p, transport: TCP, port-range: "2-3", multiplexing: MULTIPLEXING_LOW}
  - {name: mieru-udp, type: mieru, server: a, port: 1, username: u, password: p, transport: UDP}
  - {name: hy1, type: hysteria, server: a, port: 1, auth-str: x, up: 1, down: 1}
  - {name: ws-hdr, type: vmess, server: a, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, network: ws, ws-opts: {path: /p, headers: {Host: h.com, X-A: b}, max-early-data: 2048}}
  - {name: fp, type: vless, server: a, port: 1, uuid: 11111111-2222-3333-4444-555555555555, tls: true, client-fingerprint: firefox, fingerprint: "AB:CD", ech-opts: {enable: true}, alpn: [h2]}
  - {name: edge, type: trojan, server: a, port: 1, password: p, client-fingerprint: edge, fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
  - {name: dial, type: ss, server: a, port: 1, cipher: aes-128-gcm, password: p, ip-version: ipv6-prefer, tfo: true, interface-name: en0, routing-mark: 3}
  - {name: http-hdr, type: http, server: a, port: 1, headers: {X-A: b}}
  - {name: ss-tls, type: ss, server: a, port: 1, cipher: aes-128-gcm, password: p, plugin: shadow-tls, plugin-opts: {host: c.com, password: x, version: 1}}
  - {name: "quote\"pw", type: trojan, server: a, port: 1, password: "a\"b"}
"#,
    ));
    let o = &r.output;
    let d = &r.diagnostics;
    assert!(has(d, "proxy \"rc4\"", "cipher"));
    assert!(
        node(o, "ssr").unwrap().contains(
            "protocol=auth_aes128_md5,protocol-param=1:x,obfs=http_simple,obfs-param=b.com"
        )
    );
    assert!(has(d, "proxy \"ssr-bad\"", "protocol"));
    assert!(has(d, "proxy \"vm-bad\"", "VMess security"));
    assert!(has(d, "proxy \"vl-flow\"", "flow"));
    let tx = node(o, "tj-xhttp").unwrap();
    assert!(tx.contains("transport=xhttp,path=\"/x\",xhttp-mode=stream-one"));
    assert!(tx.contains("xhttp-no-grpc-header=true"));
    assert!(has(d, "proxy \"tj-xhttp\"", "bogus-key"));
    assert!(has(d, "proxy \"snell3\"", "Snell v3"));
    assert!(
        node(o, "snell4")
            .unwrap()
            .contains("version=4,obfs=http,obfs-host=b.com")
    );
    assert!(node(o, "mieru").unwrap().contains("mieru,a,1,\"u\",\"p\""));
    assert!(has(d, "proxy \"mieru\"", "single port"));
    assert!(has(d, "proxy \"mieru-udp\"", "TCP only"));
    assert!(has(d, "proxy \"hy1\"", "Hysteria v1"));
    assert!(has(d, "proxy \"ws-hdr\"", "only sets the WebSocket Host"));
    assert!(has(d, "proxy \"ws-hdr\"", "early data"));
    assert!(has(d, "proxy \"fp\"", "no Loon tls-profile"));
    assert!(has(d, "proxy \"fp\"", "SHA-256"));
    assert!(has(d, "proxy \"fp\"", "ECH"));
    let e = node(o, "edge").unwrap();
    assert!(e.contains("tls-profile=chrome"));
    assert!(e.contains("tls-cert-sha256=0123456789abcdef"));
    assert!(has(d, "proxy \"edge\"", "closest TLS profile"));
    let dl = node(o, "dial").unwrap();
    assert!(dl.contains("fast-open=true") && dl.contains("ip-mode=prefer-v6"));
    assert!(has(d, "proxy \"dial\"", "interface-name, routing-mark"));
    assert!(has(d, "proxy \"http-hdr\"", "headers"));
    assert!(has(d, "proxy \"ss-tls\"", "ShadowTLS v1"));
    assert!(has(d, "quote", "double quote"));
    reparses(o);
}

#[test]
fn trojan_without_tls() {
    let (mut cfg, _) = submorph::parse(
        "proxies:\n  - {name: t, type: trojan, server: a, port: 1, password: p}\n  - {name: g, type: trojan, server: a, port: 1, password: p, network: grpc, grpc-opts: {grpc-service-name: s}}\n",
        &Default::default(),
    )
    .unwrap();
    for p in &mut cfg.proxies {
        p.tls = Some(Tls::default());
    }
    let mut d = Diagnostics::default();
    let o = target_by_id("loon")
        .unwrap()
        .render(&cfg, &ConvertOptions::default(), &mut d);
    assert!(node(&o, "t").is_none());
    assert!(has(&d, "proxy \"t\"", "without TLS"));
    assert!(node(&o, "g").unwrap().contains("over-tls=false"));
    let c = reparses(&o);
    assert!(!proxy(&c, "g").tls.as_ref().unwrap().enabled);
}

#[test]
fn vless_encryption_and_wireguard_peers() {
    let r = ln(&yaml(
        r#"  - {name: enc, type: vless, server: a, port: 1, uuid: 11111111-2222-3333-4444-555555555555, flow: xtls-rprx-vision, encryption: "mlkem768x25519plus.native.0rtt.100-111-1111.AAAA"}
  - name: wg2
    type: wireguard
    server: 2001:db8::1
    port: 51820
    ip: 10.0.0.2/32
    private-key: cHJpdmF0ZQ==
    public-key: cHVibGlj
    reserved: [1, 2, 3]
    dns: [1.1.1.1, 2606:4700::1111, 8.8.8.8]
    peers:
      - {server: b.example.com, port: 2, public-key: cGVlcjI=, allowed-ips: [10.1.0.0/16]}
      - {server: c.example.com}
"#,
    ));
    let o = &r.output;
    let e = node(o, "enc").unwrap();
    assert!(e.contains("flow=xtls-rprx-vision-udp443"));
    assert!(e.contains("encryption-mode=native,encryption-rtt=0rtt,encryption-public-keys=AAAA,encryption-padding=100-111-1111"));
    let w = node(o, "wg2").unwrap();
    assert!(w.contains("interface-ip=10.0.0.2,"));
    assert!(w.contains("endpoint=[2001:db8::1]:51820"));
    assert!(w.contains("reserved=[1,2,3]"));
    assert!(w.contains("dns=1.1.1.1,dnsv6=2606:4700::1111"));
    assert!(w.contains("endpoint=b.example.com:2"));
    assert!(has(&r.diagnostics, "wg2", "peer #3 dropped"));
    assert!(has(&r.diagnostics, "wg2", "one IPv4 and one IPv6"));
    // and back
    let c = reparses(o);
    match &proxy(&c, "enc").protocol {
        Protocol::Vless {
            encryption, flow, ..
        } => {
            assert_eq!(
                encryption.as_deref(),
                Some("mlkem768x25519plus.native.0rtt.100-111-1111.AAAA")
            );
            assert_eq!(flow.as_deref(), Some("xtls-rprx-vision"));
        }
        p => panic!("{p:?}"),
    }
    let w = proxy(&c, "wg2");
    assert_eq!(w.server, "2001:db8::1");
    match &w.protocol {
        Protocol::WireGuard(wg) => {
            assert_eq!(wg.reserved.as_deref(), Some(&[1u8, 2, 3][..]));
            assert_eq!(wg.extra_peers.len(), 1);
        }
        p => panic!("{p:?}"),
    }
}

#[test]
fn names_are_sanitized() {
    let r = ln(&yaml(
        r##"  - {name: "a,b=c", type: trojan, server: a, port: 1, password: p}
  - {name: "DIRECT", type: trojan, server: a, port: 1, password: p}
  - {name: "#hash", type: trojan, server: a, port: 1, password: p}
"##,
    ));
    let o = &r.output;
    assert!(node(o, "a，b＝c").is_some());
    assert!(node(o, "DIRECT 2").is_some());
    assert!(node(o, "_#hash").is_some());
    assert!(has_kind(&r.diagnostics, "a,b=c", Kind::Renamed));
    reparses(o);
}

// ------------------------------------------------------------------ groups and chains

#[test]
fn groups_chains_and_providers() {
    let r = ln(r#"
proxies:
  - {name: A, type: trojan, server: a, port: 1, password: p, udp: true}
  - {name: B, type: trojan, server: b, port: 1, password: p, udp: true, dialer-proxy: A}
  - {name: G, type: vmess, server: g, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, network: grpc, grpc-opts: {grpc-service-name: s}, dialer-proxy: A}
proxy-providers:
  sub: {type: http, url: "https://sub.example.com/x", interval: 3600, override: {udp: true, additional-prefix: "x"}}
  local: {type: file, path: ./p.yaml}
proxy-groups:
  - {name: Relay, type: relay, proxies: [A, B]}
  - {name: BadRelay, type: relay, proxies: [A, Sel]}
  - {name: Sel, type: select, proxies: [A, PASS, Gone, Flt], use: [local]}
  - {name: Flt, type: select, use: [sub], filter: "HK|SG", exclude-filter: "x"}
  - {name: Auto, type: url-test, proxies: [A], url: "https://t.example/204", interval: 300, timeout: 2000, lazy: true}
  - {name: LB, type: load-balance, proxies: [A], strategy: sticky-sessions}
  - {name: Odd, type: smart, proxies: [A]}
  - {name: Empty, type: select, proxies: [Gone2]}
rules:
  - MATCH,Sel
"#);
    let o = &r.output;
    let d = &r.diagnostics;
    let chains = section(o, "Proxy Chain");
    assert!(chains.contains(&"Relay = A,B hop,udp=true"));
    assert!(chains.contains(&"B = A,B hop,udp=true"));
    assert!(has(d, "group \"BadRelay\"", "relay dropped"));
    assert!(has(d, "proxy \"G\"", "gRPC"));
    let rp = section(o, "Remote Proxy");
    assert_eq!(
        rp,
        vec!["sub = https://sub.example.com/x,udp=true,enabled=true"]
    );
    assert!(has(
        d,
        "proxy-provider \"local\"",
        "file and inline providers"
    ));
    assert!(has(
        d,
        "proxy-provider \"sub\"",
        "override.additional-prefix"
    ));
    let rf = section(o, "Remote Filter");
    assert_eq!(rf.len(), 1);
    assert!(rf[0].starts_with(
        "Flt sub = NameRegex,sub,FilterKey=\"^(?=.*(?:(?:HK|SG)))(?!.*(?:(?:x))).*$\""
    ));
    let sel = section(o, "Proxy Group")
        .into_iter()
        .find(|l| l.starts_with("Sel = "))
        .unwrap();
    assert_eq!(sel, "Sel = select,A,Flt");
    assert!(section(o, "Proxy Group").contains(&"Flt = select,Flt sub"));
    assert!(has(d, "group \"Sel\"", "PASS"));
    assert!(has(d, "group \"Sel\"", "\"Gone\" removed"));
    assert!(has(d, "group \"Sel\"", "provider \"local\" was dropped"));
    assert!(has(d, "group \"Auto\"", "timeout"));
    assert!(has(d, "group \"Auto\"", "lazy"));
    assert!(has(d, "group \"LB\"", "PCC"));
    assert!(has(d, "group \"Odd\"", "written as select"));
    assert!(has(d, "group \"Empty\"", "DIRECT"));
    reparses(o);
}

// ------------------------------------------------------------------ rules and rule sets

#[test]
fn rules_and_rule_sets() {
    let r = ln(r#"
proxies:
  - {name: A, type: trojan, server: a, port: 1, password: p}
rule-providers:
  txt: {type: http, behavior: classical, format: text, url: "https://r.example/a.list"}
  yml: {type: http, behavior: classical, url: "https://r.example/a.yaml"}
  bm: {type: http, behavior: classical, url: "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/OpenAI/OpenAI.yaml"}
  geo: {type: http, behavior: ipcidr, format: mrs, url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs"}
  inl: {type: inline, behavior: domain, payload: ["+.inline.example", "x.example"]}
  nourl: {type: file, behavior: classical, path: ./x.list}
sub-rules:
  s1: ["DOMAIN,sub.example,A", "MATCH,DIRECT"]
rules:
  - RULE-SET,inl,A
  - RULE-SET,txt,A
  - RULE-SET,txt,DIRECT
  - RULE-SET,yml,A
  - RULE-SET,bm,A
  - RULE-SET,geo,DIRECT,no-resolve
  - RULE-SET,nourl,A
  - RULE-SET,missing,A
  - SUB-RULE,(NETWORK,udp),s1
  - SRC-IP-CIDR,10.0.0.0/8,DIRECT
  - IN-PORT,7890,DIRECT
  - UID,1000,DIRECT
  - DSCP,4,DIRECT
  - PROCESS-NAME-REGEX,.*,DIRECT
  - IP-SUFFIX,1.1.1.1/8,DIRECT
  - IP-CIDR,1.0.0.0/8,DIRECT,src
  - DOMAIN-WILDCARD,*.w.example,A
  - DST-PORT,80/443,A
  - NOT,((DOMAIN,n.example)),A
  - DOMAIN,pass.example,PASS
  - DOMAIN,gone.example,Nope
  - NETWORK,tcp,A
  - MATCH,A
  - DOMAIN,after.example,A
"#);
    let o = &r.output;
    let d = &r.diagnostics;
    let rules = section(o, "Rule");
    assert!(rules.contains(&"DOMAIN-SUFFIX,inline.example,A"));
    assert!(rules.contains(&"DOMAIN,x.example,A"));
    assert!(rules.contains(
        &"AND,((OR,((PROTOCOL,UDP),(PROTOCOL,QUIC),(PROTOCOL,STUN))),(DOMAIN,sub.example)),A"
    ));
    assert!(rules.contains(&"OR,((PROTOCOL,UDP),(PROTOCOL,QUIC),(PROTOCOL,STUN)),DIRECT"));
    assert!(rules.contains(&"GEOIP,CN,DIRECT,no-resolve"));
    assert!(rules.contains(&"DOMAIN-WILDCARD,*.w.example,A"));
    assert!(rules.contains(&"OR,((DEST-PORT,80),(DEST-PORT,443)),A"));
    assert!(rules.contains(&"NOT,((DOMAIN,n.example)),A"));
    assert!(rules.contains(&"OR,((PROTOCOL,TCP),(PROTOCOL,HTTP),(PROTOCOL,HTTPS)),A"));
    assert_eq!(*rules.last().unwrap(), "FINAL,A");
    let remote = section(o, "Remote Rule");
    assert!(remote.contains(&"https://r.example/a.list,policy=A,tag=txt,enabled=true"));
    assert!(
        remote
            .iter()
            .any(|l| l.contains("/rule/Loon/OpenAI/OpenAI.list,policy=A"))
    );
    assert!(has(d, "RULE-SET,inl", "inlined"));
    assert!(has(d, "RULE-SET,txt,DIRECT", "already used"));
    assert!(has(d, "RULE-SET,yml", "YAML"));
    assert!(has(d, "RULE-SET,nourl", "no URL"));
    assert!(has(d, "RULE-SET,missing", "does not exist"));
    assert!(has(d, "SRC-IP-CIDR", "SRC-IP-CIDR"));
    assert!(has(d, "IN-PORT", "inbound"));
    assert!(has(d, "UID", "UID"));
    assert!(has(d, "DSCP", "DSCP"));
    assert!(has(d, "PROCESS-NAME-REGEX", "wildcards"));
    assert!(has(d, "IP-SUFFIX", "IP-SUFFIX"));
    assert!(has(d, "IP-CIDR,1.0.0.0/8,DIRECT,src", "source address"));
    assert!(has(d, "DOMAIN-WILDCARD", "1008"));
    assert!(has(d, "pass.example", "PASS"));
    assert!(has(d, "gone.example", "Nope"));
    assert!(has(d, "MATCH,A", "never reachable"));
    assert!(has(d, "RULE-SET,txt,A", "moved to [Remote Rule]"));
    let c = reparses(o);
    // remote rules come back as rule providers, after the local rules
    assert!(
        c.rule_providers
            .iter()
            .any(|p| p.url.as_deref() == Some("https://r.example/a.list"))
    );
    let n = c.rules.len();
    assert_eq!(c.rules[n - 1].matcher, Matcher::Match);
    assert!(matches!(c.rules[n - 2].matcher, Matcher::RuleSet(_)));
}

#[test]
fn rule_set_inlined_from_supplied_content_and_no_match() {
    let input = r#"
proxies:
  - {name: A, type: trojan, server: a, port: 1, password: p}
rule-providers:
  ads: {type: http, behavior: domain, format: mrs, url: "https://x.example/ads.mrs"}
rules:
  - RULE-SET,ads,REJECT
  - DOMAIN,a.example,A
"#;
    let opts = ConvertOptions {
        provider_contents: vec![("ads".into(), "+.ads.example\nbad..line,\n".into())],
        ..Default::default()
    };
    let r = convert(input, "loon", &opts).unwrap();
    let rules = section(&r.output, "Rule");
    assert_eq!(rules[0], "DOMAIN-SUFFIX,ads.example,REJECT");
    assert_eq!(*rules.last().unwrap(), "FINAL,DIRECT");
    assert!(has(&r.diagnostics, "rules", "added FINAL,DIRECT"));
}

// ------------------------------------------------------------------ dns, general, tun, hosts

#[test]
fn dns_general_tun_hosts() {
    let r = ln(r#"
mixed-port: 7890
allow-lan: true
mode: global
redir-port: 7892
external-controller: 127.0.0.1:9090
ipv6: false
custom-top: 1
dns:
  enable: false
  enhanced-mode: redir-host
  default-nameserver: [system, "dhcp://en0"]
  nameserver: ["https://a.example/dns-query#h3=true", "quic://b.example", "tcp://1.1.1.1", "dns.google", "https://c.example/dns-query#skip-cert-verify=true"]
  direct-nameserver: [1.1.1.1]
  fake-ip-filter-mode: whitelist
  fake-ip-filter: [x.example]
  nameserver-policy:
    "+.corp.example,rule-set:x": [10.0.0.53, "tls://bad"]
  respect-rules: true
tun:
  enable: true
  stack: gvisor
  mtu: 9000
  dns-hijack: ["tcp://any:53", "any:53"]
  route-address: [0.0.0.0/1]
  route-exclude-address: [10.0.0.0/8]
hosts:
  "+.h.example": [1.2.3.4, 5.6.7.8]
  "one.example": 9.9.9.9
proxies:
  - {name: A, type: trojan, server: a, port: 1, password: p}
"#);
    let o = &r.output;
    let d = &r.diagnostics;
    assert_eq!(general(o, "ip-mode"), Some("v4-only"));
    assert_eq!(general(o, "dns-server"), Some("system"));
    assert_eq!(general(o, "doh3-server"), Some("h3://a.example/dns-query"));
    assert_eq!(general(o, "doq-server"), Some("quic://b.example"));
    assert_eq!(
        general(o, "doh-server"),
        Some("https://c.example/dns-query")
    );
    assert_eq!(general(o, "allow-wifi-access"), Some("true"));
    assert_eq!(general(o, "wifi-access-http-port"), Some("7890"));
    assert_eq!(general(o, "hijack-dns"), Some("*:53"));
    assert_eq!(general(o, "bypass-tun"), Some("10.0.0.0/8"));
    assert!(general(o, "real-ip").is_none());
    assert!(has(d, "dns", "DHCP DNS is written as Loon's `system`"));
    assert!(has(d, "dns", "DNS over TCP"));
    assert!(has(d, "dns", "must be IP addresses"));
    assert!(has(d, "dns", "skip-cert-verify=true"));
    assert!(has(d, "dns", "separate resolver for direct"));
    assert!(has(d, "dns", "whitelist mode"));
    assert!(has(d, "dns", "\"rule-set:x\" not written"));
    assert!(has(d, "dns", "tls://bad"));
    assert!(has(d, "dns", "respect-rules"));
    assert!(has(d, "dns", "disabled"));
    assert!(has(d, "dns", "redir-host"));
    assert!(has(d, "tun", "include-tun"));
    assert!(has(d, "tun", "stack, mtu"));
    assert!(has(d, "general", "mode \"global\""));
    assert!(has(d, "general", "redir-port"));
    assert!(has(d, "general", "custom-top"));
    let host = section(o, "Host");
    assert!(host.contains(&"corp.example = server:\"10.0.0.53\""));
    assert!(host.contains(&"*.h.example = \"1.2.3.4,5.6.7.8\""));
    assert!(host.contains(&"h.example = \"1.2.3.4,5.6.7.8\""));
    assert!(host.contains(&"one.example = 9.9.9.9"));
    let c = reparses(o);
    // `x` + `*.x` with the same value folds back to `+.x`
    assert!(
        c.hosts
            .iter()
            .any(|(k, v)| k == "+.h.example" && v.len() == 2)
    );
    let dns = c.dns.unwrap();
    assert!(
        dns.nameserver
            .contains(&"https://a.example/dns-query#h3=true".to_string())
    );
    assert!(
        dns.nameserver_policy
            .iter()
            .any(|(k, _)| k == "+.corp.example")
    );
}

// ------------------------------------------------------------------ round trip

#[test]
fn render_parse_round_trip() {
    let (src, _) = submorph::parse(&sample("full.yaml"), &Default::default()).unwrap();
    let out = ln(&sample("full.yaml")).output;
    let back = reparses(&out);
    for p in &back.proxies {
        let Some(s) = src.proxies.iter().find(|x| x.name == p.name) else {
            panic!("unexpected node {}", p.name);
        };
        assert_eq!(p.server, s.server, "{}", p.name);
        assert_eq!(p.port, s.port, "{}", p.name);
        assert_eq!(
            p.protocol.clash_type(),
            s.protocol.clash_type(),
            "{}",
            p.name
        );
        assert_eq!(
            p.transport.as_ref().map(Transport::name),
            s.transport.as_ref().map(Transport::name),
            "{}",
            p.name
        );
        let tls_on = |x: &Proxy| x.tls.as_ref().is_some_and(|t| t.enabled);
        assert_eq!(tls_on(p), tls_on(s), "{}", p.name);
        let sni = |x: &Proxy| x.tls.as_ref().and_then(|t| t.sni.clone());
        assert_eq!(sni(p), sni(s), "{}", p.name);
        let secret = |x: &Proxy| match &x.protocol {
            Protocol::Shadowsocks { password, .. }
            | Protocol::Trojan { password }
            | Protocol::Hysteria2 { password, .. }
            | Protocol::AnyTls { password, .. } => Some(password.clone()),
            Protocol::Vmess { uuid, .. } | Protocol::Vless { uuid, .. } => Some(uuid.clone()),
            Protocol::WireGuard(w) => Some(w.private_key.clone()),
            _ => None,
        };
        assert_eq!(secret(p), secret(s), "{}", p.name);
        assert_eq!(
            p.tls.as_ref().and_then(|t| t.reality.clone()),
            s.tls.as_ref().and_then(|t| t.reality.clone()),
            "{}",
            p.name
        );
    }
    assert_eq!(back.proxies.len(), 13);
    // groups keep names, kinds and members
    for g in &back.groups {
        let s = src.groups.iter().find(|x| x.name == g.name).unwrap();
        assert_eq!(g.kind.clash_type(), s.kind.clash_type(), "{}", g.name);
        if s.include_all || s.filter.is_some() {
            // expanded offline: every written member passes the filter
            assert!(!g.members.is_empty(), "{}", g.name);
            continue;
        }
        let alive: Vec<&String> = s
            .members
            .iter()
            .filter(|m| {
                back.proxies.iter().any(|p| &p.name == *m)
                    || back.groups.iter().any(|x| &x.name == *m)
                    || *m == "DIRECT"
            })
            .collect();
        assert_eq!(g.members.iter().collect::<Vec<_>>(), alive, "{}", g.name);
    }
    assert_eq!(back.groups.len(), src.groups.len());
    // NETWORK and GEOIP,LAN come back from Loon's spelling
    let and = back.rules.iter().find(|r| r.target == "REJECT").unwrap();
    assert_eq!(
        and.matcher,
        Matcher::And(vec![
            Matcher::DomainSuffix("example.org".into()),
            Matcher::Network("udp".into())
        ])
    );
    assert!(
        back.rules
            .iter()
            .any(|r| r.matcher == Matcher::Geoip("LAN".into()))
    );
    assert_eq!(back.rules.last().unwrap().target, "漏网之鱼");
    // node DNS comes back as proxy-server-nameserver
    assert_eq!(
        back.dns.as_ref().unwrap().proxy_server_nameserver,
        vec!["https://doh.pub/dns-query"]
    );
    // and a second pass is stable
    let again = target_by_id("loon").unwrap().render(
        &back,
        &ConvertOptions::default(),
        &mut Diagnostics::default(),
    );
    assert_eq!(section(&again, "Proxy"), section(&out, "Proxy"));
    assert_eq!(section(&again, "Proxy Group"), section(&out, "Proxy Group"));
}

// ------------------------------------------------------------------ input parser

#[test]
fn input_detection() {
    assert!(loon::detect(&loon_sample()));
    assert!(loon::detect("[Proxy Chain]\nc = a,b\n"));
    assert!(loon::detect(
        "n = Shadowsocks,1.2.3.4,443,aes-128-gcm,\"p\"\n"
    ));
    assert!(loon::detect("n = trojan,1.2.3.4,443,\"p\",sni=x\n"));
    assert!(loon::detect(
        "[General]\ndoh-server = https://x/dns-query\n"
    ));
    // Surge, Quantumult X and Clash are not Loon
    assert!(!loon::detect(
        "[Proxy]\nn = trojan, 1.2.3.4, 443, password=p, sni=x\n"
    ));
    assert!(!loon::detect(
        "[Proxy]\nn = ss, 1.2.3.4, 443, encrypt-method=aes-128-gcm, password=p\n"
    ));
    assert!(!loon::detect(
        "[server_local]\nshadowsocks=1.2.3.4:443, method=aes-128-gcm, password=p, tag=n\n"
    ));
    assert!(!loon::detect(&sample("full.yaml")));
    assert!(!loon::detect(&sample("links.txt")));
}

#[test]
fn input_protocols() {
    let (c, d) = parse_loon(&loon_sample());
    let ss = proxy(&c, "SS");
    match &ss.protocol {
        Protocol::Shadowsocks {
            cipher, password, ..
        } => {
            assert_eq!(cipher, "aes-128-gcm");
            assert_eq!(password, "pass=word");
        }
        p => panic!("{p:?}"),
    }
    assert_eq!(ss.udp, Some(true));
    assert_eq!(ss.dial.tfo, Some(false));
    assert!(
        matches!(&proxy(&c, "SS-Obfs").protocol, Protocol::Shadowsocks { plugin: Some(SsPlugin::Obfs { mode, host: Some(h) }), .. } if mode == "tls" && h == "www.example.com")
    );
    assert!(matches!(
        &proxy(&c, "SS-ShadowTLS").protocol,
        Protocol::Shadowsocks {
            plugin: Some(SsPlugin::ShadowTls { version: 3, .. }),
            udp_over_tcp: Some(true),
            ..
        }
    ));
    assert!(
        matches!(&proxy(&c, "SSR").protocol, Protocol::ShadowsocksR { protocol, obfs, .. } if protocol == "auth_aes128_sha1" && obfs == "tls1.2_ticket_auth")
    );
    assert!(
        matches!(&proxy(&c, "HTTP").protocol, Protocol::Http { user: Some(u), .. } if u == "user")
    );
    let h = proxy(&c, "HTTPS-NoAuth");
    assert!(matches!(
        &h.protocol,
        Protocol::Http {
            user: None,
            password: None,
            ..
        }
    ));
    let t = h.tls.as_ref().unwrap();
    assert!(t.enabled && t.insecure == Some(true) && t.sni.as_deref() == Some("h.example.com"));
    assert!(
        matches!(&proxy(&c, "SOCKS5").protocol, Protocol::Socks5 { user: Some(u), password: Some(p) } if u == "user" && p == "fakepass")
    );
    assert!(proxy(&c, "SOCKS5-TLS").tls.as_ref().unwrap().enabled);
    let vm = proxy(&c, "VMess-WS");
    assert!(
        matches!(&vm.transport, Some(Transport::Ws { path, host: Some(h), .. }) if path == "/ws" && h == "cdn.example.com")
    );
    assert_eq!(vm.tls.as_ref().unwrap().utls.as_deref(), Some("chrome"));
    assert!(
        matches!(&proxy(&c, "VMess-gRPC").transport, Some(Transport::Grpc { service_name }) if service_name == "vmess-grpc")
    );
    assert!(
        matches!(&proxy(&c, "VMess-HTTP").transport, Some(Transport::Http { paths, hosts, .. }) if paths == &["/"] && hosts == &["www.bing.com"])
    );
    let vl = proxy(&c, "VLESS-Reality");
    assert!(
        matches!(&vl.protocol, Protocol::Vless { flow: Some(f), .. } if f == "xtls-rprx-vision")
    );
    let r = vl.tls.as_ref().unwrap().reality.as_ref().unwrap();
    assert_eq!(r.short_id, "0123abcd");
    let vx = proxy(&c, "VLESS-XHTTP");
    match &vx.transport {
        Some(Transport::Xhttp {
            path, mode, raw, ..
        }) => {
            assert_eq!(path, "/xhttp?a=1,2");
            assert_eq!(mode.as_deref(), Some("stream-one"));
            assert!(
                raw.get("reuse-settings")
                    .and_then(|r| r.get("max-connections"))
                    .is_some()
            );
        }
        t => panic!("{t:?}"),
    }
    assert_eq!(vx.tls.as_ref().unwrap().alpn, vec!["h2", "http/1.1"]);
    let tj = proxy(&c, "Trojan-WS");
    assert!(tj.tls.as_ref().unwrap().enabled);
    assert!(matches!(&tj.transport, Some(Transport::Ws { .. })));
    let hy = proxy(&c, "Hysteria2");
    match &hy.protocol {
        Protocol::Hysteria2 {
            ports,
            hop_interval,
            obfs,
            down,
            ..
        } => {
            assert_eq!(ports.as_deref(), Some("20000-20100"));
            assert_eq!(*hop_interval, Some(30));
            assert_eq!(obfs.as_deref(), Some("salamander"));
            assert_eq!(down.as_deref(), Some("100 Mbps"));
        }
        p => panic!("{p:?}"),
    }
    assert!(matches!(
        &proxy(&c, "AnyTLS").protocol,
        Protocol::AnyTls {
            idle_session_timeout: Some(30),
            ..
        }
    ));
    assert!(has(&d, "proxy \"AnyTLS\"", "max-stream-count"));
    let wg = proxy(&c, "WireGuard");
    assert_eq!((wg.server.as_str(), wg.port), ("wg.example.com", 51820));
    assert!(
        matches!(&wg.protocol, Protocol::WireGuard(w) if w.reserved.as_deref() == Some(&[1u8, 2, 3][..]) && w.keepalive == Some(45))
    );
    assert!(
        matches!(&proxy(&c, "Snell").protocol, Protocol::Snell { version: Some(4), obfs_mode: Some(m), .. } if m == "http")
    );
    assert!(
        matches!(&proxy(&c, "Mieru").protocol, Protocol::Mieru { user, .. } if user == "alice")
    );
    assert!(has(&d, "proxy \"Tailscale\"", "no equivalent"));
    assert!(has(&d, "proxy \"SS\"", "block-quic"));
    assert!(has(&d, "proxy \"HTTP\"", "always-use-connect"));
}

#[test]
fn input_groups_filters_chains_providers() {
    let (c, d) = parse_loon(&loon_sample());
    let p = group(&c, "Proxy");
    assert_eq!(
        p.members,
        vec![
            "Auto", "Fallback", "LB", "HK", "JP", "Picked", "SS", "Chain", "DIRECT"
        ]
    );
    assert_eq!(p.use_providers, vec!["Subs"]);
    assert_eq!(p.icon.as_deref(), Some("network.system"));
    let a = group(&c, "Auto");
    assert_eq!(a.kind, GroupKind::UrlTest);
    // proxy-test-url fills groups without their own url
    assert_eq!(
        a.url.as_deref(),
        Some("http://www.gstatic.com/generate_204")
    );
    assert_eq!((a.interval, a.tolerance), (Some(600), Some(50)));
    assert_eq!(group(&c, "Fallback").timeout, Some(3000));
    assert_eq!(
        group(&c, "LB").kind,
        GroupKind::LoadBalance {
            strategy: Some("round-robin".into())
        }
    );
    assert_eq!(group(&c, "Wifi").members, vec!["Proxy", "DIRECT"]);
    assert!(has(&d, "group \"Wifi\"", "SSID"));
    assert_eq!(group(&c, "Ads").members, vec!["REJECT", "DIRECT"]);
    let hk = group(&c, "HK");
    assert_eq!(hk.use_providers, vec!["Subs"]);
    assert_eq!(hk.filter.as_deref(), Some("(?i)(HK|香港)"));
    assert_eq!(group(&c, "JP").filter.as_deref(), Some("JP"));
    assert!(group(&c, "Picked").filter.is_none());
    assert!(has(&d, "group \"Picked\"", "NodeSelect"));
    // built-in PROXY used by a rule becomes a group
    assert!(group(&c, "PROXY").include_all);
    // proxy chain: a copy of the last hop dialing through the first
    let ch = proxy(&c, "Chain");
    assert_eq!(ch.server, "h.example.com");
    assert_eq!(ch.dial.detour.as_deref(), Some("SS"));
    // subscription
    let (name, v) = &c.proxy_providers[0];
    assert_eq!(name, "Subs");
    assert_eq!(
        v.get("url").and_then(|x| x.as_string()).as_deref(),
        Some("https://sub.example.com/loon?token=abc")
    );
    assert_eq!(
        v.get("override")
            .and_then(|o| o.get("udp"))
            .and_then(|x| x.as_bool()),
        Some(true)
    );
    assert!(has(
        &d,
        "proxy-provider \"Subs\"",
        "format that client reads"
    ));
}

#[test]
fn input_rules_dns_hosts() {
    let (c, d) = parse_loon(&loon_sample());
    let targets: Vec<(&Matcher, &str)> = c
        .rules
        .iter()
        .map(|r| (&r.matcher, r.target.as_str()))
        .collect();
    assert!(targets.contains(&(
        &Matcher::DomainWildcard("*.cdn?.example.net".into()),
        "Proxy"
    )));
    assert!(targets.contains(&(&Matcher::IpAsn("13335".into()), "Proxy")));
    assert!(targets.contains(&(&Matcher::DstPort("22".into()), "DIRECT")));
    assert!(targets.contains(&(&Matcher::Network("udp".into()), "Proxy")));
    assert!(targets.contains(&(
        &Matcher::And(vec![
            Matcher::Network("udp".into()),
            Matcher::DstPort("443".into())
        ]),
        "REJECT"
    )));
    assert!(targets.contains(&(
        &Matcher::And(vec![
            Matcher::Network("udp".into()),
            Matcher::DstPort("443".into())
        ]),
        "REJECT-DROP"
    )));
    assert!(targets.contains(&(&Matcher::DomainSuffix("ads.example.com".into()), "REJECT")));
    assert!(
        c.rules
            .iter()
            .any(|r| r.matcher == Matcher::IpCidr("2001:db8::/32".into()) && r.no_resolve)
    );
    assert!(has(&d, "PROTOCOL,QUIC", "UDP to port 443"));
    assert!(has(&d, "PROTOCOL,STUN", "cannot be expressed"));
    assert!(has(&d, "URL-REGEX", "HTTP inspection"));
    assert!(has(&d, "USER-AGENT", "HTTP inspection"));
    assert!(has(&d, "REJECT-DICT", "written as REJECT"));
    // remote rules after local rules, then FINAL
    let n = c.rules.len();
    assert_eq!(c.rules[n - 1].matcher, Matcher::Match);
    assert_eq!(c.rules[n - 1].target, "Final");
    assert_eq!(c.rules[n - 3].matcher, Matcher::RuleSet("CN".into()));
    assert_eq!(c.rules[n - 2].matcher, Matcher::RuleSet("AI".into()));
    assert_eq!(c.rule_providers.len(), 2);
    assert_eq!(c.rule_providers[0].behavior, "classical");
    assert_eq!(c.rule_providers[0].format.as_deref(), Some("text"));
    assert!(has(&d, "remote rule Off", "disabled"));
    // DNS
    let dns = c.dns.as_ref().unwrap();
    assert_eq!(
        dns.nameserver,
        vec![
            "https://dns.alidns.com/dns-query",
            "https://doh.pub/dns-query",
            "quic://dns.adguard-dns.com:853",
            "https://dns.google/dns-query#h3=true"
        ]
    );
    assert_eq!(
        dns.default_nameserver,
        vec!["223.5.5.5", "[2001:4860:4860::8888]:53"]
    );
    assert_eq!(
        dns.fake_ip_filter,
        vec!["+.apple.com", "+.icloud.com", "lan"]
    );
    assert!(
        dns.nameserver_policy
            .contains(&("corp.example".into(), vec!["10.0.0.53".into()]))
    );
    assert!(
        dns.nameserver_policy
            .contains(&("+.corp.example".into(), vec!["10.0.0.53".into()]))
    );
    assert!(dns.nameserver_policy.contains(&(
        "+.doh.example".into(),
        vec!["https://dns.alidns.com/dns-query".into()]
    )));
    assert_eq!(c.general.ipv6, Some(true));
    assert_eq!(c.general.allow_lan, Some(false));
    assert_eq!(
        (c.general.http_port, c.general.socks_port),
        (Some(7222), Some(7221))
    );
    let tun = c.tun.as_ref().unwrap();
    assert_eq!(tun.dns_hijack, vec!["any:53"]);
    assert_eq!(
        tun.route_exclude_address,
        vec!["10.0.0.0/8", "192.168.0.0/16"]
    );
    assert!(has(&d, "general", "skip-proxy, interface-mode"));
    // hosts
    assert!(
        c.hosts
            .contains(&("fixed.example.com".into(), vec!["192.0.2.20".into()]))
    );
    assert!(c.hosts.contains(&(
        "multi.example.com".into(),
        vec!["192.0.2.21".into(), "192.0.2.22".into()]
    )));
    assert!(c.hosts.contains(&(
        "alias.example.com".into(),
        vec!["origin.example.com".into()]
    )));
    assert!(has(&d, "hosts", "use-in-proxy"));
    assert!(has(&d, "hosts", "per-Wi-Fi"));
    assert!(has(&d, "hosts", "per-domain IP mode"));
    assert!(has(&d, "[rewrite]", "out of scope"));
    assert!(has(&d, "[mitm]", "out of scope"));
}

#[test]
fn input_converts_to_other_targets() {
    let mut text = loon_sample();
    // sing-box predefined hosts take addresses only
    text = text
        .lines()
        .filter(|l| !l.starts_with("alias.example.com"))
        .collect::<Vec<_>>()
        .join("\n");
    let (c, _) = parse_loon(&text);
    for t in ["mihomo", "sing-box", "loon"] {
        let mut d = Diagnostics::default();
        let out = target_by_id(t)
            .unwrap()
            .render(&c, &ConvertOptions::default(), &mut d);
        assert!(!out.is_empty(), "{t}");
    }
    // the mihomo output is a Clash document the Clash reader accepts
    let mut d = Diagnostics::default();
    let y = target_by_id("mihomo")
        .unwrap()
        .render(&c, &ConvertOptions::default(), &mut d);
    let (back, _) = submorph::parse(&y, &Default::default()).unwrap();
    assert_eq!(back.proxies.len(), c.proxies.len());
    assert_eq!(back.groups.len(), c.groups.len());
    assert_eq!(back.rules.len(), c.rules.len());
}

#[test]
fn input_loose_real_world_forms() {
    let text = "[General]\ndoh-server = https://a.example/dns-query, https://b.example/dns-query\n\n[Proxy]\n\
n1 = https,203.0.113.9,443,over-tls=true,sni=\"x.example\",skip-cert-verify=true\n\
n2 = socks5,203.0.113.9,1080,\"u\",\"p\",udp=true\n\
n3 = socks5,203.0.113.9,1081,udp=true\n\
n4 = trojan,t.example,443,\"p=w\",transport=tcp,over-tls=true,sni=\"t.example\",skip-cert-verify=true,udp=true\n\
n5 = VLESS,v.example,443,\"11111111-2222-3333-4444-555555555555\",transport=ws,path=\"/a,b\",host=\"h.example\",over-tls=true,sni=\"v.example\",public-key=\"k\",short-id=ab,udp=true\n\
n6 = https,203.0.113.9,443,\"u\",\"p\",over-tls=true,sni=\"x.example\"\n\
trojan://pw@l.example:443#n7\n\
broken line\n\
n8 = Shadowsocks,1.2.3.4,notaport,aes-128-gcm,\"p\"\n\
n9 = VMess,1.2.3.4,443,transport=ws\n\
[Proxy Group]\nG = select,n1,n2,n3,n4,n5,n6,n7,reject-video\n[Rule]\nGEOIP,CN,direct\nFINAL,G\n";
    assert!(loon::detect(text));
    let (c, d) = parse_loon(text);
    assert_eq!(c.proxies.len(), 7);
    assert!(matches!(
        &proxy(&c, "n1").protocol,
        Protocol::Http { user: None, .. }
    ));
    assert_eq!(
        proxy(&c, "n1").tls.as_ref().unwrap().sni.as_deref(),
        Some("x.example")
    );
    assert!(matches!(
        &proxy(&c, "n3").protocol,
        Protocol::Socks5 { user: None, .. }
    ));
    assert!(
        matches!(&proxy(&c, "n4").protocol, Protocol::Trojan { password } if password == "p=w")
    );
    assert!(
        matches!(&proxy(&c, "n5").transport, Some(Transport::Ws { path, .. }) if path == "/a,b")
    );
    assert!(
        matches!(&proxy(&c, "n6").protocol, Protocol::Http { user: Some(u), password: Some(p), .. } if u == "u" && p == "p")
    );
    assert_eq!(proxy(&c, "n7").server, "l.example");
    assert!(has(&d, "input line", "without `name =`"));
    assert!(has(&d, "proxy \"n8\"", "port"));
    assert!(has(&d, "proxy \"n9\"", "expected 2 value"));
    assert_eq!(group(&c, "G").members.last().unwrap(), "REJECT");
    assert_eq!(c.rules[0].target, "DIRECT");
    assert_eq!(c.dns.as_ref().unwrap().nameserver.len(), 2);
}

#[test]
fn input_node_list_without_sections() {
    let text = "# Loon nodes\nA = Shadowsocks,1.2.3.4,443,aes-128-gcm,\"p\",server-dns=\"223.5.5.5\"\nB = Trojan,t.example,443,\"p\",server-dns=\"223.5.5.5\"\n";
    let (c, _) = parse_loon(text);
    assert_eq!(c.proxies.len(), 2);
    assert_eq!(
        c.dns.as_ref().unwrap().proxy_server_nameserver,
        vec!["223.5.5.5"]
    );
    // differing per-node DNS is reported, not guessed
    let text = "A = Shadowsocks,1.2.3.4,443,aes-128-gcm,\"p\",server-dns=\"223.5.5.5\"\nB = Trojan,t.example,443,\"p\",server-dns=\"1.1.1.1\"\n";
    let (c, d) = parse_loon(text);
    assert!(c.dns.is_none());
    assert!(has(&d, "dns", "2 different server-dns"));
    // a subscription [DNS] section resolves node addresses only
    let text = "[DNS]\ndoh-server = https://d.example/dns-query\n[Proxy]\nA = Trojan,t.example,443,\"p\"\n";
    let (c, _) = parse_loon(text);
    let dns = c.dns.unwrap();
    assert!(dns.nameserver.is_empty());
    assert_eq!(
        dns.proxy_server_nameserver,
        vec!["https://d.example/dns-query"]
    );
}

#[test]
fn input_chain_and_filter_errors() {
    let text = "[Proxy]\nA = Trojan,a.example,443,\"p\"\nB = Trojan,b.example,443,\"p\"\nC = Trojan,c.example,443,\"p\"\n\
[Proxy Group]\nG = select,A\n\
[Proxy Chain]\nC3 = A,B,C\nBad = A,G\nShort = A\n\
[Remote Filter]\nF = NameRegex,NoSuchSub,FilterKey=\"x\"\nAll = NameKeyword,FilterKey=\"HK,JP\"\n";
    let (c, d) = parse_loon(text);
    assert_eq!(proxy(&c, "C3").dial.detour.as_deref(), Some("C3 (2)"));
    assert_eq!(proxy(&c, "C3 (2)").dial.detour.as_deref(), Some("A"));
    assert_eq!(proxy(&c, "C3").udp, Some(false));
    assert!(has(&d, "group \"Bad\"", "not a node"));
    assert!(has(&d, "group \"Short\"", "two or more"));
    assert!(has(&d, "group \"F\"", "none of its subscriptions"));
    let all = group(&c, "All");
    assert!(all.include_all);
    assert_eq!(all.filter.as_deref(), Some("HK|JP"));
}

#[test]
fn input_chain_hops_take_free_names_so_the_chain_stays_linked() {
    // a node already has the name the middle hop would get
    let text = "[Proxy]\nA = Trojan,a.example,443,\"p\"\nB = Trojan,b.example,443,\"p\"\nC = Trojan,c.example,443,\"p\"\nC3 (2) = Trojan,x.example,443,\"p\"\n\
[Proxy Chain]\nC3 = A,B,C\n";
    let (c, _) = parse_loon(text);
    assert_eq!(proxy(&c, "C3 (2)").server, "x.example");
    assert_eq!(proxy(&c, "C3").dial.detour.as_deref(), Some("C3 (2) 2"));
    assert_eq!(proxy(&c, "C3 (2) 2").server, "b.example");
    assert_eq!(proxy(&c, "C3 (2) 2").dial.detour.as_deref(), Some("A"));
}

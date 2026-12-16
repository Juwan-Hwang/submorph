//! Shadowrocket target: every protocol in bench/samples, groups, rules, rule
//! providers, DNS and every diagnostic path. All credentials are fake.

use submorph::{ConvertOptions, Converted, Kind, Severity, convert};

fn conv(input: &str) -> Converted {
    convert(input, "shadowrocket", &ConvertOptions::default()).expect("conversion failed")
}

fn conv_opts(input: &str, opts: &ConvertOptions) -> Converted {
    convert(input, "shadowrocket", opts).expect("conversion failed")
}

fn sample(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/bench/samples/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// Non-empty, non-comment lines of one `[Section]`.
fn section<'a>(out: &'a str, name: &str) -> Vec<&'a str> {
    let mut on = false;
    let mut v = Vec::new();
    for l in out.lines() {
        if l.starts_with('[') {
            on = l == name;
            continue;
        }
        if on && !l.trim().is_empty() && !l.starts_with('#') {
            v.push(l);
        }
    }
    v
}

fn proxy<'a>(out: &'a str, name: &str) -> Option<&'a str> {
    section(out, "[Proxy]")
        .into_iter()
        .find(|l| l.starts_with(&format!("{name} = ")))
}

fn group<'a>(out: &'a str, name: &str) -> Option<&'a str> {
    section(out, "[Proxy Group]")
        .into_iter()
        .find(|l| l.starts_with(&format!("{name} = ")))
}

fn has_diag(c: &Converted, kind: Kind, needle: &str) -> bool {
    c.diagnostics
        .items
        .iter()
        .any(|d| d.kind == kind && (d.message.contains(needle) || d.location.contains(needle)))
}

fn assert_diag(c: &Converted, kind: Kind, needle: &str) {
    assert!(
        has_diag(c, kind, needle),
        "no {kind:?} diagnostic containing {needle:?}; got:\n{}",
        c.diagnostics
            .items
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    );
}

const SS: &str =
    "{name: A, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-256-gcm, password: p}";

fn with_proxies(list: &[&str]) -> String {
    let mut s = String::from("proxies:\n");
    for p in list {
        s.push_str("  - ");
        s.push_str(p);
        s.push('\n');
    }
    s
}

// ------------------------------------------------------------ samples

#[test]
fn full_yaml_sections_and_nodes() {
    let c = conv(&sample("full.yaml"));
    let o = &c.output;
    let pos: Vec<usize> = ["[General]", "[Proxy]", "[Proxy Group]", "[Rule]", "[Host]"]
        .iter()
        .map(|s| o.find(s).unwrap_or_else(|| panic!("missing {s}")))
        .collect();
    assert!(pos.windows(2).all(|w| w[0] < w[1]), "sections out of order");

    let ss = proxy(o, "SS-2022 HK").unwrap();
    assert!(ss.starts_with("SS-2022 HK = ss,ss.example.com,8388,"));
    assert!(ss.contains("method=2022-blake3-aes-128-gcm"));
    assert!(ss.contains("password=AAAAAAAAAAAAAAAAAAAAAA=="));
    assert!(ss.contains("udp=1"));
    let obfs = proxy(o, "SS obfs JP").unwrap();
    assert!(obfs.contains("obfs=http") && obfs.contains("obfs-host=bing.com"));
    let v2 = proxy(o, "SS v2ray-plugin").unwrap();
    assert!(v2.contains("obfs=websocket") && v2.contains("path=/ws") && v2.contains("tls=true"));
    let vm = proxy(o, "VMess WS TLS").unwrap();
    for k in [
        "method=auto",
        "password=11111111-2222-3333-4444-555555555555",
        "alterId=0",
        "tls=true",
        "peer=vm.example.com",
        "obfs=websocket",
        "obfsParam=vm.example.com",
    ] {
        assert!(vm.contains(k), "{vm} lacks {k}");
    }
    assert!(
        proxy(o, "VMess gRPC")
            .unwrap()
            .contains("obfs=grpc,path=gunservice")
    );
    assert!(
        proxy(o, "VMess H2")
            .unwrap()
            .contains("obfs=h2,path=/h2,obfsParam=vm3.example.com")
    );
    assert!(
        proxy(o, "VMess HTTP obfs")
            .unwrap()
            .contains("obfs=http,path=/,obfsParam=www.bing.com")
    );
    let re = proxy(o, "VLESS Reality Vision").unwrap();
    for k in [
        "tls=true",
        "peer=www.microsoft.com",
        "fp=chrome",
        "pbk=cU8Zyhhd2KPM53Bth1s59kIkPBRb-D63eYMPCb_LDTQ",
        "sid=0123abcd",
        "xtls=2",
    ] {
        assert!(re.contains(k), "{re} lacks {k}");
    }
    assert!(
        proxy(o, "Trojan gRPC")
            .unwrap()
            .contains("obfs=grpc,path=tjgrpc")
    );
    let hy2 = proxy(o, "Hysteria2 hop").unwrap();
    for k in [
        "auth=fakepass",
        "obfs=salamander",
        "obfsParam=obfsfake",
        "mport=20000-30000",
        "upmbps=50",
        "downmbps=200",
        "udp=1",
    ] {
        assert!(hy2.contains(k), "{hy2} lacks {k}");
    }
    let tuic = proxy(o, "TUIC v5").unwrap();
    assert!(tuic.contains("user=33333333-4444-5555-6666-777777777777") && tuic.contains("alpn=h3"));
    assert!(
        proxy(o, "AnyTLS")
            .unwrap()
            .starts_with("AnyTLS = anytls,any.example.com,443,password=fakepass")
    );
    let wg = proxy(o, "WireGuard").unwrap();
    assert!(
        wg.contains("privateKey=") && wg.contains("publicKey=") && wg.contains("ip=172.16.0.2")
    );
    assert_eq!(
        proxy(o, "SOCKS5").unwrap(),
        "SOCKS5 = socks5,203.0.113.50,1080,u,p"
    );
    assert_eq!(
        proxy(o, "HTTP TLS").unwrap(),
        "HTTP TLS = https,203.0.113.51,443,u,p"
    );
    // SSH has no documented config line
    assert!(proxy(o, "SSH").is_none());
    assert_diag(&c, Kind::Unsupported, "SSH");
    assert_diag(
        &c,
        Kind::Unsupported,
        "Clash YAML config of it (`submorph -t mihomo`)",
    );
    assert_diag(&c, Kind::Approximated, "AnyTLS");
    assert_diag(&c, Kind::FieldDropped, "IPv6 address");

    // groups
    assert_eq!(
        group(o, "节点选择").unwrap(),
        "节点选择 = select,自动选择,故障转移,负载均衡,香港,DIRECT"
    );
    let ut = group(o, "自动选择").unwrap();
    assert!(ut.starts_with("自动选择 = url-test,SS-2022 HK,VMess WS TLS,"));
    assert!(ut.contains("url=https://www.gstatic.com/generate_204,interval=300,tolerance=50"));
    assert!(
        group(o, "故障转移")
            .unwrap()
            .starts_with("故障转移 = fallback,")
    );
    assert!(
        group(o, "负载均衡")
            .unwrap()
            .starts_with("负载均衡 = load-balance,Trojan gRPC,VMess gRPC")
    );
    assert_diag(&c, Kind::FieldDropped, "load-balance has no strategy");
    // include-all + filter expanded offline
    assert_eq!(group(o, "香港").unwrap(), "香港 = select,SS-2022 HK");

    // rules
    let rules = section(o, "[Rule]");
    assert!(rules.contains(&"DOMAIN,api.example.com,DIRECT"));
    assert!(rules.contains(&"AND,((DOMAIN-SUFFIX,example.org),(PROTOCOL,UDP)),REJECT"));
    assert!(rules.contains(&"IP-CIDR,fd00::/8,DIRECT,no-resolve"));
    assert!(rules.contains(&"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"));
    assert!(rules.contains(&"GEOIP,CN,DIRECT"));
    assert_eq!(rules.last(), Some(&"FINAL,漏网之鱼"));
    assert_diag(&c, Kind::Unsupported, "no DOMAIN-REGEX");
    assert_diag(&c, Kind::Approximated, "blackmatrix7");
    assert_diag(&c, Kind::Unsupported, "PROCESS-NAME");
    assert_diag(&c, Kind::Unsupported, ".mrs");
    assert_diag(&c, Kind::Approximated, "GEOIP,LAN");

    // general / DNS
    let g = section(o, "[General]");
    assert!(g.contains(&"dns-server = https://dns.alidns.com/dns-query,tls://dot.pub"));
    assert!(g.contains(&"fallback-dns-server = https://1.1.1.1/dns-query"));
    assert!(g.contains(&"proxy-dns-server = https://doh.pub/dns-query"));
    assert!(g.contains(&"always-real-ip = *.lan,local,*.local,time.*.com"));
    assert!(g.contains(&"ipv6 = true"));
    let h = section(o, "[Host]");
    assert!(h.contains(&"internal.example = server:10.0.0.53"));
    assert!(h.contains(&"*.internal.example = server:10.0.0.53"));
    assert_diag(&c, Kind::FieldDropped, "geosite:cn");
}

#[test]
fn links_every_protocol() {
    let c = conv(&sample("links.txt"));
    let o = &c.output;
    let expect = [
        ("SS AEAD", "ss,203.0.113.1,8388"),
        ("SS 2022", "method=2022-blake3-aes-128-gcm"),
        ("SS obfs", "obfs=http"),
        ("SS v2ray-plugin", "obfs=websocket"),
        ("SS legacy", "method=aes-256-cfb"),
        ("VMess WS", "obfs=websocket"),
        ("VMess gRPC", "obfs=grpc"),
        ("VMess H2", "obfs=h2"),
        ("VMess TCP HTTP", "obfs=http"),
        ("VMess TCP", "vmess,203.0.113.7,10086"),
        ("VLESS Reality", "pbk="),
        ("VLESS WS", "obfs=websocket"),
        ("VLESS gRPC", "path=vlgrpc"),
        ("VLESS HTTPUpgrade", "obfs=httpupgrade"),
        ("Trojan TCP", "allowInsecure=1"),
        ("Trojan WS", "path=/tjws"),
        ("Trojan gRPC", "obfs=grpc"),
        ("Hysteria", "hysteria,hy.example.com,443,auth=fakeauth"),
        ("Hysteria2 hop", "mport=20000-30000"),
        ("HY2 short", "allowInsecure=1"),
        ("TUIC v5", "user="),
        ("AnyTLS", "anytls,"),
        ("WireGuard", "wireguard,"),
        ("SOCKS5", "socks5,203.0.113.10,1080,u,p"),
        ("HTTPS proxy", "https,203.0.113.11,443,u,p"),
    ];
    for (n, k) in expect {
        let l = proxy(o, n).unwrap_or_else(|| panic!("{n} missing:\n{o}"));
        assert!(l.contains(k), "{l} lacks {k}");
    }
    let hy = proxy(o, "Hysteria").unwrap();
    assert!(hy.contains("upmbps=50") && hy.contains("downmbps=200") && hy.contains("protocol=udp"));
    // SSR config syntax is undocumented
    assert_diag(&c, Kind::Unsupported, "ssr nodes");
    assert_diag(
        &c,
        Kind::Unsupported,
        "ssr:// share link (`submorph -t uri`)",
    );
    assert!(proxy(o, "VMess WS").unwrap().contains("alpn=h2"));
    assert_diag(&c, Kind::FieldDropped, "only the first ALPN");
    // bare list: the built-in PROXY policy, no generated group
    assert!(section(o, "[Proxy Group]").is_empty());
    assert_eq!(section(o, "[Rule]"), vec!["FINAL,PROXY"]);
    assert_diag(&c, Kind::Repaired, "FINAL,PROXY");
}

#[test]
fn base64_equals_links() {
    assert_eq!(
        conv(&sample("links.txt")).output,
        conv(&sample("links.b64")).output
    );
}

#[test]
fn singbox_and_json_inputs() {
    let c = conv(&sample("singbox.json"));
    for n in [
        "SB SS",
        "SB VMess WS",
        "SB VLESS Reality",
        "SB Hysteria2",
        "SB TUIC",
        "SB WireGuard",
    ] {
        assert!(proxy(&c.output, n).is_some(), "{n} missing");
    }
    assert_diag(&c, Kind::Unsupported, ".srs");
    let j = conv(&sample("full.json"));
    assert!(proxy(&j.output, "VLESS Reality Vision").is_some());
}

#[test]
fn messy_input_renames_and_drops() {
    let c = conv(&sample("messy.yaml"));
    let o = &c.output;
    // PROXY is Shadowrocket's built-in policy
    assert!(group(o, "PROXY-1").is_some(), "{o}");
    assert!(section(o, "[Rule]").contains(&"FINAL,PROXY-1"));
    assert_diag(&c, Kind::Renamed, "built-in policy");
    assert!(proxy(o, "M10 tab in name").is_some());
    assert_diag(&c, Kind::Unsupported, "mieru");
    assert_eq!(group(o, "Empty").unwrap(), "Empty = select,DIRECT");
    assert_diag(&c, Kind::Approximated, "no usable members");
    assert_diag(&c, Kind::FieldDropped, "some-new-field");
}

// -------------------------------------------------------------- proxies

#[test]
fn proxy_diagnostics() {
    let y = with_proxies(&[
        "{name: ST, type: ss, server: 203.0.113.1, port: 443, cipher: aes-128-gcm, password: p, plugin: shadow-tls, plugin-opts: {host: a.com, password: x, version: 3}}",
        "{name: V2M, type: ss, server: 203.0.113.1, port: 443, cipher: aes-128-gcm, password: p, plugin: v2ray-plugin, plugin-opts: {mode: websocket, mux: true}}",
        "{name: V2Q, type: ss, server: 203.0.113.1, port: 443, cipher: aes-128-gcm, password: p, plugin: v2ray-plugin, plugin-opts: {mode: quic}}",
        "{name: UOT, type: ss, server: 203.0.113.1, port: 443, cipher: aes-128-gcm, password: p, udp-over-tcp: true}",
        "{name: ENC, type: vless, server: 203.0.113.2, port: 443, uuid: 11111111-2222-3333-4444-555555555555, encryption: mlkem768x25519plus.native.0rtt.abc, tls: true}",
        "{name: FLOW, type: vless, server: 203.0.113.2, port: 443, uuid: 11111111-2222-3333-4444-555555555555, flow: xtls-rprx-unknown, tls: true}",
        "{name: TV4, type: tuic, server: 203.0.113.3, port: 443, token: t}",
        "{name: WGPSK, type: wireguard, server: 203.0.113.4, port: 51820, ip: 172.16.0.2, private-key: k, public-key: K, pre-shared-key: s}",
        "{name: WGNOIP, type: wireguard, server: 203.0.113.4, port: 51820, ipv6: 'fd01::2', private-key: k, public-key: K}",
        "{name: SN4, type: snell, server: 203.0.113.5, port: 443, psk: k, version: 4}",
        "{name: SN2, type: snell, server: 203.0.113.5, port: 443, psk: k, version: 2, obfs-opts: {mode: http, host: b.com}}",
        "{name: PIN, type: trojan, server: 203.0.113.6, port: 443, password: p, fingerprint: abcd, ech-opts: {enable: true}, certificate: c, private-key: k}",
        "{name: 'COM,MA=X', type: trojan, server: 203.0.113.6, port: 443, password: 'a,b'}",
        "{name: CHAIN, type: trojan, server: 203.0.113.6, port: 443, password: p, dialer-proxy: A, interface-name: en0, tfo: true}",
        "{name: HH, type: http, server: 203.0.113.7, port: 80, headers: {X-A: b}}",
        "{name: QUIC, type: vmess, server: 203.0.113.8, port: 443, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, network: quic}",
        "{name: HOME, type: direct}",
        "{name: SSHN, type: ssh, server: 203.0.113.9, port: 22, username: u, password: p}",
        SS,
    ]) + "proxy-groups:\n  - {name: G, type: select, proxies: [HOME, A, PASS, REJECT-DROP]}\nrules:\n  - DOMAIN,home.example,HOME\n  - MATCH,G\n";
    let c = conv(&y);
    let o = &c.output;
    assert!(proxy(o, "ST").is_none());
    assert_diag(&c, Kind::Unsupported, "ShadowTLS");
    assert!(proxy(o, "V2M").is_some());
    assert_diag(&c, Kind::FieldDropped, "mux");
    assert!(proxy(o, "V2Q").is_none());
    assert_diag(&c, Kind::Unsupported, "websocket only");
    assert_diag(&c, Kind::FieldDropped, "UDP-over-TCP");
    assert!(proxy(o, "ENC").is_none());
    assert_diag(&c, Kind::Unsupported, "VLESS encryption");
    assert!(proxy(o, "FLOW").is_none());
    assert_diag(&c, Kind::Unsupported, "flow");
    assert!(proxy(o, "TV4").is_none());
    assert_diag(&c, Kind::Unsupported, "TUIC v4");
    assert!(proxy(o, "WGPSK").is_none());
    assert_diag(&c, Kind::Unsupported, "pre-shared-key");
    assert!(proxy(o, "WGNOIP").is_none());
    assert_diag(&c, Kind::Unsupported, "no IPv4 address");
    assert!(proxy(o, "SN4").is_none());
    assert_diag(&c, Kind::Unsupported, "Snell v4");
    let sn2 = proxy(o, "SN2").unwrap();
    assert!(sn2.contains("password=k,version=2,obfs=http,obfs-host=b.com"));
    assert!(proxy(o, "PIN").is_some());
    assert_diag(&c, Kind::FieldDropped, "certificate pinning");
    assert_diag(&c, Kind::FieldDropped, "ECH");
    assert_diag(&c, Kind::FieldDropped, "client certificates");
    let com = proxy(o, "COM，MA＝X").unwrap();
    assert!(com.contains("password=\"a,b\""));
    assert_diag(&c, Kind::Renamed, "COM,MA=X");
    assert_diag(&c, Kind::Approximated, "double quotes");
    let chain = proxy(o, "CHAIN").unwrap();
    assert!(chain.ends_with("tfo=1"));
    assert_diag(&c, Kind::FieldDropped, "代理通过");
    assert_diag(&c, Kind::FieldDropped, "interface-name");
    assert!(proxy(o, "HH").is_some());
    assert_diag(&c, Kind::FieldDropped, "custom headers");
    assert!(proxy(o, "QUIC").is_none());
    assert_diag(&c, Kind::Unsupported, "QUIC transport");
    assert!(proxy(o, "SSHN").is_none());
    // named direct outbound → DIRECT; PASS removed
    assert_eq!(group(o, "G").unwrap(), "G = select,DIRECT,A,REJECT-DROP");
    assert_diag(&c, Kind::FieldDropped, "PASS");
    assert!(section(o, "[Rule]").contains(&"DOMAIN,home.example,DIRECT"));
    assert_diag(&c, Kind::Approximated, "named direct outbound");
}

// --------------------------------------------------------------- groups

#[test]
fn groups_relay_and_providers() {
    let y = with_proxies(&[
        SS,
        "{name: B, type: ss, server: 203.0.113.2, port: 8388, cipher: aes-256-gcm, password: p}",
        "{name: 'PROXY', type: ss, server: 203.0.113.3, port: 8388, cipher: aes-256-gcm, password: p}",
    ]) + r#"proxy-providers:
  sub: {type: http, url: "https://sub.example.com/x", path: ./sub.yaml}
proxy-groups:
  - {name: R, type: relay, proxies: [A, B]}
  - {name: UT, type: url-test, proxies: [A, B], url: "http://cp.example.com", interval: 300, tolerance: 20, timeout: 2500, hidden: true, icon: "https://i.example.com/a.png"}
  - {name: LB, type: load-balance, proxies: [A, B, R], strategy: round-robin}
  - {name: RND, type: random, proxies: [A]}
  - {name: P, type: select, use: [sub], proxies: [A, PROXY]}
  - {name: F, type: select, include-all: true, exclude-filter: "B", exclude-type: "vmess"}
rules:
  - DOMAIN,r.example,R
  - MATCH,P
"#;
    let c = conv(&y);
    let o = &c.output;
    assert!(group(o, "R").is_none());
    assert_diag(&c, Kind::Unsupported, "relay");
    assert!(!section(o, "[Rule]").iter().any(|l| l.contains("r.example")));
    assert_diag(&c, Kind::Unsupported, "\"R\" does not exist or was dropped");
    assert_eq!(
        group(o, "UT").unwrap(),
        "UT = url-test,A,B,url=http://cp.example.com,interval=300,timeout=3,tolerance=20"
    );
    assert_diag(&c, Kind::FieldDropped, "hidden, icon");
    assert_eq!(group(o, "LB").unwrap(), "LB = load-balance,A,B");
    assert_diag(&c, Kind::FieldDropped, "member \"R\"");
    assert_eq!(group(o, "RND").unwrap(), "RND = random,A");
    // a node named PROXY collides with the built-in policy
    assert!(proxy(o, "PROXY-1").is_some());
    assert_eq!(group(o, "P").unwrap(), "P = select,A,PROXY-1");
    assert_diag(&c, Kind::FieldDropped, "use=true");
    assert_diag(
        &c,
        Kind::Unsupported,
        "add each provider URL as a subscription",
    );
    assert_eq!(group(o, "F").unwrap(), "F = select,A,PROXY-1");
}

// ---------------------------------------------------------------- rules

#[test]
fn rules_mapping_and_drops() {
    let y = with_proxies(&[SS])
        + r#"proxy-groups:
  - {name: G, type: select, proxies: [A]}
sub-rules:
  sub1:
    - DOMAIN-SUFFIX,a.example,G
    - MATCH,DIRECT
rules:
  - DOMAIN-WILDCARD,*.w.example,G
  - IP-ASN,AS13335,G,no-resolve
  - DST-PORT,80/443,G
  - DST-PORT,8000-9000,G
  - NETWORK,UDP,REJECT
  - NOT,((NETWORK,TCP)),REJECT-DROP
  - OR,((DST-PORT,22/23),(DOMAIN,x.example)),DIRECT
  - USER-AGENT,MicroMessenger*,DIRECT
  - URL-REGEX,^https?://ad\.example/,REJECT
  - URL-REGEX,^https?://gif\.example/,REJECT-TINYGIF
  - SRC-IP-CIDR,10.0.0.0/8,DIRECT
  - IN-PORT,7890,DIRECT
  - UID,1000,DIRECT
  - SUB-RULE,(NETWORK,TCP),sub1
  - SUB-RULE,(NETWORK,TCP),missing
  - DOMAIN,gone.example,Nope
  - DOMAIN,pass.example,PASS
  - GEOIP,private,DIRECT
"#;
    let c = conv(&y);
    let r = section(&c.output, "[Rule]");
    for want in [
        "DOMAIN-WILDCARD,*.w.example,G",
        "IP-ASN,13335,G,no-resolve",
        "DST-PORT,80,G",
        "DST-PORT,443,G",
        "DST-PORT,8000-9000,G",
        "NOT,((PROTOCOL,TCP)),REJECT-DROP",
        "OR,((OR,((DST-PORT,22),(DST-PORT,23))),(DOMAIN,x.example)),DIRECT",
        "USER-AGENT,MicroMessenger*,DIRECT",
        "URL-REGEX,^https?://ad\\.example/,REJECT",
        "AND,((PROTOCOL,TCP),(DOMAIN-SUFFIX,a.example)),G",
        "IP-CIDR,192.168.0.0/16,DIRECT",
        "FINAL,DIRECT",
    ] {
        assert!(r.contains(&want), "missing {want:?} in {r:#?}");
    }
    assert_diag(&c, Kind::Unsupported, "only inside AND/OR/NOT");
    assert_diag(&c, Kind::Unsupported, "SRC-IP-CIDR");
    assert_diag(&c, Kind::Unsupported, "IN-PORT");
    assert_diag(&c, Kind::Unsupported, "UID");
    assert_diag(&c, Kind::Approximated, "SUB-RULE expanded");
    assert_diag(&c, Kind::Invalid, "sub-rule \"missing\"");
    assert_diag(&c, Kind::Repaired, "FINAL,DIRECT");
    // REJECT-TINYGIF is a built-in Shadowrocket policy and is kept
    assert!(r.iter().any(|l| l.ends_with("REJECT-TINYGIF")), "{r:?}");
}

#[test]
fn rules_after_match_are_unreachable() {
    let y = with_proxies(&[SS])
        + "rules:\n  - DOMAIN,a.example,A\n  - MATCH,A\n  - DOMAIN,b.example,A\n";
    let c = conv(&y);
    let r = section(&c.output, "[Rule]");
    assert_eq!(r, vec!["DOMAIN,a.example,A", "FINAL,A"]);
    assert_diag(&c, Kind::Unsupported, "unreachable");
}

#[test]
fn match_to_dropped_target_falls_back_to_direct() {
    // a relay group exists in the input but cannot be expressed in
    // Shadowrocket, so a MATCH pointing at it falls back to DIRECT
    let y = with_proxies(&[
        SS,
        "{name: B, type: ss, server: 203.0.113.2, port: 8388, cipher: aes-256-gcm, password: p}",
    ]) + "proxy-groups:\n  - {name: R, type: relay, proxies: [A, B]}\nrules:\n  - DOMAIN,a.example,A\n  - MATCH,R\n";
    let c = conv(&y);
    let r = section(&c.output, "[Rule]");
    assert_eq!(r, vec!["DOMAIN,a.example,A", "FINAL,DIRECT"]);
    assert_diag(&c, Kind::Unsupported, "FINAL,DIRECT used instead");
}

#[test]
fn no_defaults_keeps_bare_list_bare() {
    let opts = ConvertOptions {
        add_defaults: false,
        ..Default::default()
    };
    let c = conv_opts(&with_proxies(&[SS]), &opts);
    assert!(section(&c.output, "[Rule]").is_empty());
    assert!(proxy(&c.output, "A").is_some());
}

// ------------------------------------------------------------ providers

#[test]
fn rule_providers() {
    let y = with_proxies(&[SS])
        + r#"rule-providers:
  cls: {type: http, behavior: classical, format: text, url: "https://r.example.com/a.list", path: ./a.list}
  ip: {type: http, behavior: ipcidr, format: text, url: "https://r.example.com/ip.txt", path: ./ip.txt}
  dom: {type: http, behavior: domain, format: text, url: "https://r.example.com/d.txt", path: ./d.txt}
  meta: {type: http, behavior: ipcidr, format: mrs, url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/telegram.mrs", path: ./t.mrs}
  noformat: {type: http, behavior: classical, url: "https://r.example.com/n.list", path: ./n.list}
  local: {type: file, behavior: classical, path: ./local.yaml}
  inl:
    type: inline
    behavior: classical
    payload:
      - DOMAIN-SUFFIX,inline.example
      - IP-CIDR,198.51.100.0/24,no-resolve
      - PROCESS-NAME,curl
  inld:
    type: inline
    behavior: domain
    payload: ['+.d1.example', '.d2.example', 'd3.example', '*.d4.example']
rules:
  - RULE-SET,cls,A
  - RULE-SET,ip,DIRECT,no-resolve
  - RULE-SET,dom,A
  - RULE-SET,meta,A
  - RULE-SET,noformat,A
  - RULE-SET,local,A
  - RULE-SET,inl,A
  - RULE-SET,inld,DIRECT
  - AND,((RULE-SET,cls),(NETWORK,UDP)),A
  - RULE-SET,nothere,A
  - MATCH,A
"#;
    let c = conv(&y);
    let r = section(&c.output, "[Rule]");
    for want in [
        "RULE-SET,https://r.example.com/a.list,A",
        "RULE-SET,https://r.example.com/ip.txt,DIRECT,no-resolve",
        "RULE-SET,https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/telegram.list,A",
        "RULE-SET,https://r.example.com/n.list,A",
        "DOMAIN-SUFFIX,inline.example,A",
        "IP-CIDR,198.51.100.0/24,A",
        "DOMAIN-SUFFIX,d1.example,DIRECT",
        "DOMAIN-WILDCARD,*.d2.example,DIRECT",
        "DOMAIN,d3.example,DIRECT",
        "DOMAIN-WILDCARD,*.d4.example,DIRECT",
    ] {
        assert!(r.contains(&want), "missing {want:?} in {r:#?}");
    }
    assert!(!r.iter().any(|l| l.contains("d.txt")));
    assert_diag(&c, Kind::Unsupported, "`+.` suffix syntax");
    assert_diag(&c, Kind::Approximated, "plain-text (.list) build");
    assert_diag(&c, Kind::Approximated, "no format given");
    assert_diag(&c, Kind::Unsupported, "local file provider with no URL");
    assert_diag(&c, Kind::FieldDropped, "1 of 3 entries");
    assert_diag(
        &c,
        Kind::Unsupported,
        "remote RULE-SET inside a logical rule",
    );
    assert_diag(&c, Kind::Unsupported, "\"nothere\" does not exist");
    assert_diag(&c, Kind::Approximated, "Surge-format rule set");
}

#[test]
fn provider_content_supplied_by_caller() {
    let y = with_proxies(&[SS])
        + "rule-providers:\n  ads: {type: http, behavior: domain, format: mrs, url: 'https://r.example.com/ads.mrs', path: ./ads.mrs}\nrules:\n  - RULE-SET,ads,REJECT\n  - MATCH,A\n";
    let opts = ConvertOptions {
        provider_contents: vec![("ads".into(), "payload:\n  - '+.ads.example'\n".into())],
        ..Default::default()
    };
    let c = conv_opts(&y, &opts);
    assert!(section(&c.output, "[Rule]").contains(&"DOMAIN-SUFFIX,ads.example,REJECT"));
    assert_diag(&c, Kind::Approximated, "expanded into rules");
}

// ------------------------------------------------------------------ DNS

#[test]
fn dns_and_hosts() {
    let y = with_proxies(&[SS])
        + r#"proxy-groups:
  - {name: G, type: select, proxies: [A]}
hosts:
  'router.lan': 192.168.1.1
  '+.svc.example': [10.0.0.1, 10.0.0.2]
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-filter-mode: whitelist
  fake-ip-filter: ['geosite:private', '+.home.example']
  nameserver: ['https://dns.example/dns-query#G', 'https://dns2.example/dns-query#h3=true', 'tcp://1.1.1.1', 'dhcp://en0', 'udp://9.9.9.9', 'https://dns3.example/dns-query#Nope']
  direct-nameserver: ['223.5.5.5']
  nameserver-policy:
    'rule-set:cn': '119.29.29.29'
    'x.example': ['1.0.0.1', '8.8.8.8']
rules:
  - MATCH,G
"#;
    let c = conv(&y);
    let g = section(&c.output, "[General]");
    assert!(
        g.contains(&"dns-server = https://dns.example/dns-query#proxy=G,h3://dns2.example/dns-query,system,9.9.9.9,https://dns3.example/dns-query"),
        "{g:#?}"
    );
    assert!(g.contains(&"direct-dns-server = 223.5.5.5"));
    assert!(g.contains(&"fallback-dns-server = system"));
    assert!(g.contains(&"always-real-ip = home.example,*.home.example"));
    assert!(g.contains(&"ipv6 = false"));
    assert_diag(&c, Kind::FieldDropped, "DNS over TCP");
    assert_diag(&c, Kind::FieldDropped, "detour \"Nope\"");
    assert_diag(&c, Kind::FieldDropped, "geosite:private");
    assert_diag(&c, Kind::Approximated, "whitelist");
    let h = section(&c.output, "[Host]");
    assert!(h.contains(&"router.lan = 192.168.1.1"));
    assert!(h.contains(&"*.svc.example = 10.0.0.1"));
    assert!(h.contains(&"x.example = server:1.0.0.1"));
    assert_diag(&c, Kind::FieldDropped, "one value");
    assert_diag(&c, Kind::FieldDropped, "one server per domain");
    assert_diag(&c, Kind::FieldDropped, "rule-set:cn");
}

#[test]
fn no_dns_uses_system_and_general_drops() {
    let y = with_proxies(&[SS])
        + "mixed-port: 7890\nmode: global\nexternal-controller: 127.0.0.1:9090\nrules:\n  - MATCH,A\n";
    let c = conv(&y);
    assert!(section(&c.output, "[General]").contains(&"dns-server = system"));
    assert_diag(&c, Kind::FieldDropped, "external-controller");
    assert_diag(&c, Kind::Approximated, "全局路由");
}

#[test]
fn nothing_is_an_error_on_a_clean_config() {
    let y = with_proxies(&[SS])
        + "proxy-groups:\n  - {name: G, type: select, proxies: [A, DIRECT]}\nrules:\n  - DOMAIN-SUFFIX,a.example,G\n  - MATCH,DIRECT\n";
    let c = conv(&y);
    assert!(
        c.diagnostics
            .items
            .iter()
            .all(|d| d.severity == Severity::Info)
    );
    assert_eq!(
        section(&c.output, "[Rule]"),
        vec!["DOMAIN-SUFFIX,a.example,G", "FINAL,DIRECT"]
    );
}

#[test]
fn target_aliases() {
    let a = convert(SS, "sr", &ConvertOptions::default());
    // a lone flow map is not a subscription; only the alias resolution matters here
    assert!(!matches!(a, Err(submorph::ConvertError::UnknownTarget(_))));
    assert!(submorph::target_by_id("shadowrocket").is_some());
    assert_eq!(submorph::target_by_id("SR").unwrap().extension(), "conf");
}

#[test]
fn filter_applies_only_to_included_nodes() {
    // mihomo: filter acts on providers and include-all, never on `proxies`
    let y = with_proxies(&[
        SS,
        "{name: HK1, type: ss, server: 203.0.113.2, port: 8388, cipher: aes-256-gcm, password: p}",
    ]) + "proxy-groups:\n  - {name: G, type: select, proxies: [A], include-all: true, filter: HK}\nrules:\n  - MATCH,G\n";
    let c = conv(&y);
    assert_eq!(group(&c.output, "G").unwrap(), "G = select,A,HK1");
}

#[test]
fn reality_over_websocket_is_dropped() {
    let y = r#"proxies:
  - {name: RW, type: vless, server: 203.0.113.9, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, network: ws, ws-opts: {path: /x}, servername: example.com, reality-opts: {public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: "01"}}
  - {name: OK, type: ss, server: 203.0.113.10, port: 8388, cipher: aes-256-gcm, password: p}
"#;
    let c = conv(y);
    assert!(proxy(&c.output, "RW").is_none(), "{}", c.output);
    assert!(proxy(&c.output, "OK").is_some());
    assert!(
        c.diagnostics
            .items
            .iter()
            .any(|d| d.severity == Severity::Error
                && d.kind == Kind::Unsupported
                && d.message.contains("REALITY"))
    );
}

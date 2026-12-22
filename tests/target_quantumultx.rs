//! Quantumult X target and input parser.

use submorph::diag::{Kind, Severity};
use submorph::input::quanx;
use submorph::model::*;
use submorph::{ConvertOptions, Diagnostics, convert};

fn sample(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/bench/samples/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn qx(input: &str) -> submorph::Converted {
    convert(input, "quantumultx", &ConvertOptions::default()).expect("conversion failed")
}

fn qx_with(input: &str, opts: &ConvertOptions) -> submorph::Converted {
    convert(input, "qx", opts).expect("conversion failed")
}

/// True when a diagnostic at `loc` (substring) has `msg` (substring).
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

/// The `[server_local]` line for a tag.
fn node<'a>(out: &'a str, tag: &str) -> Option<&'a str> {
    out.lines().find(|l| l.ends_with(&format!("tag={tag}")))
}

fn section<'a>(out: &'a str, name: &str) -> Vec<&'a str> {
    out.lines()
        .skip_while(|l| *l != format!("[{name}]"))
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .filter(|l| !l.is_empty())
        .collect()
}

/// Parses QX text the way the library would once the parser is wired in.
fn parse_qx(text: &str) -> (Config, Diagnostics) {
    let mut d = Diagnostics::default();
    let mut cfg = quanx::parse(text, &mut d).expect("nothing parsed");
    let skipped = submorph::input::validate_proxies(&mut cfg, &mut d);
    submorph::input::fix_references(&mut cfg, &skipped, &mut d);
    (cfg, d)
}

/// Every server line we write must parse back without an error.
fn reparses(out: &str) {
    let (_, d) = parse_qx(out);
    let bad: Vec<String> = d
        .items
        .iter()
        .filter(|x| x.severity == Severity::Error || x.kind == Kind::Invalid)
        .map(ToString::to_string)
        .collect();
    assert!(bad.is_empty(), "own output does not parse: {bad:?}");
}

fn yaml(body: &str) -> String {
    format!("proxies:\n{body}")
}

// ------------------------------------------------------------------ ids

#[test]
fn ids_and_aliases() {
    for id in ["quantumultx", "quanx", "qx", "QX", "QuantumultX"] {
        let t = submorph::target_by_id(id).expect(id);
        assert_eq!(t.id(), "quantumultx");
        assert_eq!(t.extension(), "conf");
    }
    assert!(submorph::targets().iter().any(|t| t.id() == "quantumultx"));
}

// ------------------------------------------------------------- full.yaml

#[test]
fn full_yaml_nodes() {
    let out = qx(&sample("full.yaml"));
    let o = &out.output;
    let ss = node(o, "SS-2022 HK").unwrap();
    assert!(ss.starts_with("shadowsocks=ss.example.com:8388, method=2022-blake3-aes-128-gcm, password=AAAAAAAAAAAAAAAAAAAAAA=="));
    assert!(ss.contains("udp-relay=true"));
    let obfs = node(o, "SS obfs JP").unwrap();
    assert!(obfs.contains("obfs=http, obfs-host=bing.com"));
    let v2 = node(o, "SS v2ray-plugin").unwrap();
    assert!(v2.contains("obfs=wss, obfs-host=v2.example.com, obfs-uri=/ws, tls-verification=true"));
    let vm = node(o, "VMess WS TLS").unwrap();
    assert!(vm.starts_with("vmess=vm.example.com:443, method=aes-128-gcm, password=11111111-2222-3333-4444-555555555555, obfs=wss"));
    assert!(vm.contains("obfs-uri=/vmws?ed=2048"));
    let http = node(o, "VMess HTTP obfs").unwrap();
    assert!(http.contains("obfs=http, obfs-host=www.bing.com, obfs-uri=/"));
    let re = node(o, "VLESS Reality Vision").unwrap();
    assert!(re.contains("method=none"));
    assert!(re.contains("obfs=over-tls, obfs-host=www.microsoft.com"));
    assert!(re.contains("reality-base64-pubkey=cU8Zyhhd2KPM53Bth1s59kIkPBRb-D63eYMPCb_LDTQ, reality-hex-shortid=0123abcd"));
    assert!(re.contains("vless-flow=xtls-rprx-vision"));
    assert!(!re.contains("tls-verification"));
    assert!(
        node(o, "VLESS WS")
            .unwrap()
            .contains("obfs=wss, obfs-host=vl.example.com, obfs-uri=/vlws")
    );
    let hy = node(o, "Hysteria2 hop").unwrap();
    assert!(hy.starts_with("hysteria2=hy2.example.com:443, password=fakepass, salamander-password=obfsfake, port-hopping=20000-30000"));
    assert!(hy.contains(
        "tls-host=hy2.example.com, tls-verification=true, download-bandwidth=200, udp-relay=true"
    ));
    assert!(node(o, "AnyTLS").unwrap().contains(
        "anytls=any.example.com:443, password=fakepass, over-tls=true, tls-host=any.example.com"
    ));
    assert!(
        node(o, "SOCKS5")
            .unwrap()
            .starts_with("socks5=203.0.113.50:1080, username=u, password=p")
    );
    assert!(
        node(o, "HTTP TLS")
            .unwrap()
            .contains("http=203.0.113.51:443, username=u, password=p, over-tls=true")
    );
    for gone in [
        "VMess gRPC",
        "VMess H2",
        "Trojan gRPC",
        "TUIC v5",
        "WireGuard",
        "SSH",
    ] {
        assert!(node(o, gone).is_none(), "{gone} should be dropped");
        assert!(
            out.diagnostics
                .items
                .iter()
                .any(|x| x.location.contains(gone)
                    && x.severity == Severity::Error
                    && x.message.contains("node dropped")),
            "{gone} drop not reported"
        );
    }
    assert!(has(&out.diagnostics, "AnyTLS", "iOS TLS fingerprint"));
    assert!(has(
        &out.diagnostics,
        "VMess WS TLS",
        "`auto` written as aes-128-gcm"
    ));
    assert!(has(&out.diagnostics, "Hysteria2 hop", "upload bandwidth"));
    reparses(o);
}

#[test]
fn full_yaml_groups_rules_dns() {
    let out = qx(&sample("full.yaml"));
    let o = &out.output;
    let d = &out.diagnostics;
    let policy = section(o, "policy");
    assert_eq!(
        policy[0],
        "static=节点选择, 自动选择, 故障转移, 负载均衡, 香港, direct"
    );
    assert_eq!(
        policy[1],
        "url-latency-benchmark=自动选择, SS-2022 HK, VMess WS TLS, VLESS Reality Vision, Hysteria2 hop, check-interval=300, alive-checking=false, tolerance=50"
    );
    assert_eq!(
        policy[2],
        "available=故障转移, VLESS Reality Vision, AnyTLS"
    );
    assert!(policy[3].starts_with("dest-hash=负载均衡, direct"));
    assert!(has(d, "负载均衡", "no usable members"));
    // include-all + filter expanded offline
    assert_eq!(policy[4], "static=香港, SS-2022 HK");
    assert_eq!(policy[5], "static=漏网之鱼, 节点选择, direct");

    let local = section(o, "filter_local");
    assert!(local.contains(&"host, api.example.com, direct"));
    assert!(local.contains(&"host-suffix, google.com, 节点选择"));
    assert!(local.contains(&"host-keyword, YouTube, 节点选择"));
    assert!(local.contains(&"ip6-cidr, fd00::/8, direct"));
    assert!(local.contains(&"ip-cidr, 172.16.0.0/12, direct")); // GEOIP,LAN
    assert!(local.contains(&"geoip, cn, direct"));
    assert_eq!(*local.last().unwrap(), "final, 漏网之鱼");
    for (n, why) in [
        ("#1 ", ".mrs"),
        ("#5 ", "regex"),
        ("#6 ", "geosite"),
        ("#7 ", "PROCESS-NAME"),
        ("#8 ", "DST-PORT"),
        ("#9 ", "logical"),
        ("#10 ", "Clash YAML"),
        ("#14 ", "geosite"),
    ] {
        assert!(has(d, &format!("rule {n}"), why), "rule {n} {why}");
    }
    assert!(has(d, "filter_local", "no-resolve"));
    assert!(has(d, "rule #13", "GEOIP,LAN"));

    let dns = section(o, "dns");
    assert!(dns.contains(&"doh-server=https://dns.alidns.com/dns-query"));
    assert!(dns.contains(&"server=/internal.example/10.0.0.53"));
    assert!(dns.contains(&"server=/*.internal.example/10.0.0.53"));
    assert!(has(d, "dns", "DNS-over-TLS"));
    assert!(has(d, "geosite:cn", "domains and wildcards only"));
    assert!(has(
        d,
        "dns",
        "fallback, default-nameserver, proxy-server-nameserver"
    ));
    let general = section(o, "general");
    assert!(general.contains(&"server_check_url=https://www.gstatic.com/generate_204"));
    assert!(general.contains(&"dns_exclusion_list=*.lan, local, *.local, time.*.com"));
    assert!(has(d, "general", "listening ports"));
    assert!(has(d, "tun", "iOS VPN tunnel"));
}

// ------------------------------------------------------------- other samples

#[test]
fn links_sample() {
    let out = qx(&sample("links.txt"));
    let o = &out.output;
    assert!(node(o, "SS legacy").unwrap().contains("method=aes-256-cfb"));
    let ssr = node(o, "SSR 节点").unwrap();
    assert!(ssr.contains("ssr-protocol=auth_aes128_md5, ssr-protocol-param=32:proto, obfs=tls1.2_ticket_auth, obfs-host=obfs.example.com"));
    // ALPN h2,http/1.1 as the hex extension body
    assert!(
        node(o, "VMess WS")
            .unwrap()
            .contains("tls-alpn=02683208687474702f312e31")
    );
    assert!(
        node(o, "VMess TCP")
            .unwrap()
            .starts_with("vmess=203.0.113.7:10086, method=aes-128-gcm")
    );
    // allowInsecure / insecure
    assert!(
        node(o, "Trojan TCP")
            .unwrap()
            .contains("over-tls=true, tls-host=tj.example.com, tls-verification=false")
    );
    assert!(
        node(o, "HY2 short")
            .unwrap()
            .contains("tls-verification=false")
    );
    assert!(
        node(o, "Trojan WS")
            .unwrap()
            .contains("obfs=wss, obfs-host=tj2.example.com, obfs-uri=/tjws")
    );
    for gone in [
        "VMess gRPC",
        "VMess H2",
        "VLESS gRPC",
        "VLESS HTTPUpgrade",
        "Trojan gRPC",
        "Hysteria",
        "TUIC v5",
        "WireGuard",
    ] {
        assert!(node(o, gone).is_none(), "{gone}");
    }
    assert!(has(&out.diagnostics, "VLESS HTTPUpgrade", "httpupgrade"));
    assert!(has(&out.diagnostics, "\"Hysteria\"", "Hysteria (v1)"));
    // bare node list: default selector, renamed away from the built-in `proxy`
    assert!(section(o, "policy")[0].starts_with("static=PROXY_, SS AEAD"));
    assert!(has(&out.diagnostics, "PROXY", "built-in policy"));
    assert_eq!(section(o, "filter_local"), vec!["final, PROXY_"]);
    reparses(o);
}

#[test]
fn singbox_and_messy_samples() {
    let out = qx(&sample("singbox.json"));
    assert!(node(&out.output, "SB SS").is_some());
    assert!(
        node(&out.output, "SB SS obfs")
            .unwrap()
            .contains("obfs=http")
    );
    assert!(has(&out.diagnostics, "SB TUIC", "TUIC"));
    reparses(&out.output);
    let out = qx(&sample("messy.yaml"));
    // mieru with no transport defaults to TCP, which QX speaks
    assert!(
        node(&out.output, "M5 unknown type")
            .unwrap()
            .starts_with("mieru=203.0.113.74:2999, username=u, password=p")
    );
    assert!(
        node(&out.output, "M8 ws-path legacy")
            .unwrap()
            .contains("obfs=ws, obfs-host=legacy.example.com, obfs-uri=/legacy")
    );
    reparses(&out.output);
}

// ------------------------------------------------------------- node paths

#[test]
fn node_diagnostic_paths() {
    let y = yaml(
        r#"  - {name: st, type: ss, server: a.example, port: 1, cipher: aes-128-gcm, password: p, plugin: shadow-tls, plugin-opts: {host: x.example, password: q, version: 3}}
  - {name: quic, type: ss, server: a.example, port: 1, cipher: aes-128-gcm, password: p, plugin: v2ray-plugin, plugin-opts: {mode: quic}}
  - {name: mux, type: ss, server: a.example, port: 1, cipher: aes-128-gcm, password: p, plugin: v2ray-plugin, plugin-opts: {mode: websocket, mux: true}}
  - {name: comma, type: ss, server: a.example, port: 1, cipher: aes-128-gcm, password: "a,b"}
  - {name: uot, type: ss, server: a.example, port: 1, cipher: aes-128-gcm, password: p, udp-over-tcp: true, udp-over-tcp-version: 2}
  - {name: cfb, type: vmess, server: a.example, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 2, cipher: aes-128-cfb}
  - {name: legacy, type: vmess, server: a.example, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 64, cipher: zero, global-padding: true}
  - {name: enc, type: vless, server: a.example, port: 1, uuid: 11111111-2222-3333-4444-555555555555, encryption: mlkem768x25519plus.native.0rtt.x}
  - {name: flow, type: vless, server: a.example, port: 1, uuid: 11111111-2222-3333-4444-555555555555, tls: true, flow: xtls-rprx-direct}
  - {name: hdr, type: vless, server: a.example, port: 1, uuid: 11111111-2222-3333-4444-555555555555, tls: true, servername: s.example, network: ws, ws-opts: {path: /p, headers: {Host: h.example, X-A: b}, max-early-data: 2048}}
  - {name: httptls, type: vmess, server: a.example, port: 1, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: none, tls: true, network: http, http-opts: {path: [/]}}
  - {name: pin, type: trojan, server: a.example, port: 443, password: p, skip-cert-verify: true, fingerprint: "AA:BB", alpn: [h2], ech-opts: {enable: true}, certificate: c, private-key: k}
  - {name: pin2, type: trojan, server: a.example, port: 443, password: p, skip-cert-verify: true, fingerprint: "b0088370d6c8e02d6e38c443abf81be2aaf1e18f00435aaf0b39852c338f7aaa"}
  - {name: chain, type: trojan, server: a.example, port: 443, password: p, dialer-proxy: pin2, interface-name: en0, tfo: true}
  - {name: rtfo, type: vless, server: a.example, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, tfo: true, alpn: [h2], reality-opts: {public-key: k, short-id: ""}}
  - {name: hobfs, type: hysteria2, server: a.example, port: 443, password: p, obfs: gecko, obfs-password: abcd}
  - {name: hshort, type: hysteria2, server: a.example, port: 443, password: p, obfs: salamander, obfs-password: ab}
  - {name: hhop, type: hysteria2, server: a.example, port: 443, password: p, ports: "443, 2000-3000", hop-interval: 1, alpn: [h2]}
  - {name: mudp, type: mieru, server: a.example, port: 1, username: u, password: p, transport: UDP}
  - {name: mrange, type: mieru, server: a.example, port-range: 2000-3000, username: u, password: p, udp: true, multiplexing: MULTIPLEXING_HIGH}
  - {name: hh, type: http, server: a.example, port: 1, headers: {X-A: b}}
  - {name: v6, type: socks5, server: "2001:db8::1", port: 1080}
  - {name: any, type: anytls, server: a.example, port: 443, password: p, idle-session-timeout: 30}
  - {name: snell, type: snell, server: a.example, port: 1, psk: p}
  - {name: dir, type: direct}
proxy-groups:
  - {name: G, type: select, proxies: [dir, st, comma, pin2]}
rules:
  - MATCH,dir
"#,
    );
    let out = qx(&y);
    let o = &out.output;
    let d = &out.diagnostics;
    assert!(has(d, "\"st\"", "shadow-tls"));
    assert!(has(d, "\"quic\"", "websocket only"));
    assert!(node(o, "mux").unwrap().contains("obfs=ws"));
    assert!(has(d, "\"mux\"", "mux = 0"));
    assert!(has(d, "\"comma\"", "comma"));
    assert!(node(o, "uot").unwrap().contains("udp-over-tcp=sp.v2"));
    assert!(has(d, "\"cfb\"", "aes-128-cfb"));
    let legacy = node(o, "legacy").unwrap();
    assert!(legacy.contains("method=none") && legacy.contains("aead=false"));
    assert!(has(d, "\"legacy\"", "global-padding"));
    assert!(has(d, "\"enc\"", "VLESS encryption"));
    assert!(has(d, "\"flow\"", "xtls-rprx-vision only"));
    let hdr = node(o, "hdr").unwrap();
    assert!(hdr.contains("obfs=wss, obfs-host=h.example, obfs-uri=/p"));
    assert!(has(d, "\"hdr\"", "dropped the SNI \"s.example\""));
    assert!(has(d, "\"hdr\"", "X-A"));
    assert!(has(d, "\"hdr\"", "early-data"));
    assert!(has(d, "\"httptls\"", "HTTP obfuscation over TLS"));
    let pin = node(o, "pin").unwrap();
    assert!(pin.contains("tls-verification=false") && pin.contains("tls-alpn=026832"));
    assert!(has(d, "\"pin\"", "not a SHA-256"));
    assert!(has(d, "\"pin\"", "ECH"));
    assert!(has(d, "\"pin\"", "client-certificate"));
    assert!(
        node(o, "pin2")
            .unwrap()
            .contains("tls-verification=true, tls-cert-sha256=b0088370")
    );
    assert!(node(o, "chain").unwrap().contains("fast-open=true"));
    assert!(has(d, "\"chain\"", "cannot chain"));
    assert!(has(d, "\"chain\"", "interface-name"));
    let rtfo = node(o, "rtfo").unwrap();
    assert!(!rtfo.contains("fast-open") && !rtfo.contains("reality-hex-shortid"));
    assert!(has(d, "\"rtfo\"", "TCP Fast Open"));
    assert!(has(d, "\"rtfo\"", "Reality"));
    assert!(has(d, "\"hobfs\"", "gecko"));
    assert!(has(d, "\"hshort\"", "4 bytes"));
    let hhop = node(o, "hhop").unwrap();
    assert!(hhop.contains("port-hopping=443,2000-3000, port-hopping-interval=5"));
    assert!(has(d, "\"hhop\"", "clamped"));
    assert!(has(d, "\"hhop\"", "h3"));
    assert!(has(d, "\"mudp\"", "TCP only"));
    let mr = node(o, "mrange").unwrap();
    assert!(mr.contains("udp-over-tcp=true") && mr.contains("udp-relay=true"));
    assert!(has(d, "\"mrange\"", "port range was dropped"));
    assert!(has(d, "\"mrange\"", "multiplexing"));
    assert!(has(d, "\"hh\"", "headers"));
    assert!(
        node(o, "v6")
            .unwrap()
            .starts_with("socks5=[2001:db8::1]:1080")
    );
    assert!(has(d, "\"any\"", "idle-session"));
    assert!(has(d, "\"snell\"", "Snell"));
    // named direct outbound maps to the built-in policy
    assert!(has(d, "\"dir\"", "built-in `direct`"));
    assert_eq!(section(o, "policy"), vec!["static=G, direct, pin2"]);
    assert!(has(d, "group \"G\"", "\"st\" does not exist"));
    assert_eq!(section(o, "filter_local"), vec!["final, direct"]);
    reparses(o);
}

#[test]
fn port_range_only_nodes_take_the_first_port() {
    let mut p = Proxy {
        name: "m".into(),
        server: "a.example".into(),
        port: 0,
        protocol: Protocol::Mieru {
            user: "u".into(),
            password: "p".into(),
            transport: None,
            port_range: Some("2000-3000".into()),
            multiplexing: None,
        },
        transport: None,
        tls: None,
        udp: None,
        dial: Dial::default(),
        extra: Vec::new(),
        variants: None,
    };
    let mut d = Diagnostics::default();
    let l = submorph::output::quanx::proxy_line(&p, "m", &mut d).unwrap();
    assert!(l.starts_with("mieru=a.example:2000,"));
    assert!(has(&d, "\"m\"", "used 2000"));
    p.protocol = Protocol::Hysteria2 {
        password: "p".into(),
        ports: Some("20000-30000".into()),
        hop_interval: None,
        obfs: None,
        obfs_password: None,
        up: None,
        down: None,
    };
    let l = submorph::output::quanx::proxy_line(&p, "h", &mut d).unwrap();
    assert!(l.starts_with("hysteria2=a.example:20000,") && l.contains("port-hopping=20000-30000"));
    p.protocol = Protocol::Trojan {
        password: "p".into(),
    };
    assert!(
        submorph::output::quanx::proxy_line(&p, "t", &mut d)
            .unwrap_err()
            .contains("no port")
    );
    p.port = 1;
    p.server = " ".into();
    assert!(
        submorph::output::quanx::proxy_line(&p, "t", &mut d)
            .unwrap_err()
            .contains("no server")
    );
}

// ------------------------------------------------------------- groups

#[test]
fn group_paths_and_renames() {
    let y = yaml(
        r#"  - {name: "HK, 01", type: ss, server: a.example, port: 1, cipher: aes-128-gcm, password: p}
  - {name: "a=b", type: ss, server: a.example, port: 2, cipher: aes-128-gcm, password: p}
  - {name: "US", type: ss, server: a.example, port: 3, cipher: aes-128-gcm, password: p}
proxy-groups:
  - {name: Proxy, type: select, proxies: ["HK, 01", "a=b", Relay, REJECT, REJECT-DROP, PASS], icon: "https://x.example/i.png", hidden: true}
  - {name: Relay, type: relay, proxies: [US, "HK, 01"]}
  - {name: LB, type: load-balance, strategy: sticky-sessions, proxies: [US], interval: 60}
  - {name: Odd, type: smart, proxies: [US], timeout: 9000}
  - {name: Lazy, type: url-test, proxies: [US], lazy: false, url: "http://cp.example/generate_204"}
  - {name: Filt, type: select, include-all: true, filter: "HK|US", exclude-filter: "01"}
  - {name: RR, type: load-balance, proxies: [US]}
rules:
  - DOMAIN,r.example,Relay
  - DOMAIN,p.example,PASS
  - SRC-IP-CIDR,10.0.0.0/8,DIRECT
  - DOMAIN,u.example,Proxy
  - MATCH,Proxy
  - DOMAIN,never.example,DIRECT
"#,
    );
    let out = qx(&y);
    let o = &out.output;
    let d = &out.diagnostics;
    assert!(node(o, "HK， 01").is_some());
    assert!(node(o, "a＝b").is_some());
    assert!(has(d, "\"HK, 01\"", "full-width"));
    let p = section(o, "policy");
    assert_eq!(
        p[0],
        "static=Proxy_, HK， 01, a＝b, reject, img-url=https://x.example/i.png"
    );
    assert!(has(d, "group \"Proxy\"", "built-in policy"));
    assert!(has(d, "group \"Proxy\"", "REJECT-DROP written as `reject`"));
    assert!(has(d, "group \"Proxy\"", "no PASS policy"));
    assert!(has(d, "group \"Proxy\"", "hide"));
    assert!(has(d, "group \"Relay\"", "relay"));
    assert!(has(d, "group \"Proxy\"", "\"Relay\" does not exist"));
    assert_eq!(p[1], "dest-hash=LB, US");
    assert!(has(d, "group \"LB\"", "sticky-sessions"));
    assert!(has(d, "group \"LB\"", "no check interval"));
    assert_eq!(p[2], "static=Odd, US");
    assert!(has(d, "group \"Odd\"", "unknown group type"));
    assert!(has(d, "group \"Odd\"", "server_check_timeout"));
    assert_eq!(p[3], "url-latency-benchmark=Lazy, US, alive-checking=true");
    assert_eq!(p[4], "static=Filt, US");
    assert_eq!(p[5], "round-robin=RR, US");
    let g = section(o, "general");
    assert!(g.contains(&"server_check_url=http://cp.example/generate_204"));
    assert!(g.contains(&"server_check_timeout=5000"));
    let local = section(o, "filter_local");
    assert_eq!(local, vec!["host, u.example, Proxy_", "final, Proxy_"]);
    assert!(has(d, "rule #1 ", "\"Relay\" does not exist"));
    assert!(has(d, "rule #2 ", "no PASS policy"));
    assert!(has(d, "rule #3 ", "SRC-IP-CIDR"));
    assert!(has(d, "rule #6 ", "never reached"));
    reparses(o);
}

#[test]
fn proxy_providers_become_server_remote() {
    let y = r#"proxy-providers:
  sub1: {type: http, url: "https://sub.example/a", interval: 3600, filter: "HK"}
  local1: {type: file, path: ./a.yaml}
proxies:
  - {name: US, type: ss, server: a.example, port: 3, cipher: aes-128-gcm, password: p}
proxy-groups:
  - {name: P, type: select, use: [sub1, local1], filter: "HK", exclude-filter: "test"}
  - {name: Mixed, type: select, use: [sub1], proxies: [US]}
  - {name: Auto, type: url-test, use: [sub1]}
rules:
  - MATCH,P
"#;
    let out = qx(y);
    let o = &out.output;
    let d = &out.diagnostics;
    assert_eq!(
        section(o, "server_remote"),
        vec!["https://sub.example/a, tag=sub1, update-interval=3600, enabled=true"]
    );
    assert!(has(d, "proxy-provider \"sub1\"", "resource parser"));
    assert!(has(d, "proxy-provider \"sub1\"", "filter"));
    assert!(has(d, "proxy-provider \"local1\"", "remote (http)"));
    let p = section(o, "policy");
    assert_eq!(
        p[0],
        "static=P, resource-tag-regex=^(?:sub1)$, server-tag-regex=^(?!.*(?:test))(?=.*(?:HK)).*"
    );
    assert!(has(d, "group \"P\"", "\"local1\" was not written"));
    assert_eq!(p[1], "static=Mixed, US");
    assert!(has(d, "group \"Mixed\"", "without fixed members"));
    assert!(p[2].starts_with("url-latency-benchmark=Auto, direct"));
    reparses(o);
}

// ------------------------------------------------------------- rule providers

#[test]
fn rule_providers() {
    let y = r#"proxies:
  - {name: US, type: ss, server: a.example, port: 3, cipher: aes-128-gcm, password: p}
proxy-groups:
  - {name: P, type: select, proxies: [US]}
rule-providers:
  bm: {type: http, behavior: classical, format: yaml, url: "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/OpenAI/OpenAI.yaml", interval: 86400}
  cls: {type: http, behavior: classical, format: text, url: "https://lists.example/proxy.list"}
  dom: {type: inline, behavior: domain, payload: ["+.a.example", "b.example", ".c.example", "*.d.example"]}
  cidr: {type: inline, behavior: ipcidr, payload: ["1.2.3.0/24", "2001:db8::/32"]}
  mixed: {type: inline, behavior: classical, payload: ["DOMAIN-SUFFIX,e.example", "PROCESS-NAME,x.exe", "IP-CIDR,5.6.7.0/24,no-resolve"]}
  file: {type: file, behavior: classical, path: ./rules.txt}
  domtext: {type: http, behavior: domain, format: text, url: "https://lists.example/d.txt"}
  srs: {type: http, behavior: domain, format: srs, url: "https://lists.example/d.srs"}
  supplied: {type: http, behavior: domain, format: mrs, url: "https://lists.example/s.mrs"}
  unused: {type: http, behavior: domain, url: "https://lists.example/u.mrs"}
rules:
  - RULE-SET,bm,P
  - DOMAIN,first.example,DIRECT
  - RULE-SET,dom,REJECT
  - RULE-SET,cidr,DIRECT
  - RULE-SET,mixed,P
  - RULE-SET,file,P
  - RULE-SET,domtext,P
  - RULE-SET,srs,P
  - RULE-SET,supplied,DIRECT
  - RULE-SET,nosuch,P
  - RULE-SET,cls,P
  - MATCH,P
"#;
    let opts = ConvertOptions {
        provider_contents: vec![("supplied".into(), "payload:\n  - '+.s.example'\n".into())],
        ..Default::default()
    };
    let out = qx_with(y, &opts);
    let o = &out.output;
    let d = &out.diagnostics;
    let remote = section(o, "filter_remote");
    // bm comes before every local rule: inserted ahead of them, order kept
    assert_eq!(
        remote[0],
        "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/OpenAI/OpenAI.list, tag=bm, force-policy=P, update-interval=86400, inserted-resource=true, enabled=true"
    );
    // cls comes after every local rule: appended behind them
    assert_eq!(
        remote[1],
        "https://lists.example/proxy.list, tag=cls, force-policy=P, enabled=true"
    );
    assert!(has(d, "rule-provider \"bm\"", "blackmatrix7"));
    assert!(has(d, "rule-provider \"cls\"", "opt-parser"));
    let local = section(o, "filter_local");
    assert_eq!(
        local,
        vec![
            "host, first.example, direct",
            "host-suffix, a.example, reject",
            "host, b.example, reject",
            "host-wildcard, *.c.example, reject",
            "host-wildcard, *.d.example, reject",
            "ip-cidr, 1.2.3.0/24, direct",
            "ip6-cidr, 2001:db8::/32, direct",
            "host-suffix, e.example, P",
            "ip-cidr, 5.6.7.0/24, P",
            "host-suffix, s.example, direct",
            "final, P",
        ]
    );
    assert!(has(d, "rule-provider \"mixed\"", "1 of 3 entries"));
    assert!(has(d, "rule #6 ", "local file list"));
    assert!(has(d, "rule #7 ", "bare domain list"));
    assert!(has(d, "rule #8 ", ".srs"));
    assert!(has(d, "rule #10 ", "does not exist"));
    assert!(has(d, "rule-provider \"unused\"", "not used"));
    reparses(o);
}

#[test]
fn remote_list_order_is_reported_when_it_moves() {
    let y = r#"proxies:
  - {name: US, type: ss, server: a.example, port: 3, cipher: aes-128-gcm, password: p}
rule-providers:
  cls: {type: http, behavior: classical, format: text, url: "https://lists.example/proxy.list"}
rules:
  - DOMAIN,a.example,DIRECT
  - RULE-SET,cls,US
  - DOMAIN,b.example,DIRECT
  - DOMAIN,c.example,DIRECT
  - MATCH,US
"#;
    let out = qx(y);
    // one local rule before, two after: inserting moves it past only one
    assert!(section(&out.output, "filter_remote")[0].contains("inserted-resource=true"));
    assert!(has(&out.diagnostics, "rule #2 ", "ahead of 1 local rule"));
}

// ------------------------------------------------------------- dns / general

#[test]
fn dns_paths() {
    let y = r#"ipv6: false
mode: global
log-level: debug
external-controller: 127.0.0.1:9090
some-unknown-key: 1
hosts:
  a.example: 10.0.0.1
  "+.b.example": ["10.0.0.2", "10.0.0.3"]
  v6.example: "2001:db8::1"
  blocked.example: 127.0.0.1
  alias.example: target.example
dns:
  enable: true
  prefer-h3: true
  enhanced-mode: redir-host
  fake-ip-filter-mode: whitelist
  fake-ip-filter: ["geosite:cn", ".x.example"]
  nameserver: ["223.5.5.5", "udp://1.1.1.1:53", "tcp://8.8.8.8", "https://doh.example/dns-query#PROXY", "quic://dns.adguard.com", "dhcp://en0", "system", "rcode://refused"]
  nameserver-policy:
    "+.corp.example,y.example": ["10.1.1.1", "https://d.example/dns-query", "system", "tls://t.example"]
    "rule-set:foo": 1.1.1.1
tun:
  enable: true
  route-exclude-address: ["10.0.0.0/8", "fd00::/8"]
proxies:
  - {name: US, type: ss, server: a.example, port: 3, cipher: aes-128-gcm, password: p}
"#;
    let out = qx(y);
    let o = &out.output;
    let d = &out.diagnostics;
    let dns = section(o, "dns");
    assert_eq!(
        dns,
        vec![
            "no-ipv6",
            "prefer-doh3",
            "server=223.5.5.5",
            "server=1.1.1.1:53",
            "doh-server=https://doh.example/dns-query",
            "doq-server=quic://dns.adguard.com",
            "server=/corp.example/10.1.1.1",
            "doh-server=/corp.example/https://d.example/dns-query",
            "server=/corp.example/system",
            "server=/*.corp.example/10.1.1.1",
            "doh-server=/*.corp.example/https://d.example/dns-query",
            "server=/*.corp.example/system",
            "server=/y.example/10.1.1.1",
            "doh-server=/y.example/https://d.example/dns-query",
            "server=/y.example/system",
            "address=/a.example/10.0.0.1",
            "address=/b.example/10.0.0.2",
            "address=/*.b.example/10.0.0.2",
            "address=/v6.example/[2001:db8::1]",
            "alias=/alias.example/target.example",
        ]
    );
    for s in ["tcp://", "dhcp://", "\"system\"", "rcode://"] {
        assert!(has(d, "dns", s), "{s}");
    }
    assert!(has(d, "corp.example", "tls://t.example"));
    assert!(has(d, "rule-set:foo", "domains and wildcards only"));
    assert!(has(d, "hosts \"+.b.example\"", "one address"));
    assert!(has(d, "hosts \"blocked.example\"", "127.0.0.1"));
    assert!(has(d, "dns", "whitelist"));
    assert!(has(d, "dns", "placeholder IPs except"));
    assert!(has(
        d,
        "dns",
        "\"geosite:cn\" has no dns_exclusion_list form"
    ));
    let g = section(o, "general");
    assert!(g.contains(&"dns_exclusion_list=*.x.example"));
    assert!(g.contains(&"excluded_routes=10.0.0.0/8, fd00::/8"));
    assert!(has(d, "general", "running mode"));
    assert!(has(d, "general", "external-controller"));
    assert!(has(d, "general", "some-unknown-key"));
}

#[test]
fn dns_disabled_and_sub_rules() {
    let y = r#"dns: {enable: false, nameserver: [1.1.1.1]}
proxies:
  - {name: US, type: ss, server: a.example, port: 3, cipher: aes-128-gcm, password: p}
sub-rules:
  s1: [DOMAIN,a.example,US]
rules:
  - SUB-RULE,(NETWORK,TCP),s1
  - USER-AGENT,Agent*,US
  - IP-ASN,AS13335,US
  - DOMAIN-WILDCARD,*.w?.example,US
"#;
    let out = qx(y);
    assert!(has(&out.diagnostics, "dns", "disabled"));
    assert!(!out.output.contains("server=1.1.1.1"));
    assert!(has_kind(&out.diagnostics, "sub-rules", Kind::Unsupported));
    let local = section(&out.output, "filter_local");
    assert_eq!(
        local,
        vec![
            "user-agent, Agent*, US",
            "ip-asn, 13335, US",
            "host-wildcard, *.w?.example, US",
            "final, direct"
        ]
    );
    assert!(has(&out.diagnostics, "filter_local", "final, direct"));
}

// ------------------------------------------------------------- input parser

const QX_CONF: &str = r#"
; Quantumult X sample with fake credentials
[general]
server_check_url=http://cp.example/generate_204
dns_exclusion_list = *.cmpassport.com, id6.me
profile_img_url=http://x.example/i.png

[dns]
no-ipv6
prefer-doh3
no-system
server = 223.5.5.5
server = 8.8.8.8:53, excluded_ssids=SSID1
doh-server = https://d1.example/dns-query, https://d2.example/dns-query
doq-server = quic://dns.adguard.com
server = /*.example2.com/223.5.5.5
server = /example0.com/system
address = /example5.com/192.168.16.18
address = /example6.com/[2001:db8::8]
alias = /example7.com/another-example.com
circumvent-ipv4-answer = 127.0.0.1

[policy]
static = Main, Auto, Fall, ss-ws, direct, img-url=http://x.example/icon.png
url-latency-benchmark = Auto, vmess-tls, vless-reality, check-interval=600, alive-checking=false, tolerance=10
available = Fall, trojan-wss, hy2
round-robin = RR, socks-tls, http-tls
dest-hash = DH, anytls, mieru
ssid = Net, Main, direct, LINK_22E171:Auto
static = Remote, resource-tag-regex=^sub, server-tag-regex=HK
static = Uses, proxy, reject

[server_remote]
https://sub.example/a, tag=sub1, update-interval=3600, as-policy=available, img-url=http://x.example/a.png
https://sub.example/b, tag=sub2, enabled=false

[server_local]
shadowsocks=203.0.113.1:443, method=aes-128-gcm, password=pwd, obfs=wss, obfs-host=cdn.example, obfs-uri=/ws, tls-verification=true, fast-open=false, udp-relay=true, tag=ss-ws
shadowsocks=203.0.113.2:80, method=chacha20, password=pwd, obfs=http, obfs-host=bing.com, obfs-uri=/r, udp-over-tcp=sp.v2, tag=ss-http
shadowsocks=203.0.113.3:443, method=chacha20, password=pwd, ssr-protocol=auth_chain_b, ssr-protocol-param=def, obfs=tls1.2_ticket_fastauth, obfs-host=bing.com, tag=ssr
shadowsocks=203.0.113.4:443, method=chacha20, password=pwd, obfs=over-tls, obfs-host=tls.example, tls-verification=true, server_check_url=http://x.example, tag=ss-tls
vmess=203.0.113.5:443, method=chacha20-ietf-poly1305, password=23ad6b10-8d1a-40f7-8ad0-e3e35cd32291, obfs=over-tls, obfs-host=vm.example, tls-verification=true, tls-alpn=02:68:32, aead=false, tag=vmess-tls
vmess=203.0.113.6:80, method=none, password=23ad6b10-8d1a-40f7-8ad0-e3e35cd32291, obfs=http, obfs-host=h.example, obfs-uri=/p, tag=vmess-http
vless=203.0.113.7:443, method=none, password=23ad6b10-8d1a-40f7-8ad0-e3e35cd32291, obfs=over-tls, tls-host=apple.com, reality-base64-pubkey=k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk, reality-hex-shortid=0123456789abcdef, vless-flow=xtls-rprx-vision, udp-relay=true, tag=vless-reality
vless=203.0.113.8:443, method=none, password=23ad6b10-8d1a-40f7-8ad0-e3e35cd32291, obfs=wss, obfs-host=vl.example, obfs-uri=/ws, tls-verification=false, tag=vless-wss
trojan=203.0.113.9:443, password=pwd, obfs=wss, obfs-host=tj.example, obfs-uri=/path, tls-verification=true, tls-pubkey-sha256=eb5ec6684564fd0d04975903ed75342d1b9fdc2096ea54b4cf8caf4740f4ae25, udp-relay=true, tag=trojan-wss
trojan=203.0.113.10:443, password=pwd, over-tls=true, tls-host=tj.example, tls-verification=true, tls-cert-sha256=b0088370d6c8e02d6e38c443abf81be2aaf1e18f00435aaf0b39852c338f7aaa, tls13=true, tag=trojan-tls
http=203.0.113.11:443, username=name, password=pwd, over-tls=true, tls-host=h.example, tls-verification=true, tag=http-tls
socks5=[2001:db8::2]:1080, username=name, password=pwd, over-tls=true, tls-host=s.example, tls-verification=true, tag=socks-tls
anytls=203.0.113.12:443, password=pwd, over-tls=true, tls-host=a.example, udp-relay=true, tag=anytls
hysteria2=203.0.113.13:443, password=pwd, salamander-password=obfskey, port-hopping=443, 20000-50000, port-hopping-interval=30, download-bandwidth=100, tls-host=hy.example, tls-verification=true, udp-relay=true, tag=hy2
hysteria2=203.0.113.14:443, password=pwd, gecko-password=obfskey, tag=hy2-gecko
mieru=203.0.113.15:443, username=name, password=pwd, udp-relay=true, udp-over-tcp=true, tag=mieru
wireguard=203.0.113.16:51820, tag=wg

[filter_remote]
FILTER_LAN, tag=LAN, force-policy=direct, inserted-resource=true, enabled=true
https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/OpenAI/OpenAI.list, tag=OpenAI, force-policy=Main, update-interval=86400, opt-parser=false, enabled=true
https://lists.example/own.list, tag=Own, force-policy=reject-200, inserted-resource=true, enabled=true
https://lists.example/nopolicy.list, tag=NoPolicy, enabled=true
https://lists.example/off.list, tag=Off, force-policy=direct, enabled=false

[filter_local]
host, www.google.com, Main
HOST-SUFFIX, googleapis.com, Main, force-cellular
host-keyword, adsite, reject-img
host-wildcard, *.goo?le.com, Auto
user-agent, ?abc*, Main
ip-cidr, 10.0.0.0/8, direct, no-resolve
ip6-cidr, 2001:4860::/32, direct
geoip, cn, direct
ip-asn, 6185, Main
FINAL, Main

[rewrite_local]
^http://example\.com/a url reject
[mitm]
hostname = *.example.com
"#;

#[test]
fn input_detects_and_parses_whole_config() {
    assert!(quanx::detect(QX_CONF));
    let (cfg, d) = parse_qx(QX_CONF);
    let names: Vec<&str> = cfg.proxies.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names.len(), 15, "{names:?}");
    assert!(has(&d, "input line", "Gecko"));
    assert!(has(&d, "input line", "unknown node type \"wireguard\""));
    let p = |n: &str| cfg.proxies.iter().find(|p| p.name == n).unwrap();

    match &p("ss-ws").protocol {
        Protocol::Shadowsocks {
            plugin:
                Some(SsPlugin::V2ray {
                    tls: true,
                    host,
                    path,
                    skip_cert_verify,
                    ..
                }),
            ..
        } => {
            assert_eq!(host.as_deref(), Some("cdn.example"));
            assert_eq!(path.as_deref(), Some("/ws"));
            assert_eq!(*skip_cert_verify, Some(false));
        }
        x => panic!("{x:?}"),
    }
    assert_eq!(p("ss-ws").dial.tfo, Some(false));
    match &p("ss-http").protocol {
        Protocol::Shadowsocks {
            plugin: Some(SsPlugin::Obfs { mode, .. }),
            udp_over_tcp_version: Some(2),
            ..
        } => assert_eq!(mode, "http"),
        x => panic!("{x:?}"),
    }
    assert!(has(&d, "ss-http", "request path"));
    assert!(
        matches!(&p("ssr").protocol, Protocol::ShadowsocksR { protocol, obfs, .. } if protocol == "auth_chain_b" && obfs == "tls1.2_ticket_fastauth")
    );
    assert!(p("ss-tls").tls.as_ref().unwrap().enabled);
    assert!(has(&d, "ss-tls", "server_check_url"));
    let vm = p("vmess-tls");
    assert!(
        matches!(&vm.protocol, Protocol::Vmess { alter_id: 1, security, .. } if security == "chacha20-poly1305")
    );
    assert_eq!(vm.tls.as_ref().unwrap().alpn, vec!["h2".to_string()]);
    assert_eq!(vm.tls.as_ref().unwrap().sni.as_deref(), Some("vm.example"));
    assert!(
        matches!(&p("vmess-http").transport, Some(Transport::Http { paths, hosts, .. }) if paths == &["/p"] && hosts == &["h.example"])
    );
    let vr = p("vless-reality");
    let t = vr.tls.as_ref().unwrap();
    assert_eq!(t.sni.as_deref(), Some("apple.com"));
    assert_eq!(t.reality.as_ref().unwrap().short_id, "0123456789abcdef");
    assert!(
        matches!(&vr.protocol, Protocol::Vless { flow: Some(f), .. } if f == "xtls-rprx-vision")
    );
    assert_eq!(p("vless-wss").tls.as_ref().unwrap().insecure, Some(true));
    assert!(
        matches!(&p("trojan-wss").transport, Some(Transport::Ws { path, host: Some(h), .. }) if path == "/path" && h == "tj.example")
    );
    assert!(has(&d, "trojan-wss", "public-key pinning"));
    assert!(
        p("trojan-tls")
            .tls
            .as_ref()
            .unwrap()
            .cert_fingerprint
            .is_some()
    );
    assert_eq!(p("socks-tls").server, "2001:db8::2");
    // tls-verification omitted means no check in Quantumult X
    assert_eq!(p("anytls").tls.as_ref().unwrap().insecure, Some(true));
    match &p("hy2").protocol {
        Protocol::Hysteria2 {
            ports,
            hop_interval,
            obfs,
            obfs_password,
            down,
            ..
        } => {
            assert_eq!(ports.as_deref(), Some("443,20000-50000"));
            assert_eq!(*hop_interval, Some(30));
            assert_eq!(obfs.as_deref(), Some("salamander"));
            assert_eq!(obfs_password.as_deref(), Some("obfskey"));
            assert_eq!(down.as_deref(), Some("100 Mbps"));
        }
        x => panic!("{x:?}"),
    }
    assert!(
        matches!(&p("mieru").protocol, Protocol::Mieru { transport: Some(t), .. } if t == "TCP")
    );

    // groups
    let g = |n: &str| cfg.groups.iter().find(|g| g.name == n).unwrap();
    assert_eq!(g("Main").members, vec!["Auto", "Fall", "ss-ws", "DIRECT"]);
    assert_eq!(g("Main").icon.as_deref(), Some("http://x.example/icon.png"));
    let auto = g("Auto");
    assert_eq!(auto.kind, GroupKind::UrlTest);
    assert_eq!(
        (auto.interval, auto.tolerance, auto.lazy),
        (Some(600), Some(10), Some(true))
    );
    assert_eq!(auto.url.as_deref(), Some("http://cp.example/generate_204"));
    assert_eq!(g("Fall").kind, GroupKind::Fallback);
    assert!(
        matches!(&g("DH").kind, GroupKind::LoadBalance { strategy: Some(s) } if s == "consistent-hashing")
    );
    assert_eq!(g("Net").members, vec!["Main", "DIRECT", "Auto"]);
    assert!(has(&d, "group \"Net\"", "ssid"));
    assert_eq!(g("Remote").use_providers, vec!["sub1"]);
    assert_eq!(g("Remote").filter.as_deref(), Some("HK"));
    assert_eq!(g("sub1").use_providers, vec!["sub1"]);
    assert_eq!(g("sub1").kind, GroupKind::Fallback);
    assert_eq!(g("Uses").members, vec!["proxy", "REJECT"]);
    assert!(g("proxy").members.contains(&"Main".to_string()));
    assert_eq!(cfg.proxy_providers.len(), 1);

    // rules: inserted remote lists, local rules, other remote lists, final
    let raws: Vec<&str> = cfg.rules.iter().map(|r| r.raw.as_str()).collect();
    assert_eq!(
        raws,
        vec![
            "GEOIP,LAN,DIRECT",
            "RULE-SET,Own,REJECT",
            "DOMAIN,www.google.com,Main",
            "DOMAIN-SUFFIX,googleapis.com,Main",
            "DOMAIN-KEYWORD,adsite,REJECT",
            "DOMAIN-WILDCARD,*.goo?le.com,Auto",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR6,2001:4860::/32,DIRECT",
            "GEOIP,CN,DIRECT",
            "IP-ASN,6185,Main",
            "RULE-SET,OpenAI,Main",
            "MATCH,Main",
        ]
    );
    assert!(has(&d, "input line", "user-agent"));
    assert!(has(&d, "input line", "force-cellular"));
    assert!(has(&d, "input line", "without force-policy"));
    let bm = cfg
        .rule_providers
        .iter()
        .find(|p| p.name == "OpenAI")
        .unwrap();
    assert_eq!(
        bm.url.as_deref(),
        Some(
            "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/OpenAI/OpenAI.list"
        )
    );
    assert!(has(&d, "rule-provider \"Own\"", "Quantumult X syntax"));
    assert!(!cfg.rule_providers.iter().any(|p| p.name == "Off"));

    // dns
    let dns = cfg.dns.as_ref().unwrap();
    assert_eq!(dns.ipv6, Some(false));
    assert_eq!(dns.prefer_h3, Some(true));
    assert_eq!(
        dns.nameserver,
        vec![
            "223.5.5.5",
            "8.8.8.8:53",
            "https://d1.example/dns-query",
            "https://d2.example/dns-query",
            "quic://dns.adguard.com"
        ]
    );
    assert_eq!(dns.fake_ip_filter, vec!["+.cmpassport.com", "id6.me"]);
    assert!(
        dns.nameserver_policy
            .contains(&("+.example2.com".into(), vec!["223.5.5.5".into()]))
    );
    assert!(
        dns.nameserver_policy
            .contains(&("example0.com".into(), vec!["system".into()]))
    );
    assert!(
        cfg.hosts
            .contains(&("example6.com".into(), vec!["2001:db8::8".into()]))
    );
    assert!(
        cfg.hosts
            .contains(&("example7.com".into(), vec!["another-example.com".into()]))
    );
    assert!(has(&d, "dns", "excluded_ssids"));
    assert!(has(&d, "dns", "no equivalent"));
    assert!(has(&d, "general", "app setting"));
    assert!(has(&d, "[rewrite_local]", "out of scope"));
    assert!(has(&d, "[mitm]", "out of scope"));
}

#[test]
fn input_to_other_targets_and_back() {
    let (cfg, mut d) = parse_qx(QX_CONF);
    for t in ["mihomo", "sing-box", "quantumultx"] {
        let out =
            submorph::target_by_id(t)
                .unwrap()
                .render(&cfg, &ConvertOptions::default(), &mut d);
        assert!(out.contains("vless-reality"), "{t}");
    }
    let out =
        submorph::target_by_id("qx")
            .unwrap()
            .render(&cfg, &ConvertOptions::default(), &mut d);
    assert!(out.contains("port-hopping=443,20000-50000, port-hopping-interval=30"));
    assert!(out.contains("available=sub1, resource-tag-regex=^(?:sub1)$"));
    assert!(out.contains(
        "static=Remote, resource-tag-regex=^(?:sub1)$, server-tag-regex=^(?=.*(?:HK)).*"
    ));
    assert!(out.contains("static=Uses, proxy_, reject"));
    reparses(&out);
}

#[test]
fn input_bare_node_list() {
    let text = "shadowsocks=203.0.113.1:8388, method=aes-128-gcm, password=pwd, tag=A\n;comment\nshadowsocks=203.0.113.1:8388, method=aes-128-gcm, password=pwd, tag=A\nbroken line\nvmess=203.0.113.2:443, method=none, tag=bad\n";
    assert!(quanx::detect(text));
    let (cfg, d) = parse_qx(text);
    assert_eq!(cfg.proxies.len(), 2);
    assert_eq!(cfg.proxies[1].name, "A 2");
    assert!(has(&d, "input line 4", "is not host:port"));
    assert!(has(&d, "input line 5", "missing password"));
    assert!(!quanx::detect(
        "[General]\n[Proxy]\nA = ss, a.example, 1, encrypt-method=aes-128-gcm, password=p\n"
    ));
}

/// Render every sample to QX, parse it back and compare names and key fields.
#[test]
fn round_trip_samples() {
    for s in ["full.yaml", "links.txt", "singbox.json", "messy.yaml"] {
        let (src, _) = submorph::parse(&sample(s), &Default::default()).unwrap();
        let out = qx(&sample(s));
        let (back, _) = parse_qx(&out.output);
        for p in &back.proxies {
            let orig = src
                .proxies
                .iter()
                .find(|o| o.name == p.name)
                .unwrap_or_else(|| panic!("{s}: {} has no source node", p.name));
            assert_eq!(orig.server, p.server, "{s} {}", p.name);
            if orig.port != 0 {
                assert_eq!(orig.port, p.port, "{s} {}", p.name);
            }
            let key = |pr: &Protocol| -> Option<String> {
                match pr {
                    Protocol::Shadowsocks { password, .. }
                    | Protocol::ShadowsocksR { password, .. }
                    | Protocol::Trojan { password }
                    | Protocol::Hysteria2 { password, .. }
                    | Protocol::AnyTls { password, .. } => Some(password.clone()),
                    Protocol::Vmess { uuid, .. } | Protocol::Vless { uuid, .. } => {
                        Some(uuid.clone())
                    }
                    Protocol::Socks5 { password, .. } | Protocol::Http { password, .. } => {
                        password.clone()
                    }
                    Protocol::Mieru { password, .. } => Some(password.clone()),
                    _ => None,
                }
            };
            assert_eq!(key(&orig.protocol), key(&p.protocol), "{s} {}", p.name);
            assert_eq!(
                orig.protocol.clash_type(),
                p.protocol.clash_type(),
                "{s} {}",
                p.name
            );
            assert_eq!(
                orig.tls.as_ref().and_then(|t| t.reality.clone()),
                p.tls.as_ref().and_then(|t| t.reality.clone()),
                "{s} {}",
                p.name
            );
        }
        // every node QX can carry came back
        let dropped = out
            .diagnostics
            .items
            .iter()
            .filter(|x| x.message.starts_with("node dropped"))
            .count();
        let direct = src
            .proxies
            .iter()
            .filter(|p| matches!(p.protocol, Protocol::Direct))
            .count();
        assert_eq!(
            back.proxies.len() + dropped + direct,
            src.proxies.len(),
            "{s}"
        );
        // names that collide with QX built-ins come back with a `_` suffix
        let gnames: Vec<&str> = back
            .groups
            .iter()
            .map(|g| g.name.trim_end_matches('_'))
            .collect();
        for g in &src.groups {
            if !matches!(g.kind, GroupKind::Relay) {
                assert!(gnames.contains(&g.name.as_str()), "{s}: group {}", g.name);
            }
        }
    }
}

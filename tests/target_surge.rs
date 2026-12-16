//! Surge and Surfboard: output for every sample protocol, groups, rules,
//! providers and DNS, every diagnostic path, the Surfboard differences, the
//! Surge profile input, and render -> parse round trips.

use submorph::input::surge;
use submorph::model::*;
use submorph::{ConvertOptions, Diagnostics, target_by_id};

fn sample(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/bench/samples/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn data(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn parse_any(text: &str) -> Config {
    submorph::parse(text, &Default::default()).unwrap().0
}

fn render(cfg: &Config, target: &str) -> (String, Diagnostics) {
    render_opts(cfg, target, &ConvertOptions::default())
}

fn render_opts(cfg: &Config, target: &str, opts: &ConvertOptions) -> (String, Diagnostics) {
    let mut d = Diagnostics::default();
    let out = target_by_id(target).unwrap().render(cfg, opts, &mut d);
    (out, d)
}

/// Parses a Surge profile the way `submorph::parse` will once it is wired.
fn surge_parse(text: &str) -> (Config, Diagnostics) {
    let mut d = Diagnostics::default();
    let mut c = surge::parse(text, &mut d).expect("not a Surge profile");
    submorph::input::validate_proxies(&mut c, &mut d);
    submorph::input::fix_references(&mut c, &mut d);
    (c, d)
}

fn has(d: &Diagnostics, needle: &str) -> bool {
    d.items.iter().any(|x| x.to_string().contains(needle))
}

#[track_caller]
fn assert_diag(d: &Diagnostics, needles: &[&str]) {
    for n in needles {
        assert!(
            has(d, n),
            "missing diagnostic containing {n:?}; got:\n{}",
            d.items
                .iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

fn line<'a>(out: &'a str, prefix: &str) -> &'a str {
    out.lines()
        .find(|l| l.starts_with(prefix))
        .unwrap_or_else(|| panic!("no line starting with {prefix:?} in\n{out}"))
}

fn section<'a>(out: &'a str, name: &str) -> Vec<&'a str> {
    out.lines()
        .skip_while(|l| *l != format!("[{name}]"))
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .filter(|l| !l.is_empty())
        .collect()
}

const SAMPLES: &[&str] = &[
    "full.yaml",
    "full.json",
    "messy.yaml",
    "singbox.json",
    "links.txt",
    "links.b64",
];

// ------------------------------------------------------------ output

#[test]
fn every_sample_node_is_written_or_reported() {
    for s in SAMPLES {
        let cfg = parse_any(&sample(s));
        for t in ["surge", "surfboard"] {
            let (out, d) = render(&cfg, t);
            let proxies = section(&out, "Proxy");
            for p in &cfg.proxies {
                let written = proxies
                    .iter()
                    .any(|l| l.starts_with(&format!("{} = ", p.name)));
                let reported = d
                    .items
                    .iter()
                    .any(|x| x.location == format!("proxy {:?}", p.name));
                assert!(
                    written || reported,
                    "{s} -> {t}: node {:?} silently lost",
                    p.name
                );
            }
            for g in &cfg.groups {
                let written = section(&out, "Proxy Group")
                    .iter()
                    .any(|l| l.starts_with(&format!("{} = ", g.name)));
                assert!(
                    written || has(&d, &format!("group {:?}", g.name)),
                    "{s} -> {t}: group {:?} silently lost",
                    g.name
                );
            }
            assert!(
                section(&out, "Rule").last().unwrap().starts_with("FINAL,"),
                "{s} -> {t}: FINAL must be last"
            );
        }
    }
}

#[test]
fn full_yaml_protocols_on_surge() {
    let (out, d) = render(&parse_any(&sample("full.yaml")), "surge");
    assert!(line(&out, "SS-2022 HK = ").contains("encrypt-method=2022-blake3-aes-128-gcm"));
    assert!(line(&out, "SS-2022 HK = ").contains("udp-relay=true"));
    assert!(line(&out, "SS obfs JP = ").contains("obfs=http, obfs-host=bing.com"));
    let vm = line(&out, "VMess WS TLS = ");
    for k in [
        "vmess, vm.example.com, 443",
        "username=11111111-2222-3333-4444-555555555555",
        "vmess-aead=true",
        "tls=true",
        "ws=true",
        "ws-path=/vmws",
        "ws-headers=Host:vm.example.com",
        "sni=vm.example.com",
    ] {
        assert!(vm.contains(k), "{vm} lacks {k}");
    }
    let vl = line(&out, "VLESS Reality Vision = ");
    assert!(vl.contains("flow=xtls-rprx-vision"));
    assert!(vl.contains("reality-public-key="));
    assert!(vl.contains("reality-short-id=0123abcd"));
    assert!(vl.contains("client-fingerprint="));
    let hy = line(&out, "Hysteria2 hop = ");
    assert!(hy.contains("port-hopping=\"20000-30000\""));
    assert!(hy.contains("salamander-password=obfsfake"));
    assert!(hy.contains("download-bandwidth=200"));
    assert!(
        line(&out, "TUIC v5 = ").starts_with("TUIC v5 = tuic-v5, tuic.example.com, 443, uuid=")
    );
    assert!(line(&out, "AnyTLS = ").contains("anytls, any.example.com, 443, password=fakepass"));
    assert_eq!(
        line(&out, "WireGuard = "),
        "WireGuard = wireguard, section-name=wg-1"
    );
    let wg = section(&out, "WireGuard wg-1");
    assert!(wg.iter().any(|l| l.starts_with("private-key = ")));
    assert!(wg.iter().any(|l| l.starts_with("self-ip = 172.16.0.2")));
    assert!(wg.iter().any(|l| l.starts_with("peer = (public-key = ")));
    assert!(
        line(&out, "SSH = ").contains("ssh, 203.0.113.40, 22, username=user, password=fakepass")
    );
    assert!(line(&out, "SOCKS5 = ").contains("username=u, password=p"));
    assert!(line(&out, "HTTP TLS = ").starts_with("HTTP TLS = https, 203.0.113.51, 443"));
    assert_diag(
        &d,
        &[
            "proxy \"SS v2ray-plugin\": node dropped: Surge has no v2ray-plugin",
            "proxy \"VMess gRPC\": node dropped",
            "proxy \"VMess H2\": node dropped",
            "proxy \"VMess HTTP obfs\": node dropped",
            "proxy \"Trojan gRPC\": node dropped",
            "VLESS needs Surge iOS 6.0+",
            "Surge advertises only the download bandwidth",
        ],
    );
}

#[test]
fn links_protocols_on_both_flavors() {
    let cfg = parse_any(&sample("links.txt"));
    let (surge_out, _) = render(&cfg, "surge");
    let (sfb, d) = render(&cfg, "surfboard");
    // Surge keeps legacy stream ciphers and SSR is dropped on both
    assert!(surge_out.contains("encrypt-method=aes-256-cfb"));
    assert_diag(
        &d,
        &[
            "Surfboard does not support the Shadowsocks cipher `aes-256-cfb`",
            "Surfboard has no ShadowsocksR",
            "Surfboard has no Hysteria v1",
        ],
    );
    assert!(
        section(&sfb, "Proxy")
            .iter()
            .all(|l| !l.contains("aes-256-cfb"))
    );
}

#[test]
fn surfboard_differences() {
    let cfg = parse_any(&sample("full.yaml"));
    let (out, d) = render(&cfg, "surfboard");
    // positional credentials, no SSH, no vmess-aead key, http test URL
    assert_eq!(
        line(&out, "SOCKS5 = "),
        "SOCKS5 = socks5, 203.0.113.50, 1080, u, p"
    );
    assert!(line(&out, "HTTP TLS = ").starts_with("HTTP TLS = https, 203.0.113.51, 443, u, p"));
    assert!(!out.contains("SSH = "));
    assert!(!line(&out, "VMess WS TLS = ").contains("vmess-aead"));
    assert!(line(&out, "proxy-test-url = ").contains("http://"));
    assert!(line(&out, "自动选择 = ").contains("url=http://"));
    assert!(!out.contains("hijack-dns"));
    assert!(!out.contains("RULE-SET,LAN"));
    assert!(out.contains("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"));
    assert!(!line(&out, "AnyTLS = ").contains("client-fingerprint"));
    assert_diag(
        &d,
        &[
            "Surfboard has no SSH proxy",
            "Surfboard has no TLS fingerprint option",
            "Surfboard only accepts http:// test URLs",
        ],
    );
    // a positional value containing `=` is quoted
    let mut c = cfg.clone();
    c.proxies.retain(|p| p.name == "SOCKS5");
    if let Protocol::Socks5 { password, .. } = &mut c.proxies[0].protocol {
        *password = Some("a=b".into());
    }
    let (out, _) = render(&c, "surfboard");
    assert!(line(&out, "SOCKS5 = ").ends_with("u, \"a=b\""));
}

#[test]
fn groups() {
    let (out, d) = render(&parse_any(&sample("full.yaml")), "surge");
    assert_eq!(
        line(&out, "节点选择 = "),
        "节点选择 = select, 自动选择, 故障转移, 负载均衡, 香港, DIRECT"
    );
    assert!(line(&out, "自动选择 = ").contains("url-test, SS-2022 HK"));
    assert!(line(&out, "自动选择 = ").contains("interval=300, tolerance=50"));
    assert!(line(&out, "故障转移 = ").starts_with("故障转移 = fallback, "));
    assert!(line(&out, "负载均衡 = ").contains("persistent=true"));
    assert_diag(
        &d,
        &["group \"负载均衡\": group has no usable members; DIRECT added"],
    );

    let cfg = parse_any(&data("surge_edge.yaml"));
    let (out, d) = render(&cfg, "surge");
    assert_eq!(line(&out, "Relay = "), "Relay = select, Relay 2·Chain");
    assert!(line(&out, "Relay 2·Chain = ").contains("underlying-proxy=Relay 1·STLS"));
    assert_eq!(line(&out, "Smart = "), "Smart = smart, STLS");
    assert!(line(&out, "Auto = ").contains("timeout=2, hidden=true, icon-url="));
    assert_eq!(line(&out, "Filtered = "), "Filtered = select, VM1");
    assert_diag(
        &d,
        &[
            "Surge has no relay group",
            "member PASS removed",
            "unknown group type `weird`; converted to select",
            "1500 ms rounded up to 2 s",
            "Surge always tests lazily",
            "instead of round-robin",
            "not per source and destination",
            "regex not understood",
            "Surge cannot read Clash proxy providers",
        ],
    );
}

#[test]
fn rules() {
    let (out, d) = render(&parse_any(&sample("full.yaml")), "surge");
    let rules = section(&out, "Rule");
    for r in [
        "DOMAIN-WILDCARD,ads[0-9]*.example.net,REJECT",
        "DEST-PORT,22,DIRECT",
        "AND,((DOMAIN-SUFFIX,example.org),(PROTOCOL,UDP)),REJECT",
        "IP-CIDR6,fd00::/8,DIRECT,no-resolve",
        "RULE-SET,LAN,DIRECT,no-resolve",
        "GEOIP,CN,DIRECT",
        "FINAL,漏网之鱼",
    ] {
        assert!(rules.contains(&r), "missing rule {r}");
    }
    assert!(
        rules
            .iter()
            .any(|r| r.starts_with("RULE-SET,https://") && r.ends_with(",自动选择"))
    );
    assert_diag(
        &d,
        &[
            "Surge has no DOMAIN-REGEX",
            "Surge has no GEOSITE; uses blackmatrix7 OpenAI.list",
            "PROCESS-NAME rules work on Surge Mac only",
        ],
    );

    let (out, d) = render(&parse_any(&data("surge_edge.yaml")), "surge");
    let rules = section(&out, "Rule");
    for r in [
        "SRC-IP,192.168.1.0/24,DIRECT",
        "DEST-PORT,8000-9000,DIRECT",
        "SRC-PORT,1000,DIRECT",
        "SRC-PORT,2000,DIRECT",
        "IN-PORT,7890,DIRECT",
        "PROCESS-NAME,*chrome*,DIRECT",
        "NOT,((DOMAIN,x.example)),DIRECT",
        "AND,((PROTOCOL,TCP),(DOMAIN,y.example)),DIRECT",
    ] {
        assert!(rules.contains(&r), "missing rule {r}");
    }
    assert_diag(
        &d,
        &[
            "Surge has no SRC-GEOIP rule",
            "Surge has no IN-TYPE rule",
            "Surge has no UID rule",
            "Surge has no DSCP rule",
            "too complex for a wildcard",
            "Surge has no sub-rules",
            "no Surge-format list is known for \"nosuchcategory\"",
            "Surge has no PASS policy",
        ],
    );

    // a rule list without a final rule gets FINAL,DIRECT
    let y = "proxies:\n  - {name: a, type: trojan, server: s.example, port: 443, password: p}\nproxy-groups:\n  - {name: G, type: select, proxies: [a]}\nrules:\n  - DOMAIN,x.example,G\n";
    let (out, d) = render(&parse_any(y), "surfboard");
    assert_eq!(section(&out, "Rule").last(), Some(&"FINAL,DIRECT"));
    assert_diag(&d, &["needs a FINAL rule; added `FINAL,DIRECT`"]);
}

#[test]
fn rule_providers() {
    let cfg = parse_any(&data("surge_edge.yaml"));
    let (out, d) = render(&cfg, "surge");
    assert!(out.contains("RULE-SET,https://r.example/custom.list,Auto,update-interval=600"));
    assert_eq!(
        section(&out, "Ruleset inl"),
        vec!["DOMAIN-SUFFIX,a.example", "DOMAIN,b.example"]
    );
    assert_eq!(
        section(&out, "Ruleset ipl"),
        vec![
            "IP-CIDR,1.1.1.0/24,no-resolve",
            "IP-CIDR6,2606:4700::/32,no-resolve"
        ]
    );
    assert_diag(
        &d,
        &["rule-provider \"custom\": Clash classical text lists"],
    );
    // Surfboard has no inline sets: they are expanded in place
    let (out, d) = render(&cfg, "surfboard");
    assert!(!out.contains("[Ruleset"));
    assert!(section(&out, "Rule").contains(&"DOMAIN-SUFFIX,a.example,DIRECT"));
    assert_diag(
        &d,
        &["rule-provider \"cls\": 1 of 3 entries have no Surfboard equivalent"],
    );

    // binary and yaml lists: dropped with their rules unless content is supplied
    let cfg = parse_any(&sample("full.yaml"));
    let (_, d) = render(&cfg, "surge");
    assert_diag(
        &d,
        &[
            "rule-provider \"ads\": dropped with the rules that use it",
            "rule-provider \"telegram-ip\": dropped",
            "rule #1 (RULE-SET,ads,REJECT): rule dropped",
        ],
    );
    let opts = ConvertOptions {
        provider_contents: vec![(
            "telegram-ip".into(),
            "payload:\n  - 91.108.4.0/22\n  - 2001:b28:f23d::/48\n".into(),
        )],
        ..Default::default()
    };
    let mut cfg2 = cfg.clone();
    let mut sink = Diagnostics::default();
    submorph::apply_provider_contents(&mut cfg2, &opts, &mut sink);
    let (out, _) = render_opts(&cfg2, "surge", &opts);
    let set = section(&out, "Ruleset telegram-ip");
    assert!(set.contains(&"IP-CIDR,91.108.4.0/22,no-resolve"));
    assert!(out.contains("RULE-SET,telegram-ip,节点选择"));
}

#[test]
fn dns_and_hosts() {
    let (out, _) = render(&parse_any(&sample("full.yaml")), "surge");
    assert_eq!(line(&out, "dns-server = "), "dns-server = 223.5.5.5");
    assert!(line(&out, "encrypted-dns-server = ").contains("https://dns.alidns.com/dns-query"));
    assert!(line(&out, "always-real-ip = ").contains("*.lan"));
    let host = section(&out, "Host");
    assert!(host.contains(&"internal.example = server:10.0.0.53"));
    assert!(host.contains(&"*.internal.example = server:10.0.0.53"));

    let cfg = parse_any(&data("surge_edge.yaml"));
    let (out, d) = render(&cfg, "surge");
    let host = section(&out, "Host");
    assert!(host.contains(&"router.lan = 192.168.1.1"));
    assert!(host.contains(&"alias.example = target.example"));
    assert!(host.contains(
        &"RULE-SET:https://r.example/custom.list = server:https://doh.example/dns-query,quic://doq.example"
    ));
    assert_diag(
        &d,
        &[
            "dns.example.com: Surge plain DNS servers must be IP addresses",
            "Surge queries all servers at once and has no separate fallback list",
            "geoip:cn: IP-based keys cannot select a DNS server",
            "use-hosts / use-system-hosts / prefer-h3",
        ],
    );
    let (out, d) = render(&cfg, "surfboard");
    assert!(!section(&out, "Host").iter().any(|l| l.contains("quic://")));
    assert_diag(
        &d,
        &[
            "Surfboard [Host] only takes DoH (https://) servers; quic://doq.example was dropped from 1 entry",
            "Surfboard always sends DNS queries directly",
        ],
    );
}

#[test]
fn edge_diagnostics_surge() {
    let (out, d) = render(&parse_any(&data("surge_edge.yaml")), "surge");
    assert!(
        line(&out, "STLS = ")
            .contains("shadow-tls-password=sp, shadow-tls-sni=cdn.example, shadow-tls-version=3")
    );
    assert!(line(&out, "TUIC4 = ").starts_with("TUIC4 = tuic, t.example, 1, token=tok"));
    assert!(line(&out, "SSHKeyOK = ").contains("private-key=ssh-key-1"));
    assert!(
        section(&out, "Keystore")[0].starts_with("ssh-key-1 = type=openssh-private-key, base64=")
    );
    assert!(line(&out, "WGR = ").contains("section-name=wg-1"));
    assert!(
        section(&out, "WireGuard wg-1")
            .iter()
            .any(|l| l.contains("client-id = 1/2/3"))
    );
    assert!(
        line(&out, "VM1 = ").contains("ws-path=/p,"),
        "early-data hint must leave the path"
    );
    assert!(line(&out, "VM1 = ").contains("interface=en0, tfo=true, ip-version=prefer-v4"));
    assert!(line(&out, "VLGrpc = ").contains("grpc=true, grpc-service-name=g"));
    assert!(
        line(&out, "VLX = ")
            .contains("xhttp=true, xhttp-path=/x, xhttp-host=x.example, xhttp-mode=auto")
    );
    assert!(line(&out, "Chain = ").contains("underlying-proxy=STLS"));
    assert!(line(&out, "HTTPH = ").contains("headers=X-A:b"));
    assert!(!line(&out, "Hop = ").contains("underlying-proxy"));
    assert_diag(
        &d,
        &[
            "Surge has no ShadowsocksR",
            "Surge has no Hysteria v1",
            "Surge has no mieru",
            "Surge supports Shadow TLS v2 and v3, not v1",
            "Surge does not support the Shadowsocks cipher `weird-cipher`",
            "Surge has no UDP-over-TCP for Shadowsocks",
            "Snell v4 does not support obfs `tls`",
            "passphrase-protected SSH key",
            "the private key is a file path",
            "HTTP proxies cannot relay UDP",
            "proxy \"WG6\" `dns`: Surge resolves names inside a WireGuard tunnel",
            "not a SHA-256 certificate fingerprint",
            "Surge does not imitate `random`",
            "Surge does not look up ECH configs in DNS",
            "Surge has no VMess `none` security",
            "Surge has no alterId",
            "routing-mark / mptcp",
            "Surge needs a UUID as the VMess user ID",
            "Surge runs VLESS gRPC only over TLS or REALITY",
            "only path, host and mode were carried over",
            "Surge has no VLESS flow `xtls-rprx-direct`",
            "Surge supports REALITY only for VLESS",
            "options with no Surge equivalent were not carried over: smux",
            "proxy-provider \"remote\": Surge cannot read Clash proxy providers",
            "cannot combine `port-hopping` with `underlying-proxy`",
            "Surge cannot serve HTTP and SOCKS5 on one port",
            "Surge sets the log level per device",
            "Surge has no Clash-compatible controller API",
            "Surge turns on its VPN/enhanced mode in the app",
        ],
    );
}

#[test]
fn edge_diagnostics_surfboard() {
    let (out, d) = render(&parse_any(&data("surge_edge.yaml")), "surfboard");
    assert!(!out.contains("[Keystore]"));
    assert!(!out.contains("tfo=true"));
    assert_diag(
        &d,
        &[
            "Surfboard supports TUIC v5 only",
            "Surfboard has no Shadow TLS",
            "Surfboard does not support the Shadowsocks cipher `rc4-md5`",
            "Surfboard has no SSH proxy",
            "Surfboard sends custom headers only for h2-connect proxies",
            "Surfboard cannot set these reserved bytes",
            "Surfboard WireGuard needs an IPv4 tunnel address",
            "Surfboard sets ALPN only for VLESS and TUIC",
            "Surfboard has no ECH",
            "Surfboard cannot bind this policy to an interface",
            "Surfboard has no TCP Fast Open option",
            "`ipv4-prefer` has no Surfboard equivalent",
            "Surfboard direct aliases cannot bind an interface",
            "group \"Relay\" `proxies`: relay member \"STLS\" is not a usable node",
            "Surfboard ignores group icons",
            "Surfboard has no IP-ASN rule",
            "Surfboard matches Android package names, not process paths",
            "final policy \"Relay\" does not exist or was dropped",
            "Surfboard also has no TUN route or DNS-hijack settings",
        ],
    );
}

// ------------------------------------------------------------ input

#[test]
fn input_proxies() {
    let (c, d) = surge_parse(&data("surge_input.conf"));
    let p = |n: &str| {
        c.proxies
            .iter()
            .find(|p| p.name == n)
            .unwrap_or_else(|| panic!("no proxy {n}"))
    };
    assert_eq!(c.proxies.len(), 22);
    match &p("SS").protocol {
        Protocol::Shadowsocks {
            cipher,
            password,
            plugin,
            ..
        } => {
            assert_eq!(cipher, "chacha20-ietf-poly1305");
            assert_eq!(password, "pa,ss\"word");
            assert_eq!(
                plugin,
                &Some(SsPlugin::Obfs {
                    mode: "tls".into(),
                    host: Some("cdn.example".into())
                })
            );
        }
        x => panic!("{x:?}"),
    }
    assert_eq!(p("SS").udp, Some(true));
    assert!(
        matches!(&p("SS Pos").protocol, Protocol::Shadowsocks { cipher, password, .. } if cipher == "aes-128-gcm" && password == "pw2")
    );
    assert!(
        matches!(&p("SS STLS").protocol, Protocol::Shadowsocks { plugin: Some(SsPlugin::ShadowTls { host, version: 3, .. }), .. } if host == "cdn.example")
    );
    let vm = p("VMess");
    assert!(
        matches!(&vm.transport, Some(Transport::Ws { path, host: Some(h), headers, .. }) if path == "/ws" && h == "vm.example" && headers == &[("X-A".to_string(), "b".to_string())])
    );
    assert!(vm.tls.as_ref().unwrap().enabled);
    assert_eq!(vm.dial.tfo, Some(true));
    assert!(matches!(
        &p("VMess Up").transport,
        Some(Transport::HttpUpgrade { .. })
    ));
    assert!(
        matches!(&p("VMess Up").protocol, Protocol::Vmess { security, alter_id: 0, .. } if security == "chacha20-poly1305")
    );
    let r = p("VLESS R");
    let t = r.tls.as_ref().unwrap();
    assert_eq!(t.reality.as_ref().unwrap().short_id, "0123abcd");
    assert_eq!(t.utls.as_deref(), Some("chrome"));
    assert!(
        matches!(&r.protocol, Protocol::Vless { flow: Some(f), .. } if f == "xtls-rprx-vision")
    );
    assert!(
        matches!(&p("VLESS G").transport, Some(Transport::Grpc { service_name }) if service_name == "svc")
    );
    let tr = p("Trojan");
    assert_eq!(tr.tls.as_ref().unwrap().alpn, vec!["h2", "http/1.1"]);
    assert_eq!(tr.tls.as_ref().unwrap().insecure, Some(true));
    assert_eq!(tr.dial.detour.as_deref(), Some("SOCKS Named"));
    match &p("HY2").protocol {
        Protocol::Hysteria2 {
            ports,
            hop_interval,
            obfs,
            down,
            ..
        } => {
            assert_eq!(ports.as_deref(), Some("20000-30000,443"));
            assert_eq!(*hop_interval, Some(30));
            assert_eq!(obfs.as_deref(), Some("salamander"));
            assert_eq!(down.as_deref(), Some("300 Mbps"));
        }
        x => panic!("{x:?}"),
    }
    assert!(matches!(
        &p("TUIC").protocol,
        Protocol::Tuic {
            uuid: Some(_),
            password: Some(_),
            token: None,
            ..
        }
    ));
    assert!(matches!(&p("TUIC4").protocol, Protocol::Tuic { token: Some(t), .. } if t == "tok"));
    assert!(
        matches!(&p("AnyTLS Pos").protocol, Protocol::AnyTls { password, .. } if password == "positional-pass")
    );
    assert!(
        matches!(&p("Snell").protocol, Protocol::Snell { version: Some(4), obfs_mode: Some(m), .. } if m == "http")
    );
    assert!(
        matches!(&p("SOCKS Named").protocol, Protocol::Socks5 { user: Some(u), password: Some(pw) } if u == "u" && pw == "p")
    );
    let sp = p("SOCKS Pos");
    assert!(
        matches!(&sp.protocol, Protocol::Socks5 { user: Some(u), password: Some(pw) } if u == "u2" && pw == "p,2")
    );
    assert!(sp.tls.as_ref().unwrap().enabled);
    let hp = p("HTTP Pos");
    assert!(
        matches!(&hp.protocol, Protocol::Http { user: Some(u), headers, .. } if u == "hu" && headers.len() == 2)
    );
    assert!(hp.tls.is_none());
    assert!(p("HTTPS Named").tls.as_ref().unwrap().enabled);
    assert!(
        matches!(&p("SSH").protocol, Protocol::Ssh { private_key: Some(k), host_key, .. } if k.contains("PRIVATE KEY") && host_key.len() == 1)
    );
    match &p("WG").protocol {
        Protocol::WireGuard(wg) => {
            assert_eq!(wg.ip.as_deref(), Some("172.16.0.2"));
            assert_eq!(wg.ipv6.as_deref(), Some("fd01::2"));
            assert_eq!(wg.allowed_ips, vec!["0.0.0.0/0", "::/0"]);
            assert_eq!(wg.keepalive, Some(25));
            assert_eq!(wg.reserved, Some(vec![1, 2, 3]));
            assert_eq!(wg.mtu, Some(1280));
        }
        x => panic!("{x:?}"),
    }
    assert_eq!(p("WG").server, "203.0.113.30");
    assert_eq!(p("WG").port, 51820);
    assert!(matches!(p("LocalDirect").protocol, Protocol::Direct));
    assert_eq!(p("LocalDirect").dial.interface.as_deref(), Some("en0"));
    assert!(c.proxies.iter().any(|p| p.name == "Name, with = comma"));
    assert_diag(
        &d,
        &[
            "proxy \"Ext\": node skipped: `external`",
            "proxy \"Broken\": `vmess` needs a server and a port",
            "the legacy `custom` module URL",
            "`vmess-aead=false` (legacy header) became alterId 0",
            "proxy \"AnyTLS Named\": parameters with no equivalent outside Surge were not carried over: reuse",
            "[WireGuard home] settings not carried over: prefer-ipv6",
            "`reject-tinygif` became REJECT",
        ],
    );
}

#[test]
fn input_groups() {
    let (c, d) = surge_parse(&data("surge_input.conf"));
    let g = |n: &str| c.groups.iter().find(|g| g.name == n).unwrap();
    assert_eq!(
        g("Proxy").members,
        vec![
            "Auto",
            "Fallback",
            "LB",
            "Smart",
            "SS",
            "VMess",
            "REJECT",
            "DIRECT",
            "Name, with = comma"
        ]
    );
    let a = g("Auto");
    assert_eq!(a.kind, GroupKind::UrlTest);
    assert_eq!(a.interval, Some(600));
    assert_eq!(a.tolerance, Some(50));
    assert_eq!(a.timeout, Some(5000));
    assert_eq!(a.hidden, Some(true));
    assert_eq!(a.icon.as_deref(), Some("https://i.example/a.png"));
    // groups without a url take proxy-test-url
    assert_eq!(
        g("Fallback").url.as_deref(),
        Some("http://cp.cloudflare.com/generate_204")
    );
    assert_eq!(
        g("LB").kind,
        GroupKind::LoadBalance {
            strategy: Some("consistent-hashing".into())
        }
    );
    assert_eq!(g("Smart").kind, GroupKind::Other("smart".into()));
    assert_eq!(g("Home").members, vec!["Proxy", "DIRECT", "Auto"]);
    assert_eq!(g("Remote").use_providers, vec!["Remote-policy-path"]);
    assert_eq!(g("Remote").filter.as_deref(), Some("HK"));
    assert_eq!(
        c.proxy_providers[0]
            .1
            .get("interval")
            .and_then(|v| v.as_u64()),
        Some(3600)
    );
    assert!(g("All").include_all_proxies);
    assert_eq!(g("Nested").members, vec!["DIRECT", "Auto", "LB"]);
    assert_eq!(g("Weird").kind, GroupKind::Select);
    assert_diag(
        &d,
        &[
            "group \"Smart\": parameters with no equivalent outside Surge were not carried over: policy-priority",
            "`subnet` (pick a policy by Wi-Fi/cellular network) became a select group",
            "group \"Remote\" `policy-path`: became a proxy provider",
            "the included groups are members of this group (nested)",
            "unknown group type `magic`; read as select",
        ],
    );
}

#[test]
fn input_rules_hosts_general() {
    let (c, d) = surge_parse(&data("surge_input.conf"));
    let m: Vec<&Matcher> = c.rules.iter().map(|r| &r.matcher).collect();
    assert!(m.contains(&&Matcher::DomainSuffix("google.com".into())));
    assert!(m.contains(&&Matcher::Other(
        "USER-AGENT".into(),
        "com.apple.trustd*".into()
    )));
    assert!(m.contains(&&Matcher::Network("udp".into())));
    assert!(m.contains(&&Matcher::Other("PROTOCOL".into(), "QUIC".into())));
    assert!(m.contains(&&Matcher::DstPort("50000-65535".into())));
    assert!(m.contains(&&Matcher::SrcIpCidr("192.168.1.10/32".into())));
    assert!(m.contains(&&Matcher::IpCidr("1.1.1.1/32".into())));
    assert!(m.contains(&&Matcher::IpAsn("13335".into())));
    assert!(m.contains(&&Matcher::Geoip("LAN".into())));
    assert!(m.contains(&&Matcher::Geoip("CN".into())));
    assert!(m.contains(&&Matcher::Or(vec![
        Matcher::Domain("a.example".into()),
        Matcher::Not(Box::new(Matcher::DstPort("443".into())))
    ])));
    let gif = c.rules.iter().find(|r| r.raw.contains("ads?")).unwrap();
    assert_eq!(gif.target, "REJECT");
    assert_eq!(c.rules.last().unwrap().matcher, Matcher::Match);
    assert!(!c.rules.iter().any(|r| r.raw.contains("NoSuchPolicy")));
    let prov = |n: &str| c.rule_providers.iter().find(|p| p.name == n).unwrap();
    assert_eq!(prov("streaming").behavior, "classical");
    assert_eq!(prov("streaming").interval, Some(3600));
    assert_eq!(prov("streaming").format.as_deref(), Some("text"));
    assert_eq!(prov("ads").behavior, "domain");
    assert_eq!(prov("Custom").kind, "inline");
    assert_eq!(
        prov("Custom").payload,
        vec![
            "DOMAIN-SUFFIX,custom.example",
            "IP-CIDR,10.1.0.0/16,no-resolve"
        ]
    );
    // hosts and per-domain DNS
    assert!(
        c.hosts
            .contains(&("router.lan".into(), vec!["192.168.1.1".into()]))
    );
    assert!(
        c.hosts
            .contains(&("alias.example".into(), vec!["target.example".into()]))
    );
    let dns = c.dns.as_ref().unwrap();
    let pol = |k: &str| {
        dns.nameserver_policy
            .iter()
            .find(|(x, _)| x == k)
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    assert_eq!(pol("*.corp.example"), vec!["10.0.0.53"]);
    assert_eq!(
        pol("doh.example"),
        vec!["https://1.1.1.1/dns-query", "quic://dns.adguard.com"]
    );
    assert_eq!(pol("rule-set:cn"), vec!["223.5.5.5"]);
    assert_eq!(pol("sys.example"), vec!["system"]);
    assert_eq!(
        dns.nameserver,
        vec![
            "https://dns.alidns.com/dns-query",
            "https://dns.example/dns-query#h3=true"
        ]
    );
    assert_eq!(dns.default_nameserver, vec!["223.5.5.5"]);
    assert_eq!(dns.fake_ip_filter, vec!["*.lan", "time.*.com"]);
    let g = &c.general;
    assert_eq!(g.http_port, Some(6152));
    assert_eq!(g.socks_port, Some(6153));
    assert_eq!(g.allow_lan, Some(true));
    assert_eq!(g.external_controller.as_deref(), Some("127.0.0.1:6170"));
    assert_eq!(g.secret.as_deref(), Some("key"));
    assert_eq!(g.ipv6, Some(false));
    assert_eq!(g.log_level.as_deref(), Some("info"));
    let tun = c.tun.as_ref().unwrap();
    assert!(!tun.enable);
    assert_eq!(tun.route_exclude_address, vec!["10.0.0.0/8"]);
    assert_eq!(tun.dns_hijack, vec!["8.8.8.8:53"]);
    assert_diag(
        &d,
        &[
            "#!MANAGED-CONFIG",
            "`#!include extra.dconf` pulls another file into the top of the profile",
            "[Replica]: section skipped",
            "[Panel]: section skipped",
            "[MITM]: section skipped",
            "[Script]: section skipped",
            "[URL Rewrite]: section skipped",
            "line 98 `USER-AGENT,Foo*` dropped",
            "RULE-SET cannot be nested here",
            "built-in SYSTEM set",
            "`/local/file.list` is neither a URL nor a [Ruleset] section",
            "unknown rule type `WEIRD-TYPE`",
            "rule option on 1 rule(s) not carried over: Surge `extended-matching`",
            "FINAL `dns-failed`",
            "REJECT-TINYGIF (answer with a 1x1 GIF) became REJECT",
            "script-based resolution exists only in Surge",
            "not carried over: dns-server = system, skip-proxy",
            "kept as TUN settings with TUN off",
            "its policy \"NoSuchPolicy\" is not a proxy",
            "DOMAIN-SET lists became `domain` rule providers",
            "RULE-SET lists became `classical` rule providers",
        ],
    );
}

#[test]
fn input_converts_to_mihomo_and_singbox() {
    let (c, _) = surge_parse(&data("surge_input.conf"));
    let (y, d) = render(&c, "mihomo");
    assert!(!y.contains("USER-AGENT"));
    assert!(!y.contains("type: smart"));
    assert!(y.contains("RULE-SET,streaming,Proxy"));
    assert!(y.contains("GEOIP,LAN,DIRECT"));
    assert!(y.contains("DST-PORT,50000-65535,DIRECT"));
    assert_diag(
        &d,
        &[
            "rule dropped: mihomo has no `USER-AGENT` rule",
            "rule dropped: mihomo has no `PROTOCOL` rule",
            "Surge `smart` (learned per-site choice) has no mihomo equivalent; became url-test",
        ],
    );
    let (j, d) = render(&c, "sing-box");
    let j: serde_json::Value = serde_json::from_str(&j).unwrap();
    let tags: Vec<&str> = j["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["tag"].as_str())
        .collect();
    for n in [
        "SS",
        "VMess",
        "VLESS R",
        "HY2",
        "TUIC",
        "AnyTLS Pos",
        "SOCKS Named",
    ] {
        assert!(tags.contains(&n), "sing-box lacks {n}");
    }
    // shadow-tls keeps its chain; host aliases are not written as addresses
    let stls = j["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "SS STLS")
        .unwrap();
    assert_eq!(stls["detour"], "SS STLS/shadowtls");
    assert!(!j.to_string().contains("\"target.example\""));
    assert_diag(&d, &["the sing-box hosts server takes IP addresses only"]);
    // inline classical lines with flags are read correctly
    assert!(j.to_string().contains("10.1.0.0/16"));
    assert!(!j.to_string().contains("16,no-resolve"));
}

// ------------------------------------------------------------ round trips

#[test]
fn render_parse_render_is_stable() {
    for s in SAMPLES {
        let cfg = parse_any(&sample(s));
        for t in ["surge", "surfboard"] {
            let (o1, _) = render(&cfg, t);
            assert!(surge::detect(&o1), "{s} -> {t}: own output not detected");
            let (c2, d2) = surge_parse(&o1);
            assert!(
                !d2.items
                    .iter()
                    .any(|x| x.severity >= submorph::Severity::Warning),
                "{s} -> {t}: re-reading the output warned: {:?}",
                d2.items
            );
            let (o2, _) = render(&c2, t);
            assert_eq!(o1, o2, "{s} -> {t}: render(parse(render)) differs");
        }
    }
}

#[test]
fn round_trip_keeps_names_and_key_fields() {
    let cfg = parse_any(&sample("full.yaml"));
    let (out, _) = render(&cfg, "surge");
    let (c2, _) = surge_parse(&out);
    let written: Vec<&str> = section(&out, "Proxy")
        .iter()
        .map(|l| l.split(" = ").next().unwrap())
        .collect();
    let names: Vec<&str> = c2.proxies.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, written);
    for p in &c2.proxies {
        let orig = cfg.proxies.iter().find(|o| o.name == p.name).unwrap();
        assert_eq!(p.server, orig.server, "{}", p.name);
        assert_eq!(p.port, orig.port, "{}", p.name);
        assert_eq!(
            p.protocol.clash_type(),
            orig.protocol.clash_type(),
            "{}",
            p.name
        );
        let secret = |pr: &Protocol| match pr {
            Protocol::Shadowsocks { password, .. }
            | Protocol::Trojan { password }
            | Protocol::Hysteria2 { password, .. }
            | Protocol::AnyTls { password, .. } => Some(password.clone()),
            Protocol::Vmess { uuid, .. } | Protocol::Vless { uuid, .. } => Some(uuid.clone()),
            _ => None,
        };
        assert_eq!(secret(&p.protocol), secret(&orig.protocol), "{}", p.name);
        assert_eq!(
            p.tls.as_ref().and_then(|t| t.sni.clone()),
            orig.tls.as_ref().and_then(|t| t.sni.clone()),
            "{}",
            p.name
        );
    }
    let gnames: Vec<&str> = c2.groups.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(
        gnames,
        vec![
            "节点选择",
            "自动选择",
            "故障转移",
            "负载均衡",
            "香港",
            "漏网之鱼"
        ]
    );
    assert_eq!(
        c2.groups[0].members,
        vec!["自动选择", "故障转移", "负载均衡", "香港", "DIRECT"]
    );
    assert_eq!(c2.rules.len(), section(&out, "Rule").len());
    assert_eq!(c2.rules.last().unwrap().target, "漏网之鱼");
}

#[test]
fn surge_input_round_trips_through_surge() {
    let text = data("surge_input.conf");
    let (c, _) = surge_parse(&text);
    let (o1, _) = render(&c, "surge");
    let (c2, _) = surge_parse(&o1);
    let (o2, _) = render(&c2, "surge");
    assert_eq!(o1, o2);
    // Surge-only rules survive a Surge -> Surge conversion
    for r in [
        "USER-AGENT,com.apple.trustd*,Proxy",
        "URL-REGEX,^http://x\\.example/,REJECT",
        "PROTOCOL,QUIC,REJECT",
        "SUBNET,SSID:Office,DIRECT",
        "RULE-SET,LAN,DIRECT",
        "RULE-SET,Custom,Smart",
    ] {
        assert!(section(&o1, "Rule").contains(&r), "lost {r}");
    }
    assert!(line(&o1, "Smart = ").starts_with("Smart = smart, "));
}

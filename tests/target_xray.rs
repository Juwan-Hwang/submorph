//! Xray-core JSON target: every protocol and transport in bench/samples, each
//! drop path, groups (selectors, balancers, relays, prefix-safe tags), rules
//! (logical, providers, geo lists), DNS, inbounds, listeners and tunnels. The
//! output is parsed back as JSON and checked structurally. All credentials
//! are fake.
//!
//! Set SUBMORPH_KERNEL_XRAY to an Xray-core binary to also load every output
//! here with `xray run -test` (XRAY_LOCATION_ASSET may point at a full
//! geoip.dat; the one shipped with Xray-core has a few codes only).

use serde_json::{Value as J, json};
use submorph::{ConvertOptions, Converted, Kind, Severity, convert, target_by_id};

fn conv(input: &str) -> Converted {
    convert(input, "xray", &ConvertOptions::default()).expect("conversion failed")
}

fn sample(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/bench/samples/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn doc(c: &Converted) -> J {
    kernel_check(&c.output);
    serde_json::from_str(&c.output).unwrap_or_else(|e| panic!("not JSON: {e}\n{}", c.output))
}

fn outbound<'a>(d: &'a J, tag: &str) -> Option<&'a J> {
    d["outbounds"].as_array()?.iter().find(|o| o["tag"] == tag)
}

fn tags(d: &J) -> Vec<String> {
    d["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["tag"].as_str().unwrap().to_string())
        .collect()
}

fn balancer<'a>(d: &'a J, tag: &str) -> Option<&'a J> {
    d["routing"]["balancers"]
        .as_array()?
        .iter()
        .find(|b| b["tag"] == tag)
}

fn rules(d: &J) -> &Vec<J> {
    d["routing"]["rules"].as_array().unwrap()
}

/// The rule whose `field` contains `value`.
fn rule_with<'a>(d: &'a J, field: &str, value: &str) -> Option<&'a J> {
    rules(d).iter().find(|r| match &r[field] {
        J::Array(a) => a.iter().any(|x| x == value),
        J::String(s) => s == value,
        _ => false,
    })
}

fn has(c: &Converted, sev: Severity, kind: Kind, loc: &str, msg: &str) -> bool {
    c.diagnostics.items.iter().any(|x| {
        x.severity == sev && x.kind == kind && x.location.contains(loc) && x.message.contains(msg)
    })
}

fn dropped(c: &Converted, node: &str) -> bool {
    c.diagnostics
        .items
        .iter()
        .any(|x| x.severity == Severity::Error && x.location == format!("proxy {node:?}"))
}

/// Loads the output in a real Xray-core when SUBMORPH_KERNEL_XRAY is set.
fn kernel_check(output: &str) {
    let Ok(bin) = std::env::var("SUBMORPH_KERNEL_XRAY") else {
        return;
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("submorph-xray-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{}.json", N.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&path, output).unwrap();
    let out = std::process::Command::new(bin)
        .args(["run", "-test", "-c"])
        .arg(&path)
        .output()
        .expect("cannot run SUBMORPH_KERNEL_XRAY");
    let log =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && log.contains("Configuration OK"),
        "xray rejected {}:\n{log}",
        path.display()
    );
}

// ---------------------------------------------------------------- registry

#[test]
fn xray_is_its_own_json_target() {
    for id in ["xray", "Xray", "xray-core"] {
        let t = target_by_id(id).unwrap();
        assert_eq!(t.id(), "xray");
        assert_eq!(t.extension(), "json");
    }
    for id in ["v2ray", "v2rayn", "base64"] {
        assert_eq!(target_by_id(id).unwrap().id(), "v2ray");
    }
    assert!(submorph::targets().iter().any(|t| t.id() == "xray"));
}

// ------------------------------------------------------------------- nodes

#[test]
fn full_sample_protocols_and_transports() {
    let c = conv(&sample("full.yaml"));
    let d = doc(&c);

    let ss = outbound(&d, "SS-2022 HK").unwrap();
    assert_eq!(ss["protocol"], "shadowsocks");
    assert_eq!(ss["settings"]["method"], "2022-blake3-aes-128-gcm");
    assert_eq!(ss["settings"]["address"], "ss.example.com");
    assert_eq!(ss["settings"]["port"], 8388);

    // v2ray-plugin (websocket, no mux) is Shadowsocks over a WebSocket stream
    let v2p = outbound(&d, "SS v2ray-plugin").unwrap();
    assert_eq!(v2p["streamSettings"]["network"], "ws");
    assert_eq!(v2p["streamSettings"]["wsSettings"]["path"], "/ws");
    assert_eq!(v2p["streamSettings"]["security"], "tls");

    let ws = outbound(&d, "VMess WS TLS").unwrap();
    assert_eq!(ws["protocol"], "vmess");
    assert_eq!(ws["settings"]["security"], "auto");
    let s = &ws["streamSettings"];
    assert_eq!(s["network"], "ws");
    assert_eq!(s["wsSettings"]["path"], "/vmws?ed=2048");
    assert_eq!(s["wsSettings"]["host"], "vm.example.com");
    assert!(
        s["wsSettings"].get("headers").is_none(),
        "Host belongs in `host`"
    );
    assert_eq!(s["tlsSettings"]["serverName"], "vm.example.com");

    let grpc = outbound(&d, "VMess gRPC").unwrap();
    assert_eq!(
        grpc["streamSettings"]["grpcSettings"]["serviceName"],
        "gunservice"
    );

    // mihomo `network: http` is RAW with an HTTP header
    let http = &outbound(&d, "VMess HTTP obfs").unwrap()["streamSettings"];
    assert_eq!(http["network"], "raw");
    assert_eq!(http["rawSettings"]["header"]["type"], "http");
    assert_eq!(
        http["rawSettings"]["header"]["request"]["headers"]["Host"][0],
        "www.bing.com"
    );

    let reality = outbound(&d, "VLESS Reality Vision").unwrap();
    assert_eq!(reality["settings"]["flow"], "xtls-rprx-vision");
    assert_eq!(reality["settings"]["encryption"], "none");
    let r = &reality["streamSettings"];
    assert_eq!(r["security"], "reality");
    assert_eq!(
        r["realitySettings"]["publicKey"],
        "cU8Zyhhd2KPM53Bth1s59kIkPBRb-D63eYMPCb_LDTQ"
    );
    assert_eq!(r["realitySettings"]["shortId"], "0123abcd");
    assert_eq!(r["realitySettings"]["fingerprint"], "chrome");
    assert_eq!(r["realitySettings"]["serverName"], "www.microsoft.com");

    let hy2 = outbound(&d, "Hysteria2 hop").unwrap();
    assert_eq!(hy2["protocol"], "hysteria");
    assert_eq!(hy2["settings"]["version"], 2);
    let h = &hy2["streamSettings"];
    assert_eq!(h["network"], "hysteria");
    assert_eq!(h["hysteriaSettings"]["auth"], "fakepass");
    assert_eq!(h["security"], "tls");
    assert_eq!(h["tlsSettings"]["alpn"][0], "h3");
    let masks = h["finalmask"]["udp"].as_array().unwrap();
    // port hopping must be the first UDP mask
    assert_eq!(masks[0]["type"], "udphop");
    assert_eq!(masks[0]["settings"]["remotePorts"], "20000-30000");
    assert_eq!(masks[0]["settings"]["mode"], "intervalRemote");
    assert_eq!(masks[1]["type"], "salamander");
    assert_eq!(masks[1]["settings"]["password"], "obfsfake");
    assert_eq!(h["finalmask"]["quicParams"]["brutalUp"], "50 mbps");
    assert_eq!(h["finalmask"]["quicParams"]["brutalDown"], "200 mbps");

    let wg = &outbound(&d, "WireGuard").unwrap()["settings"];
    assert_eq!(
        wg["address"],
        serde_json::json!(["172.16.0.2/32", "fd01::2/128"])
    );
    assert_eq!(wg["peers"][0]["endpoint"], "203.0.113.30:51820");
    assert_eq!(wg["mtu"], 1280);

    assert_eq!(outbound(&d, "SOCKS5").unwrap()["settings"]["user"], "u");
    let https = outbound(&d, "HTTP TLS").unwrap();
    assert_eq!(https["protocol"], "http");
    assert_eq!(https["streamSettings"]["security"], "tls");

    // what Xray cannot carry is dropped with an error at the node
    for n in ["SS obfs JP", "VMess H2", "TUIC v5", "AnyTLS", "SSH"] {
        assert!(dropped(&c, n), "{n} should be dropped");
        assert!(outbound(&d, n).is_none());
    }
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "VMess H2",
        "removed the HTTP/2 transport"
    ));
}

#[test]
fn transports_xray_removed_or_cannot_carry() {
    let c = conv(
        r#"
proxies:
  - {name: q, type: vmess, server: q.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, tls: true, network: quic}
  - {name: rws, type: vless, server: 203.0.113.9, port: 443, uuid: 22222222-3333-4444-5555-666666666666, tls: true, network: ws, reality-opts: {public-key: cU8Zyhhd2KPM53Bth1s59kIkPBRb-D63eYMPCb_LDTQ}}
  - {name: rgrpc, type: vless, server: 203.0.113.9, port: 443, uuid: 22222222-3333-4444-5555-666666666666, tls: true, network: grpc, grpc-opts: {grpc-service-name: g}, reality-opts: {public-key: cU8Zyhhd2KPM53Bth1s59kIkPBRb-D63eYMPCb_LDTQ}}
  - {name: x, type: vless, server: x.example.com, port: 443, uuid: 22222222-3333-4444-5555-666666666666, tls: true, network: xhttp, xhttp-opts: {path: /x, host: x.example.com, mode: packet-up, no-grpc-header: true, x-padding-bytes: "100-1000", headers: {X-A: b}, reuse-settings: {max-connections: "16-32", bogus: 1}, download-settings: {path: /d}}}
  - {name: v1, type: hysteria, server: h.example.com, port: 443, auth-str: a, up: 10, down: 50}
  - {name: legacy-flow, type: vless, server: l.example.com, port: 443, uuid: 22222222-3333-4444-5555-666666666666, tls: true, flow: xtls-rprx-direct}
  - {name: cfb, type: ss, server: s.example.com, port: 1, cipher: aes-256-cfb, password: p}
  - {name: v2mux, type: ss, server: s.example.com, port: 2, cipher: aes-128-gcm, password: p, plugin: v2ray-plugin, plugin-opts: {mode: websocket, mux: true}}
"#,
    );
    let d = doc(&c);
    for n in ["q", "rws", "v1", "legacy-flow", "cfb", "v2mux"] {
        assert!(dropped(&c, n), "{n} should be dropped");
    }
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "\"q\"",
        "removed the QUIC transport"
    ));
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "\"rws\"",
        "REALITY works over RAW, XHTTP and gRPC only"
    ));
    assert_eq!(
        outbound(&d, "rgrpc").unwrap()["streamSettings"]["security"],
        "reality"
    );
    let x = &outbound(&d, "x").unwrap()["streamSettings"]["xhttpSettings"];
    assert_eq!(x["mode"], "packet-up");
    assert_eq!(x["noGRPCHeader"], true);
    assert_eq!(x["xPaddingBytes"], "100-1000");
    assert_eq!(x["headers"]["X-A"], "b");
    assert_eq!(x["xmux"]["maxConnections"], "16-32");
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "\"x\"",
        "download-settings"
    ));
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "\"x\"",
        "reuse-settings.bogus"
    ));
}

#[test]
fn plaintext_vless_and_trojan_only_to_private_addresses() {
    let c = conv(
        r#"
proxies:
  - {name: pub, type: vless, server: 8.8.4.4, port: 80, uuid: 22222222-3333-4444-5555-666666666666}
  - {name: lan, type: vless, server: 192.168.1.5, port: 80, uuid: 22222222-3333-4444-5555-666666666667}
  - {name: enc, type: vless, server: 8.8.4.4, port: 80, uuid: 22222222-3333-4444-5555-666666666668, encryption: "mlkem768x25519plus.native.0rtt.cU8Zyhhd2KPM53Bth1s59kIkPBRb-D63eYMPCb_LDTQ"}
"#,
    );
    let d = doc(&c);
    assert!(dropped(&c, "pub"));
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "\"pub\"",
        "without TLS to a public address"
    ));
    // Clash Trojan is always TLS; sing-box input can leave it out
    let c = conv(
        r#"{"outbounds": [{"type": "trojan", "tag": "tj", "server": "tj.example.com", "server_port": 80, "password": "p"}]}"#,
    );
    doc(&c);
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "\"tj\"",
        "Trojan without TLS"
    ));
    assert!(outbound(&d, "lan").is_some());
    let enc = outbound(&d, "enc").unwrap();
    assert!(
        enc["settings"]["encryption"]
            .as_str()
            .unwrap()
            .starts_with("mlkem768x25519plus.")
    );
}

#[test]
fn tls_options_xray_removed() {
    let c = conv(
        r#"
proxies:
  - {name: pinned, type: trojan, server: a.example.com, port: 443, password: p, sni: a.example.com, skip-cert-verify: true, fingerprint: "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"}
  - {name: insecure, type: trojan, server: b.example.com, port: 443, password: p, skip-cert-verify: true, client-fingerprint: weird, alpn: [h2, http/1.1]}
  - {name: aead, type: vmess, server: c.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, alterId: 64, cipher: none, tls: true}
"#,
    );
    let d = doc(&c);
    let t = &outbound(&d, "pinned").unwrap()["streamSettings"]["tlsSettings"];
    assert_eq!(
        t["pinnedPeerCertSha256"],
        "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
    );
    assert!(t.get("allowInsecure").is_none());
    assert!(!has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "\"pinned\"",
        "allowInsecure"
    ));
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "\"insecure\"",
        "removed allowInsecure"
    ));
    let t = &outbound(&d, "insecure").unwrap()["streamSettings"]["tlsSettings"];
    assert_eq!(t["fingerprint"], "chrome");
    assert_eq!(t["alpn"], serde_json::json!(["h2", "http/1.1"]));
    let v = outbound(&d, "aead").unwrap();
    assert_eq!(v["settings"]["security"], "auto");
    assert!(v["settings"].get("alterId").is_none());
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "\"aead\"",
        "AEAD only"
    ));
}

#[test]
fn hysteria2_hopping_bounds_and_obfs() {
    let c = conv(
        r#"
proxies:
  - {name: a, type: hysteria2, server: h.example.com, port: 443, password: p, ports: "443/8443,10000-11000", hop-interval: 2, sni: h.example.com}
  - {name: b, type: hysteria2, server: h.example.com, port: 443, password: p, obfs: gecko}
"#,
    );
    let d = doc(&c);
    let m = &outbound(&d, "a").unwrap()["streamSettings"]["finalmask"]["udp"][0]["settings"];
    assert_eq!(m["remotePorts"], "443,8443,10000-11000");
    assert_eq!(m["interval"], 5);
    assert!(has(
        &c,
        Severity::Info,
        Kind::Approximated,
        "\"a\"",
        "raised to 5s"
    ));
    assert!(dropped(&c, "b"));
}

#[test]
fn dial_options_become_sockopt() {
    let c = conv(
        r#"
proxies:
  - {name: s, type: ss, server: ss.example.com, port: 8388, cipher: aes-128-gcm, password: p, ip-version: ipv4, interface-name: eth0, routing-mark: 255, tfo: true, mptcp: true, smux: {enabled: true}, udp-over-tcp: true}
"#,
    );
    let d = doc(&c);
    let so = &outbound(&d, "s").unwrap()["streamSettings"]["sockopt"];
    assert_eq!(so["interface"], "eth0");
    assert_eq!(so["mark"], 255);
    assert_eq!(so["tcpFastOpen"], true);
    assert_eq!(so["tcpMptcp"], true);
    assert_eq!(so["domainStrategy"], "ForceIPv4");
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "\"s\"",
        "sing-mux"
    ));
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "\"s\"",
        "UDP over TCP"
    ));
}

#[test]
fn wireguard_extra_peers() {
    let c = conv(
        r#"
proxies:
  - name: wg
    type: wireguard
    server: 2001:db8::1
    port: 51820
    private-key: eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU=
    public-key: Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=
    reserved: [1, 2, 3]
    peers:
      - {server: 203.0.113.77, port: 51820, public-key: Cr8hWlKvtDt7nrvf+f0brNQQzabAqrjfBvas9pmowjo=, allowed-ips: [10.0.0.0/8]}
      - {server: 203.0.113.78}
"#,
    );
    let d = doc(&c);
    let wg = &outbound(&d, "wg").unwrap()["settings"];
    assert_eq!(wg["peers"][0]["endpoint"], "[2001:db8::1]:51820");
    assert_eq!(wg["peers"][1]["endpoint"], "203.0.113.77:51820");
    assert_eq!(wg["peers"][1]["allowedIPs"][0], "10.0.0.0/8");
    assert_eq!(wg["peers"].as_array().unwrap().len(), 2);
    assert_eq!(wg["reserved"], serde_json::json!([1, 2, 3]));
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "\"wg\"",
        "peer 3"
    ));
}

// ------------------------------------------------------------------ groups

#[test]
fn groups_become_default_members_and_balancers() {
    let c = conv(&sample("full.yaml"));
    let d = doc(&c);
    let auto = balancer(&d, "自动选择").unwrap();
    assert_eq!(auto["strategy"]["type"], "leastPing");
    assert_eq!(
        auto["selector"],
        serde_json::json!([
            "SS-2022 HK",
            "VMess WS TLS",
            "VLESS Reality Vision",
            "Hysteria2 hop"
        ])
    );
    assert_eq!(auto["fallbackTag"], "SS-2022 HK");
    let lb = balancer(&d, "负载均衡").unwrap();
    assert_eq!(lb["strategy"]["type"], "random");
    // fallback lost its dropped members and keeps one: routed straight to it
    assert!(balancer(&d, "故障转移").is_none());
    // the observatory probes every balancer member
    let obs = &d["observatory"];
    assert_eq!(obs["probeURL"], "https://www.gstatic.com/generate_204");
    assert_eq!(obs["probeInterval"], "300s");
    assert_eq!(obs["subjectSelector"].as_array().unwrap().len(), 6);
    // MATCH,漏网之鱼 -> 节点选择 -> 自动选择 (selectors take their first member)
    let last = rules(&d).last().unwrap();
    assert_eq!(last["network"], "tcp,udp");
    assert_eq!(last["balancerTag"], "自动选择");
    assert!(has(
        &c,
        Severity::Warning,
        Kind::Approximated,
        "group \"节点选择\"",
        "first member \"自动选择\""
    ));
    assert!(has(
        &c,
        Severity::Warning,
        Kind::Approximated,
        "group \"故障转移\"",
        "no fallback order"
    ));
    assert!(has(
        &c,
        Severity::Warning,
        Kind::Approximated,
        "group \"负载均衡\"",
        "consistent-hashing"
    ));
}

#[test]
fn balancer_members_get_prefix_free_tags() {
    let c = conv(
        r#"
proxies:
  - {name: HK, type: trojan, server: a.example.com, port: 443, password: p}
  - {name: HK 2, type: trojan, server: b.example.com, port: 443, password: p}
  - {name: HK 20, type: trojan, server: c.example.com, port: 443, password: p}
  - {name: JP, type: trojan, server: d.example.com, port: 443, password: p, dialer-proxy: HK}
proxy-groups:
  - {name: Auto, type: url-test, proxies: [HK, HK 2], url: http://cp.cloudflare.com, interval: 600}
rules:
  - DOMAIN,a.example,HK
  - MATCH,Auto
"#,
    );
    let d = doc(&c);
    let t = tags(&d);
    let sel: Vec<String> = balancer(&d, "Auto").unwrap()["selector"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert_eq!(sel, ["HK #1", "HK 2 #1"]);
    // every selector matches exactly one outbound, as Xray matches by prefix
    for s in &sel {
        assert_eq!(
            t.iter().filter(|x| x.starts_with(s.as_str())).count(),
            1,
            "{s}"
        );
    }
    assert!(
        t.contains(&"HK 20".to_string()),
        "non-members keep their name"
    );
    // references follow the rename
    assert_eq!(
        rule_with(&d, "domain", "full:a.example").unwrap()["outboundTag"],
        "HK #1"
    );
    assert_eq!(
        outbound(&d, "JP").unwrap()["streamSettings"]["sockopt"]["dialerProxy"],
        "HK #1"
    );
    assert!(has(
        &c,
        Severity::Info,
        Kind::Renamed,
        "proxy \"HK\"",
        "\"HK 2\" starts with \"HK\""
    ));
    assert!(has(
        &c,
        Severity::Info,
        Kind::Renamed,
        "proxy \"HK 2\"",
        "\"HK 20\" starts with \"HK 2\""
    ));
}

#[test]
fn relay_chains_nesting_loops_and_dialer_proxy() {
    let c = conv(
        r#"
proxies:
  - {name: A, type: trojan, server: a.example.com, port: 443, password: p}
  - {name: B, type: trojan, server: b.example.com, port: 443, password: p}
  - {name: C, type: trojan, server: c.example.com, port: 443, password: p, dialer-proxy: Auto}
  - {name: D, type: trojan, server: d.example.com, port: 443, password: p, dialer-proxy: Nope}
proxy-groups:
  - {name: Chain, type: relay, proxies: [A, B]}
  - {name: Auto, type: url-test, proxies: [A, B]}
  - {name: LB, type: load-balance, strategy: round-robin, proxies: [Auto, C, Chain]}
  - {name: BadChain, type: relay, proxies: [A, Auto]}
  - {name: Loop1, type: select, proxies: [Loop2]}
  - {name: Loop2, type: select, proxies: [Loop1]}
rules:
  - DOMAIN,chain.example,Chain
  - DOMAIN,loop.example,Loop1
  - MATCH,LB
"#,
    );
    let d = doc(&c);
    let hop2 = outbound(&d, "Chain/2#B").unwrap();
    assert_eq!(
        hop2["streamSettings"]["sockopt"]["dialerProxy"],
        "Chain/1#A"
    );
    assert!(
        outbound(&d, "Chain/1#A").unwrap()["streamSettings"]
            .get("sockopt")
            .is_none()
    );
    // a failed relay leaves no hops behind
    assert!(tags(&d).iter().all(|t| !t.starts_with("BadChain")));
    assert_eq!(
        rule_with(&d, "domain", "full:chain.example").unwrap()["outboundTag"],
        "Chain/2#B"
    );
    let lb = balancer(&d, "LB").unwrap();
    assert_eq!(lb["strategy"]["type"], "roundRobin");
    assert_eq!(
        lb["selector"],
        serde_json::json!(["A", "B", "C #1", "Chain/2#B"])
    );
    // the relay hops start with "C"
    assert!(has(
        &c,
        Severity::Info,
        Kind::Renamed,
        "proxy \"C\"",
        "starts with \"C\""
    ));
    assert!(has(
        &c,
        Severity::Info,
        Kind::Approximated,
        "group \"LB\"",
        "cannot nest"
    ));
    // a balancer as chain target uses its first member
    assert_eq!(
        outbound(&d, "C #1").unwrap()["streamSettings"]["sockopt"]["dialerProxy"],
        "A"
    );
    assert!(
        outbound(&d, "D").unwrap()["streamSettings"]
            .get("sockopt")
            .is_none()
    );
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "proxy \"D\"",
        "does not exist"
    ));
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "group \"BadChain\"",
        "not a plain node"
    ));
    assert!(has(
        &c,
        Severity::Error,
        Kind::Invalid,
        "group \"Loop1\"",
        "loop"
    ));
    assert!(
        rule_with(&d, "domain", "full:loop.example").is_some_and(|r| r["outboundTag"] == "DIRECT")
    );
}

#[test]
fn providers_are_noted_and_builtin_names_are_reserved() {
    let c = conv(
        r#"
proxies:
  - {name: DIRECT, type: socks5, server: 10.0.0.1, port: 1080}
  - {name: S, type: socks5, server: 10.0.0.2, port: 1080}
proxy-providers:
  sub: {type: http, url: https://sub.example.com/a}
proxy-groups:
  - {name: G, type: select, use: [sub], proxies: [S, DIRECT]}
rules:
  - MATCH,G
"#,
    );
    let d = doc(&c);
    assert!(has(
        &c,
        Severity::Warning,
        Kind::Unsupported,
        "proxy-provider \"sub\"",
        "cannot read proxy providers"
    ));
    let t = tags(&d);
    assert!(t.contains(&"DIRECT 2".to_string()) && t.contains(&"DIRECT".to_string()));
    assert_eq!(outbound(&d, "DIRECT").unwrap()["protocol"], "freedom");
    assert_eq!(outbound(&d, "DIRECT 2").unwrap()["protocol"], "socks");
}

// ------------------------------------------------------------------- rules

#[test]
fn full_sample_rules() {
    let c = conv(&sample("full.yaml"));
    let d = doc(&c);
    assert_eq!(d["routing"]["domainStrategy"], "IPOnDemand");
    // consecutive single-field rules to the same place are joined
    let r = rule_with(&d, "domain", "domain:google.com").unwrap();
    assert_eq!(
        r["domain"],
        serde_json::json!(["domain:google.com", "keyword:YouTube"])
    );
    assert_eq!(
        rule_with(&d, "domain", "full:api.example.com").unwrap()["outboundTag"],
        "DIRECT"
    );
    assert_eq!(
        rule_with(&d, "domain", "geosite:openai").unwrap()["balancerTag"],
        "自动选择"
    );
    assert!(rule_with(&d, "process", "Telegram.exe").is_some());
    assert_eq!(
        rule_with(&d, "port", "22").unwrap()["outboundTag"],
        "DIRECT"
    );
    // AND: one rule with both fields
    let and = rule_with(&d, "domain", "domain:example.org").unwrap();
    assert_eq!(and["network"], "udp");
    assert_eq!(and["outboundTag"], "REJECT");
    let lan = rule_with(&d, "ip", "geoip:private").unwrap();
    assert!(
        lan["ip"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "192.168.0.0/16")
    );
    assert!(rule_with(&d, "ip", "geoip:cn").is_some());
    // binary/remote Clash lists cannot be read
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "rule-provider \"ads\"",
        "--provider ads=FILE"
    ));
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "rule #1",
        "rule dropped"
    ));
    assert!(has(
        &c,
        Severity::Info,
        Kind::Approximated,
        "routing",
        "no-resolve"
    ));
}

#[test]
fn logical_rules_providers_and_matchers() {
    let c = conv(
        r#"
proxies:
  - {name: P, type: trojan, server: p.example.com, port: 443, password: p}
rule-providers:
  ads: {type: inline, behavior: domain, payload: ['+.ads.example', 'track.example', '*.ad.example', '.sub.example']}
  mix: {type: inline, behavior: classical, payload: ['DOMAIN-SUFFIX,a.example', 'IP-CIDR,10.1.0.0/16,no-resolve', 'IP-ASN,13335']}
  cidr: {type: inline, behavior: ipcidr, payload: ['10.9.0.0/16']}
  tg: {type: http, behavior: ipcidr, url: 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/telegram.mrs'}
  yt: {type: http, behavior: domain, url: 'https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/youtube.mrs'}
rules:
  - RULE-SET,ads,REJECT
  - RULE-SET,mix,P
  - RULE-SET,cidr,P,no-resolve
  - RULE-SET,tg,P
  - RULE-SET,yt,P
  - OR,((DOMAIN,x.example),(DST-PORT,443/8443)),P
  - AND,((DOMAIN,y.example),(OR,((NETWORK,TCP),(SRC-PORT,1000-2000)))),P
  - AND,((DOMAIN,x.example),(DOMAIN-SUFFIX,y.example)),P
  - NOT,((DOMAIN,z.example)),DIRECT
  - DOMAIN-WILDCARD,*.w?.example,P
  - IN-TYPE,SOCKS,P
  - IN-PORT,7890,P
  - SRC-IP-CIDR,192.168.0.0/16,DIRECT
  - SRC-GEOIP,cn,DIRECT
  - PROCESS-PATH,/usr/bin/curl,DIRECT
  - PROCESS-NAME-REGEX,.*chrome.*,DIRECT
  - IP-ASN,13335,DIRECT
  - NETWORK,UDP,REJECT-DROP
  - GEOIP,JP,P
  - MATCH,P
"#,
    );
    let d = doc(&c);
    let ads = rule_with(&d, "domain", "domain:ads.example").unwrap();
    assert_eq!(
        ads["domain"],
        serde_json::json!([
            "domain:ads.example",
            "full:track.example",
            "regexp:^[^.]+\\.ad\\.example$",
            "regexp:\\.sub\\.example$"
        ])
    );
    assert_eq!(ads["outboundTag"], "REJECT");
    assert!(rule_with(&d, "domain", "domain:a.example").is_some());
    assert!(rule_with(&d, "ip", "10.1.0.0/16").is_some());
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "rule-provider \"mix\"",
        "1 of 3"
    ));
    assert!(rule_with(&d, "ip", "10.9.0.0/16").is_some());
    // meta-rules-dat lists are Xray's own geo categories
    assert!(rule_with(&d, "ip", "geoip:telegram").is_some());
    assert!(rule_with(&d, "domain", "geosite:youtube").is_some());
    // OR becomes one rule per branch, AND a rule with every field
    assert!(rule_with(&d, "domain", "full:x.example").is_some());
    assert_eq!(
        rule_with(&d, "port", "443,8443").unwrap()["outboundTag"],
        "P"
    );
    let and_or: Vec<&J> = rules(&d)
        .iter()
        .filter(|r| r["domain"] == serde_json::json!(["full:y.example"]))
        .collect();
    assert_eq!(and_or.len(), 2);
    assert_eq!(and_or[0]["network"], "tcp");
    assert_eq!(and_or[1]["sourcePort"], "1000-2000");
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "rule #8",
        "two `domain` conditions"
    ));
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "rule #9",
        "NOT"
    ));
    assert!(rule_with(&d, "domain", "regexp:^.*\\.w.\\.example$").is_some());
    assert!(rule_with(&d, "inboundTag", "socks-in").is_some());
    assert!(rule_with(&d, "localPort", "7890").is_some());
    assert!(rule_with(&d, "sourceIP", "192.168.0.0/16").is_some());
    assert!(rule_with(&d, "sourceIP", "geoip:cn").is_some());
    assert!(rule_with(&d, "process", "/usr/bin/curl").is_some());
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "PROCESS-NAME-REGEX",
        "no equivalent"
    ));
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "rule #17",
        "no equivalent"
    ));
    assert_eq!(
        rule_with(&d, "network", "udp").unwrap()["outboundTag"],
        "REJECT"
    );
    assert!(has(
        &c,
        Severity::Info,
        Kind::Approximated,
        "routing",
        "geoip:jp is not in the geoip-lite"
    ));
}

#[test]
fn without_match_unmatched_traffic_goes_direct() {
    let c = conv(
        r#"
proxies:
  - {name: P, type: trojan, server: p.example.com, port: 443, password: p}
proxy-groups:
  - {name: G, type: select, proxies: [P]}
rules:
  - DOMAIN-SUFFIX,a.example,G
"#,
    );
    let d = doc(&c);
    assert_eq!(d["outbounds"][0]["tag"], "DIRECT");
    assert_eq!(d["routing"]["domainStrategy"], "AsIs");
    // a bare node list gets the default selector and a catch-all
    let d = doc(&conv(&sample("links.txt")));
    assert_eq!(rules(&d).last().unwrap()["network"], "tcp,udp");
    assert_ne!(d["outbounds"][0]["tag"], "DIRECT");
}

// --------------------------------------------------------------------- DNS

#[test]
fn full_sample_dns_and_fake_ip() {
    let c = conv(&sample("full.yaml"));
    let d = doc(&c);
    let servers = d["dns"]["servers"].as_array().unwrap();
    assert_eq!(servers[0], "fakedns");
    // fake-ip-filter domains get real answers from the first nameserver
    assert_eq!(servers[1]["address"], "https://dns.alidns.com/dns-query");
    assert!(
        servers[1]["domains"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "domain:local")
    );
    let policy = servers
        .iter()
        .find(|s| s["domains"] == serde_json::json!(["geosite:cn"]))
        .unwrap();
    assert_eq!(policy["skipFallback"], true);
    assert!(servers.iter().any(|s| s["address"] == "10.0.0.53"));
    assert_eq!(d["fakeDns"][0]["ipPool"], "198.18.0.1/16");
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "dns",
        "tls://dot.pub: Xray has no DNS over TLS"
    ));
    assert!(has(
        &c,
        Severity::Warning,
        Kind::Approximated,
        "dns",
        "fallback"
    ));
    // the built-in DNS goes out directly, as mihomo's nameservers do
    assert_eq!(
        rule_with(&d, "inboundTag", "dns-in").unwrap()["outboundTag"],
        "DIRECT"
    );
    assert_eq!(d["dns"]["tag"], "dns-in");
    // TUN with dns-hijack sends port 53 to the DNS outbound
    let hijack = &rules(&d)[0];
    assert_eq!(hijack["inboundTag"][0], "tun-in");
    assert_eq!(hijack["port"], "53");
    assert_eq!(hijack["outboundTag"], "dns-out");
    assert_eq!(outbound(&d, "dns-out").unwrap()["protocol"], "dns");
    let tun = d["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "tun-in")
        .unwrap();
    assert_eq!(tun["protocol"], "tun");
    assert_eq!(
        tun["settings"]["autoSystemRoutingTable"],
        serde_json::json!(["0.0.0.0/0", "::/0"])
    );
    assert_eq!(
        tun["sniffing"]["destOverride"]
            .as_array()
            .unwrap()
            .last()
            .unwrap(),
        "fakedns"
    );
    assert_eq!(tun["sniffing"]["routeOnly"], false);
}

#[test]
fn dns_servers_detours_hosts_and_policies() {
    let c = conv(
        r#"
proxies:
  - {name: P, type: trojan, server: p.example.com, port: 443, password: p}
hosts:
  'router.lan': 192.168.1.1
  '+.dev.example': [127.0.0.1, ::1]
  'alias.example': target.example
rule-providers:
  ads: {type: inline, behavior: domain, payload: ['+.ads.example']}
dns:
  enable: true
  ipv6: false
  respect-rules: true
  nameserver: ['8.8.8.8', '1.1.1.1:5353', 'tcp://1.1.1.1:5353', 'https://dns.google/dns-query#P', 'quic://dns.adguard.com', 'system://', 'h3://dns.example/dns-query', 'tls://1.1.1.1', 'rcode://refused']
  nameserver-policy:
    'rule-set:ads,+.corp.example': ['https://doh.example/dns-query']
rules:
  - MATCH,P
"#,
    );
    let d = doc(&c);
    let dns = &d["dns"];
    assert_eq!(dns["queryStrategy"], "UseIPv4");
    assert_eq!(
        dns["hosts"]["router.lan"],
        serde_json::json!(["192.168.1.1"])
    );
    assert_eq!(
        dns["hosts"]["domain:dev.example"],
        serde_json::json!(["127.0.0.1", "::1"])
    );
    assert_eq!(dns["hosts"]["alias.example"], "target.example");
    let s = dns["servers"].as_array().unwrap();
    assert_eq!(
        s[0]["domains"],
        serde_json::json!(["domain:ads.example", "domain:corp.example"])
    );
    assert_eq!(s[0]["skipFallback"], true);
    assert_eq!(s[1], "8.8.8.8");
    assert_eq!(s[2]["address"], "1.1.1.1");
    assert_eq!(s[2]["port"], 5353);
    assert_eq!(s[3], "tcp://1.1.1.1:5353");
    assert_eq!(s[4]["address"], "https://dns.google/dns-query");
    assert_eq!(s[4]["tag"], "dns-in:P");
    assert_eq!(s[5], "quic+local://dns.adguard.com");
    assert_eq!(s[6], "localhost");
    assert_eq!(s[7], "https://dns.example/dns-query");
    assert_eq!(s.len(), 8);
    // the detoured server's queries go through its proxy
    assert_eq!(
        rule_with(&d, "inboundTag", "dns-in:P").unwrap()["outboundTag"],
        "P"
    );
    // respect-rules: no DIRECT shortcut for the DNS module
    assert!(rule_with(&d, "inboundTag", "dns-in").is_none());
}

// ---------------------------------------------------------------- inbounds

#[test]
fn ports_listeners_and_tunnels_become_inbounds() {
    let c = conv(
        r#"
mixed-port: 7890
socks-port: 7891
port: 7895
redir-port: 7892
tproxy-port: 7893
allow-lan: true
bind-address: "*"
external-controller: 127.0.0.1:9090
mode: global
listeners:
  - {name: in-a, type: mixed, port: 8001, listen: 127.0.0.1, proxy: P, users: [{username: u, password: p}]}
  - {name: in-b, type: tunnel, port: 8002, target: 1.1.1.1:53, network: [udp]}
  - {name: in-c, type: shadowsocks, port: 8003, cipher: aes-128-gcm, password: x}
tunnels:
  - tcp/udp,127.0.0.1:6553,8.8.8.8:53,P
  - {network: [tcp], address: 127.0.0.1:7777, target: example.com:80, proxy: Nope}
proxies:
  - {name: P, type: trojan, server: p.example.com, port: 443, password: p}
rules:
  - MATCH,P
"#,
    );
    let d = doc(&c);
    let ins = d["inbounds"].as_array().unwrap();
    let get = |t: &str| ins.iter().find(|i| i["tag"] == t).unwrap();
    assert_eq!(get("mixed-in")["protocol"], "mixed");
    assert_eq!(get("mixed-in")["listen"], "0.0.0.0");
    assert_eq!(get("socks-in")["settings"]["udp"], true);
    assert_eq!(get("http-in")["protocol"], "http");
    assert_eq!(get("redir-in")["protocol"], "tunnel");
    assert_eq!(get("redir-in")["settings"]["followRedirect"], true);
    assert_eq!(
        get("redir-in")["streamSettings"]["sockopt"]["tproxy"],
        "redirect"
    );
    assert_eq!(
        get("tproxy-in")["streamSettings"]["sockopt"]["tproxy"],
        "tproxy"
    );
    assert_eq!(get("tproxy-in")["settings"]["network"], "tcp,udp");
    let a = get("in-a");
    assert_eq!(a["listen"], "127.0.0.1");
    assert_eq!(a["settings"]["auth"], "password");
    assert_eq!(a["settings"]["accounts"][0]["user"], "u");
    let b = get("in-b");
    assert_eq!(b["settings"]["address"], "1.1.1.1");
    assert_eq!(b["settings"]["port"], 53);
    assert_eq!(b["settings"]["network"], "udp");
    let ss = get("in-c");
    assert_eq!(ss["protocol"], "shadowsocks");
    assert_eq!(ss["settings"]["method"], "aes-128-gcm");
    assert_eq!(ss["settings"]["network"], "tcp,udp");
    let t1 = get("tunnel-1");
    assert_eq!(t1["listen"], "127.0.0.1");
    assert_eq!(t1["port"], 6553);
    assert_eq!(t1["settings"]["address"], "8.8.8.8");
    assert_eq!(get("tunnel-2")["settings"]["network"], "tcp");
    // a listener's or tunnel's `proxy` is a rule ahead of the user rules
    assert_eq!(
        rule_with(&d, "inboundTag", "in-a").unwrap()["outboundTag"],
        "P"
    );
    assert_eq!(
        rule_with(&d, "inboundTag", "tunnel-1").unwrap()["outboundTag"],
        "P"
    );
    assert!(rule_with(&d, "inboundTag", "tunnel-2").is_none());
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "tunnels[1]",
        "\"Nope\" does not exist"
    ));
    assert!(has(
        &c,
        Severity::Info,
        Kind::FieldDropped,
        "general",
        "external-controller"
    ));
    assert!(has(
        &c,
        Severity::Warning,
        Kind::Approximated,
        "general",
        "\"global\" mode"
    ));
    assert!(
        !c.diagnostics
            .items
            .iter()
            .any(|x| x.message.contains("no listening ports"))
    );
}

#[test]
fn default_inbound_only_without_any_listener() {
    let links = "trojan://pw@example.com:443?sni=example.com#A";
    let c = conv(links);
    let d = doc(&c);
    assert_eq!(d["inbounds"][0]["tag"], "mixed-in");
    assert_eq!(d["inbounds"][0]["port"], 7890);
    assert!(has(
        &c,
        Severity::Info,
        Kind::Repaired,
        "inbounds",
        "no listening ports"
    ));
    // a listener alone is enough
    let c = conv(
        "listeners:\n  - {name: l, type: socks, port: 1080}\nproxies:\n  - {name: A, type: trojan, server: example.com, port: 443, password: p}\n",
    );
    let d = doc(&c);
    assert_eq!(d["inbounds"].as_array().unwrap().len(), 1);
    assert_eq!(d["inbounds"][0]["tag"], "l");
    assert!(!has(
        &c,
        Severity::Info,
        Kind::Repaired,
        "inbounds",
        "no listening ports"
    ));
}

// ------------------------------------------------------------------ samples

#[test]
fn every_sample_converts_to_valid_json() {
    for s in [
        "full.yaml",
        "full.json",
        "links.txt",
        "links.b64",
        "messy.yaml",
        "singbox.json",
    ] {
        let c = conv(&sample(s));
        let d = doc(&c);
        assert!(
            d["outbounds"].as_array().is_some_and(|o| !o.is_empty()),
            "{s}"
        );
        assert!(!rules(&d).is_empty(), "{s}");
        // every balancer selector matches exactly its own outbound
        let t = tags(&d);
        for b in d["routing"]["balancers"].as_array().into_iter().flatten() {
            for sel in b["selector"].as_array().unwrap() {
                let sel = sel.as_str().unwrap();
                assert_eq!(
                    t.iter().filter(|x| x.starts_with(sel)).count(),
                    1,
                    "{s}: {sel}"
                );
            }
        }
        assert!(c.output.ends_with("}\n"));
    }
}

#[test]
fn listeners_match_the_sing_box_semantics() {
    let c = conv(
        r#"
mixed-port: 7890
authentication: ["alice:pw", "broken"]
profile: {store-selected: true}
listeners:
  - {name: mixed-in, type: mixed, port: 8000}
  - {name: open, type: socks, port: 8001, users: [], udp: false}
  - {name: sub, type: mixed, port: 8002, rule: inner}
  - {name: both, type: http, port: 8003, proxy: P, rule: inner}
  - {name: vm, type: vmess, port: 8004, users: [{username: v, uuid: 9d5f4a3c-8c1e-4f7a-9b2d-0c6e5a4b3c2d, alterId: 2}], ws-path: /ws, certificate: /c.pem, private-key: /k.pem}
  - {name: tun-l, type: tun, dns-hijack: [any:53], inet4-address: [198.18.0.1/16]}
  - {type: redir, port: 8005, sniff: true}
  - {name: hy, type: hysteria2, port: 8006}
  - {name: noport, type: mixed}
proxies:
  - {name: P, type: trojan, server: p.example.com, port: 443, password: p}
sub-rules:
  inner:
    - DOMAIN-SUFFIX,example.com,P
    - MATCH,REJECT
rules:
  - IN-TYPE,MIXED,P
  - MATCH,DIRECT
"#,
    );
    let d = doc(&c);
    let ins = d["inbounds"].as_array().unwrap();
    let get = |t: &str| ins.iter().find(|i| i["tag"] == t).unwrap();
    // `authentication` applies to every HTTP/SOCKS/mixed inbound without its own users
    assert_eq!(get("mixed-in")["settings"]["accounts"][0]["user"], "alice");
    assert!(has(
        &c,
        Severity::Warning,
        Kind::Invalid,
        "general",
        "\"broken\""
    ));
    // a listener named like a built-in inbound is renamed
    assert_eq!(get("mixed-in-2")["port"], 8000);
    assert!(has(
        &c,
        Severity::Warning,
        Kind::Renamed,
        "listener \"mixed-in\"",
        "renamed"
    ));
    // an empty user list turns authentication off; `udp: false` is kept
    assert!(get("open")["settings"].get("accounts").is_none());
    assert_eq!(get("open")["settings"]["udp"], false);
    // a listener's sub-rule is expanded for its inbound, with the rest DIRECT,
    // ahead of the main rules
    let rules = d["routing"]["rules"].as_array().unwrap();
    let pos = |f: &dyn Fn(&J) -> bool| rules.iter().position(f).unwrap();
    let sub_p =
        pos(&|r| r["inboundTag"] == json!(["sub"]) && r["domain"] == json!(["domain:example.com"]));
    let sub_rej = pos(&|r| r["inboundTag"] == json!(["sub"]) && r["outboundTag"] == "REJECT");
    let sub_direct = pos(&|r| r["inboundTag"] == json!(["sub"]) && r["outboundTag"] == "DIRECT");
    assert_eq!(rules[sub_p]["outboundTag"], "P");
    assert!(sub_p < sub_rej && sub_rej < sub_direct);
    // `proxy` wins over `rule`, as in mihomo
    assert_eq!(
        rule_with(&d, "inboundTag", "both").unwrap()["outboundTag"],
        "P"
    );
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "listener \"both\"",
        "never used"
    ));
    // IN-TYPE matches every inbound of that type, listeners included
    let in_type = pos(&|r| {
        r["inboundTag"].as_array().is_some_and(|t| t.len() == 3) && r["outboundTag"] == "P"
    });
    assert_eq!(
        rules[in_type]["inboundTag"],
        json!(["mixed-in", "mixed-in-2", "sub"])
    );
    assert!(sub_direct < in_type);
    // VMess listener: clients, transport and TLS; alterId is reported
    let vm = get("vm");
    assert_eq!(vm["protocol"], "vmess");
    assert_eq!(vm["settings"]["clients"][0]["email"], "v");
    assert_eq!(vm["streamSettings"]["network"], "ws");
    assert_eq!(vm["streamSettings"]["security"], "tls");
    assert_eq!(
        vm["streamSettings"]["tlsSettings"]["certificates"][0]["keyFile"],
        "/k.pem"
    );
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "listener \"vm\"",
        "alterId"
    ));
    // a TUN listener, with its DNS hijacked
    assert_eq!(get("tun-l")["protocol"], "tun");
    let hijack = rule_with(&d, "inboundTag", "tun-l").unwrap();
    assert_eq!(hijack["port"], "53");
    assert_eq!(hijack["outboundTag"], "dns-out");
    // an unnamed listener gets a name; unknown keys are reported
    assert_eq!(get("listener-7")["protocol"], "tunnel");
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "listener \"listener-7\"",
        "`sniff`"
    ));
    // what cannot be converted is an error
    assert!(has(
        &c,
        Severity::Error,
        Kind::Unsupported,
        "listener \"hy\"",
        "hysteria2"
    ));
    assert!(has(
        &c,
        Severity::Error,
        Kind::Invalid,
        "listener \"noport\"",
        "`port`"
    ));
    // every other top-level key is reported by name
    assert!(has(
        &c,
        Severity::Warning,
        Kind::FieldDropped,
        "general",
        "`profile`"
    ));
}

#[test]
fn unconvertible_listeners_still_get_the_default_inbound() {
    let c = conv(
        r#"
listeners:
  - {name: hy, type: hysteria2, port: 8006}
proxies:
  - {name: P, type: trojan, server: p.example.com, port: 443, password: p}
"#,
    );
    let d = doc(&c);
    assert_eq!(d["inbounds"][0]["tag"], "mixed-in");
    assert!(has(
        &c,
        Severity::Info,
        Kind::Repaired,
        "inbounds",
        "none of the input's listening ports could be converted"
    ));
}

#[test]
fn one_observatory_serves_every_balancer() {
    let c = conv(
        r#"
proxies:
  - {name: A, type: trojan, server: a.example.com, port: 443, password: p}
  - {name: B, type: trojan, server: b.example.com, port: 443, password: p}
proxy-groups:
  - {name: Fast, type: url-test, proxies: [A, B], url: "https://cp.example.com/204", interval: 60}
  - {name: Same, type: url-test, proxies: [B, A], url: "https://cp.example.com/204"}
  - {name: Slow, type: url-test, proxies: [A, B], url: "https://other.example.com/", interval: 600}
rules:
  - MATCH,Fast
"#,
    );
    let d = doc(&c);
    assert_eq!(d["observatory"]["probeURL"], "https://cp.example.com/204");
    assert_eq!(d["observatory"]["probeInterval"], "60s");
    assert!(has(
        &c,
        Severity::Info,
        Kind::Approximated,
        "group \"Slow\"",
        "one observatory"
    ));
    for g in ["Fast", "Same"] {
        assert!(
            !c.diagnostics
                .items
                .iter()
                .any(|x| x.location == format!("group {g:?}") && x.message.contains("observatory")),
            "{g}"
        );
    }
}

//! Robustness: no input, however broken, may panic. Every sample is cut at
//! many points and has bytes flipped; each variant is converted for every
//! target and must return either an output or an error.

mod fuzz_support;

use submorph::{ConvertOptions, convert_bytes, targets};

fn samples() -> Vec<Vec<u8>> {
    let dir = format!("{}/bench/samples", env!("CARGO_MANIFEST_DIR"));
    let mut v = Vec::new();
    for name in [
        "full.yaml",
        "full.json",
        "links.txt",
        "links.b64",
        "singbox.json",
        "messy.yaml",
    ] {
        v.push(std::fs::read(format!("{dir}/{name}")).unwrap());
    }
    v
}

/// Small deterministic generator (xorshift), so failures reproduce.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn truncated_and_mutated_inputs_never_panic() {
    let opts = ConvertOptions::default();
    let ids: Vec<&str> = targets().iter().map(|t| t.id()).collect();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for s in samples() {
        let mut variants = Vec::new();
        for k in 1..=24 {
            variants.push(s[..s.len() * k / 25].to_vec());
        }
        for _ in 0..120 {
            let mut m = s.clone();
            for _ in 0..8 {
                let i = (rng.next() as usize) % m.len();
                m[i] = (rng.next() & 0xff) as u8;
            }
            variants.push(m);
        }
        for v in &variants {
            for id in &ids {
                let _ = convert_bytes(v, id, &opts);
            }
        }
    }
}

#[test]
fn pathological_inputs_never_panic() {
    let opts = ConvertOptions::default();
    let deep = format!("{}1{}", "[".repeat(5000), "]".repeat(5000));
    let anchors = {
        let mut y = String::from("a: &a [x,x,x,x,x,x,x,x,x,x]\n");
        for i in 0..12 {
            let prev = if i == 0 {
                "a".to_string()
            } else {
                format!("a{}", i - 1)
            };
            y.push_str(&format!("a{i}: &a{i} [*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev},*{prev}]\n"));
        }
        y.push_str("proxies: *a11\n");
        y
    };
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0xff, 0xfe],
        vec![0xff, 0xfe, 0x00],
        b"\xef\xbb\xbf".to_vec(),
        deep.into_bytes(),
        anchors.into_bytes(),
        "vmess://".repeat(1000).into_bytes(),
        "ss://@:0#".repeat(1000).into_bytes(),
        "proxies:\n  - {name: a, type: ss, server: x, port: 99999999999999999999}\n".into(),
        "proxies:\n  - {name: a, type: hysteria2, server: x, ports: \"9-1,,-,a-b\", password: p}\n"
            .into(),
        "proxies: [1, 2, null, [], {}]\nproxy-groups: [1, {}]\nrules: [1, {}, \"\", \",,,\"]\n"
            .into(),
        "\u{0}\u{0}\u{0}".into(),
    ];
    for id in targets().iter().map(|t| t.id()) {
        for c in &cases {
            let _ = convert_bytes(c, id, &opts);
        }
    }
}

/// Thousands of copies of one node (a subscription that repeats a line, or a
/// fuzzer that duplicates one) used to take cubic time to rename: every copy
/// formatted and compared every candidate suffix against every node.
#[test]
fn many_duplicate_names_convert_quickly() {
    use std::time::{Duration, Instant};
    let link = "trojan://p@t.example:443?sni=t.example#dup\n";
    let yaml = {
        let mut y = String::from("proxies:\n");
        for _ in 0..1500 {
            y.push_str("  - {name: dup, type: ss, server: s.example, port: 8388, cipher: aes-128-gcm, password: p}\n");
        }
        y
    };
    let surge = format!(
        "[Proxy]\n{}[Rule]\nFINAL,DIRECT\n",
        "dup = trojan, t.example, 443, password=p\n".repeat(1500)
    );
    let opts = ConvertOptions::default();
    for (what, input) in [
        ("links", link.repeat(1500)),
        ("clash", yaml),
        ("surge", surge),
    ] {
        let started = Instant::now();
        let (cfg, _) = submorph::parse(&input, &submorph::ParseOptions::default()).unwrap();
        assert_eq!(cfg.proxies.len(), 1500, "{what}");
        let mut names: Vec<&str> = cfg.proxies.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names[0], "dup");
        assert_eq!(names[1], "dup 2");
        assert_eq!(names[1499], "dup 1500");
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 1500, "{what}: renamed names must be unique");
        for id in ["mihomo", "sing-box", "surge"] {
            convert_bytes(input.as_bytes(), id, &opts).unwrap();
        }
        // Generous bound for an unoptimised build on a loaded machine; the
        // cubic renaming took tens of seconds here.
        let took = started.elapsed();
        assert!(took < Duration::from_secs(10), "{what}: {took:?}");
    }
}

/// Renaming picks the smallest free suffix, skipping names already taken.
#[test]
fn duplicate_rename_skips_taken_suffixes() {
    let input = "proxies:\n  - {name: a, type: socks5, server: s.example, port: 1}\n  - {name: a 2, type: socks5, server: s.example, port: 2}\n  - {name: a 02, type: socks5, server: s.example, port: 3}\n  - {name: a, type: socks5, server: s.example, port: 4}\n  - {name: a, type: socks5, server: s.example, port: 5}\n";
    let (cfg, _) = submorph::parse(input, &submorph::ParseOptions::default()).unwrap();
    let names: Vec<&str> = cfg.proxies.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["a", "a 2", "a 02", "a 3", "a 4"]);
}

/// A Quantumult X `tls-alpn` value with non-ASCII characters is dropped with
/// a diagnostic instead of being sliced inside a character.
#[test]
fn quanx_non_ascii_tls_alpn_is_dropped() {
    let input =
        "[server_local]\ntrojan=t.example:443, password=p, over-tls=true, tls-alpn=0é6, tag=A\n";
    let (cfg, d) = submorph::parse(input, &submorph::ParseOptions::default()).unwrap();
    assert_eq!(cfg.proxies.len(), 1);
    assert!(
        d.items
            .iter()
            .any(|i| i.field.as_deref() == Some("tls-alpn")),
        "{d:?}"
    );
}

/// A short, fixed-seed run of the mutation fuzzer from `tests/fuzz.rs`: every
/// generated input is converted for every target and must neither panic nor
/// blow up in size. Inputs are capped so the run stays quick in debug builds.
#[test]
fn quick_fixed_seed_fuzz() {
    use std::time::Duration;
    fuzz_support::install_hook();
    let corpus = fuzz_support::corpus();
    let ids = fuzz_support::target_ids();
    let limits = fuzz_support::Limits {
        slow: Duration::from_secs(60),
    };
    let mut rng = fuzz_support::Rng(0x0dd_ba11_cafe_f00d);
    for i in 0..120 {
        let mut input = fuzz_support::generate(&mut rng, &corpus);
        input.truncate(16 * 1024);
        let findings: Vec<_> = fuzz_support::check(&input, &ids, &limits)
            .into_iter()
            .filter(|f| f.kind != "slow")
            .collect();
        assert!(
            findings.is_empty(),
            "input {i}: {} [{}] {}; input: {:?}",
            findings[0].kind,
            findings[0].target,
            findings[0].detail,
            String::from_utf8_lossy(&findings[0].input)
        );
    }
}

/// Durations whose value overflows when scaled to seconds or milliseconds are
/// treated as invalid rather than overflowing.
#[test]
fn huge_durations_do_not_overflow() {
    let input = r#"{"outbounds":[
        {"type":"tuic","tag":"t","server":"t.example","server_port":443,
         "uuid":"33333333-4444-5555-6666-777777777777","password":"p",
         "heartbeat":"18446744073709551615s","tls":{"enabled":true}},
        {"type":"hysteria2","tag":"h","server":"h.example","server_port":443,
         "password":"p","hop_interval":"18446744073709551615h","tls":{"enabled":true}},
        {"type":"urltest","tag":"U","outbounds":["t","h"],"interval":"18446744073709551615m"}
    ]}"#;
    let opts = ConvertOptions::default();
    for id in targets().iter().map(|t| t.id()) {
        let c = convert_bytes(input.as_bytes(), id, &opts).unwrap();
        let b = c.output.as_bytes();
        let negative = (0..b.len()).any(|i| {
            if !matches!(b[i], b':' | b'=') {
                return false;
            }
            let mut j = i + 1;
            while j < b.len() && b[j] == b' ' {
                j += 1;
            }
            b.get(j) == Some(&b'-') && b.get(j + 1).is_some_and(u8::is_ascii_digit)
        });
        assert!(!negative, "{id}: negative duration in output");
    }
}

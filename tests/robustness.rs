//! Robustness: no input, however broken, may panic. Every sample is cut at
//! many points and has bytes flipped; each variant is converted for every
//! target and must return either an output or an error.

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

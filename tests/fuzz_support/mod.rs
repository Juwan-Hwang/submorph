//! Dependency-free mutation fuzzer shared by `tests/fuzz.rs` (long, ignored)
//! and `tests/robustness.rs` (short, fixed seed). Every input is converted for
//! every target; panics, slow conversions and oversized outputs are findings.
//! All seed data is fake.

#![allow(dead_code)]

use std::panic::{self, AssertUnwindSafe};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use submorph::{ConvertOptions, convert, convert_bytes, targets};

/// Small deterministic generator (xorshift64), so failures reproduce.
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    pub fn chance(&mut self, one_in: u64) -> bool {
        self.next() % one_in == 0
    }
}

/// Synthetic snippets of every input format and every share-link scheme.
pub const SNIPPETS: &[&str] = &[
    // Clash / mihomo YAML
    "proxies:\n  - {name: a, type: ss, server: s.example, port: 8388, cipher: aes-128-gcm, password: p, plugin: obfs, plugin-opts: {mode: tls, host: h.example}}\n  - name: b\n    type: vmess\n    server: v.example\n    port: 443\n    uuid: 11111111-2222-3333-4444-555555555555\n    alterId: 0\n    cipher: auto\n    network: ws\n    ws-opts: {path: /ws, headers: {Host: v.example}}\n    tls: true\nproxy-groups:\n  - {name: G, type: select, proxies: [a, b, DIRECT]}\n  - {name: U, type: url-test, proxies: [a], url: 'http://t.example/204', interval: 300}\nrules:\n  - DOMAIN-SUFFIX,example.com,G\n  - RULE-SET,r,G\n  - AND,((DOMAIN,a.example),(NETWORK,UDP)),REJECT\n  - MATCH,G\nrule-providers:\n  r: {type: http, behavior: domain, url: 'https://r.example/r.yaml', interval: 86400}\n",
    "proxies:\n  - {name: h, type: hysteria2, server: h.example, port: 443, ports: '1000-2000,3000', password: p, obfs: salamander, obfs-password: o, up: '100 Mbps', down: 200}\n  - {name: t, type: tuic, server: t.example, port: 443, uuid: 33333333-4444-5555-6666-777777777777, password: p, alpn: [h3]}\n  - {name: w, type: wireguard, server: w.example, port: 51820, ip: 10.0.0.2, private-key: AAAA, public-key: BBBB, peers: [{server: w.example, port: 1, public-key: C, allowed-ips: ['0.0.0.0/0']}]}\n  - {name: r, type: vless, server: r.example, port: 443, uuid: 22222222-3333-4444-5555-666666666666, flow: xtls-rprx-vision, tls: true, reality-opts: {public-key: k, short-id: ab}, client-fingerprint: chrome}\n  - {name: s, type: ssr, server: s.example, port: 1, cipher: aes-256-cfb, password: p, protocol: auth_aes128_md5, obfs: tls1.2_ticket_auth}\n  - {name: sn, type: snell, server: s.example, port: 1, psk: k, version: 4}\n  - {name: an, type: anytls, server: a.example, port: 443, password: p}\n  - {name: so, type: socks5, server: s.example, port: 1080, username: u, password: p}\n  - {name: ht, type: http, server: h.example, port: 8080, tls: true}\ndns:\n  enable: true\n  nameserver: [https://d.example/dns-query, tls://1.1.1.1]\n  nameserver-policy: {'+.a.example': 10.0.0.1}\n  fallback-filter: {geoip: true}\n",
    // Clash JSON
    "{\"proxies\":[{\"name\":\"a\",\"type\":\"trojan\",\"server\":\"t.example\",\"port\":443,\"password\":\"p\",\"sni\":\"t.example\",\"network\":\"grpc\",\"grpc-opts\":{\"grpc-service-name\":\"g\"}}],\"proxy-groups\":[{\"name\":\"G\",\"type\":\"fallback\",\"proxies\":[\"a\"]}],\"rules\":[\"GEOIP,CN,DIRECT\",\"MATCH,G\"]}",
    // sing-box JSON
    "{\"outbounds\":[{\"type\":\"shadowsocks\",\"tag\":\"a\",\"server\":\"s.example\",\"server_port\":8388,\"method\":\"2022-blake3-aes-128-gcm\",\"password\":\"AAAAAAAAAAAAAAAAAAAAAA==\"},{\"type\":\"vless\",\"tag\":\"b\",\"server\":\"v.example\",\"server_port\":443,\"uuid\":\"22222222-3333-4444-5555-666666666666\",\"tls\":{\"enabled\":true,\"server_name\":\"v.example\",\"reality\":{\"enabled\":true,\"public_key\":\"k\",\"short_id\":\"ab\"}},\"transport\":{\"type\":\"ws\",\"path\":\"/\"}},{\"type\":\"selector\",\"tag\":\"G\",\"outbounds\":[\"a\",\"b\"]},{\"type\":\"urltest\",\"tag\":\"U\",\"outbounds\":[\"a\"]}],\"route\":{\"rules\":[{\"domain_suffix\":[\"example.com\"],\"outbound\":\"G\"},{\"rule_set\":\"x\",\"action\":\"reject\"}],\"rule_set\":[{\"tag\":\"x\",\"type\":\"remote\",\"format\":\"binary\",\"url\":\"https://r.example/x.srs\"}],\"final\":\"G\"},\"dns\":{\"servers\":[{\"type\":\"https\",\"tag\":\"d\",\"server\":\"d.example\"}]}}",
    // Surge
    "[General]\ndns-server = 223.5.5.5, system\n[Proxy]\nA = ss, s.example, 8388, encrypt-method=aes-128-gcm, password=p, udp-relay=true\nB = vmess, v.example, 443, username=11111111-2222-3333-4444-555555555555, ws=true, ws-path=/ws, tls=true\nC = trojan, t.example, 443, password=p, sni=t.example\nD = hysteria2, h.example, 443, password=p, port-hopping=\"1000-2000;3000\"\nE = tuic-v5, t.example, 443, uuid=33333333-4444-5555-6666-777777777777, password=p\nF = snell, s.example, 1, psk=k, version=4\nW = wireguard, section-name=wg\n[WireGuard wg]\nprivate-key = AAAA\nself-ip = 10.0.0.2\npeer = (public-key = BBBB, endpoint = w.example:51820, allowed-ips = \"0.0.0.0/0\")\n[Proxy Group]\nG = select, A, B, C, D\nU = url-test, A, B, url=http://t.example/204, interval=300\nS = smart, policy-path=https://p.example/list, update-interval=3600\n[Rule]\nDOMAIN-SUFFIX,example.com,G\nRULE-SET,https://r.example/r.list,G\nAND,((DOMAIN,a.example),(DEST-PORT,443)),REJECT\nFINAL,G,dns-failed\n[Host]\na.example = 1.2.3.4\n[URL Rewrite]\n^http://a.example http://b.example 302\n",
    // Surfboard
    "[Proxy]\nA = ss, s.example, 8388, encrypt-method=chacha20-ietf-poly1305, password=p\nB = trojan, t.example, 443, password=p, skip-cert-verify=true\n[Proxy Group]\nG = select, A, B\n[Rule]\nGEOIP,CN,DIRECT\nFINAL,G\n",
    // Loon
    "[General]\nip-mode = dual\n[Proxy]\nA = Shadowsocks,s.example,8388,aes-128-gcm,\"p\",udp=true\nB = VMess,v.example,443,auto,\"11111111-2222-3333-4444-555555555555\",transport=ws,path=/ws,over-tls=true\nC = trojan,t.example,443,\"p\",sni=t.example\nD = Hysteria2,h.example,443,\"p\",salamander-password=o\nE = WireGuard,interface-ip=10.0.0.2,private-key=\"AAAA\",peers=[{public-key=\"BBBB\",allowed-ips=\"0.0.0.0/0\",endpoint=w.example:51820}]\n[Remote Proxy]\nsub = https://s.example/sub, udp=true\n[Proxy Group]\nG = select,A,B,C,img-url=x\nU = url-test,A,B,url=http://t.example/204,interval=600\n[Rule]\nDOMAIN-SUFFIX,example.com,G\nFINAL,G\n[Remote Rule]\nhttps://r.example/r.list, policy=G, tag=r, enabled=true\n",
    // Quantumult X
    "[general]\nserver_check_url=http://t.example/204\n[dns]\nserver=223.5.5.5\n[policy]\nstatic=G, A, B, direct, img-url=x\nurl-latency-benchmark=U, A, B, check-interval=600\n[server_local]\nshadowsocks=s.example:8388, method=aes-128-gcm, password=p, obfs=http, obfs-host=h.example, tag=A\nvmess=v.example:443, method=chacha20-poly1305, password=11111111-2222-3333-4444-555555555555, obfs=wss, obfs-uri=/ws, tag=B\ntrojan=t.example:443, password=p, over-tls=true, tls-host=t.example, tag=C\nvless=v.example:443, method=none, password=22222222-3333-4444-5555-666666666666, obfs=over-tls, reality-base64-pubkey=k, reality-hex-shortid=ab, tag=D\nhttp=h.example:80, username=u, password=p, tag=E\n[server_remote]\nhttps://s.example/sub, tag=sub\n[filter_local]\nhost-suffix, example.com, G\nip-cidr, 10.0.0.0/8, direct\nfinal, G\n[filter_remote]\nhttps://r.example/r.list, tag=r, force-policy=G, enabled=true\n[rewrite_local]\n^http://a.example url 302 http://b.example\n",
    // Share links, every scheme
    "ss://YWVzLTEyOC1nY206cA@s.example:8388#ss\nss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@s.example:8389/?plugin=obfs-local%3Bobfs%3Dhttp#ss2\nss://YWVzLTI1Ni1jZmI6cEBzLmV4YW1wbGU6MQ==#legacy\n",
    "ssr://cy5leGFtcGxlOjgzODg6YXV0aF9hZXMxMjhfbWQ1OmFlcy0yNTYtY2ZiOnRsczEuMl90aWNrZXRfYXV0aDpjQS8_b2Jmc3BhcmFtPWFBJnJlbWFya3M9Y3c\n",
    "vmess://eyJ2IjoiMiIsInBzIjoidiIsImFkZCI6InYuZXhhbXBsZSIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSIsImFpZCI6IjAiLCJuZXQiOiJ3cyIsInBhdGgiOiIvd3MiLCJ0bHMiOiJ0bHMifQ==\n",
    "vless://22222222-3333-4444-5555-666666666666@v.example:443?encryption=none&security=reality&pbk=k&sid=ab&sni=v.example&fp=chrome&type=grpc&serviceName=g&flow=xtls-rprx-vision#vless\nvless://22222222-3333-4444-5555-666666666666@[2001:db8::1]:443?type=xhttp&path=%2Fx&mode=auto&security=tls#v6\n",
    "trojan://p@t.example:443?sni=t.example&type=ws&path=%2Fws&host=t.example&allowInsecure=1#trojan\n",
    "hysteria2://p@h.example:443/?sni=h.example&obfs=salamander&obfs-password=o&mport=1000-2000#hy2\nhy2://u:p@h.example:443?insecure=1#hy2b\nhysteria://h.example:443?protocol=udp&auth=a&upmbps=10&downmbps=50&alpn=h3#hy1\n",
    "tuic://33333333-4444-5555-6666-777777777777:p@t.example:443?congestion_control=bbr&alpn=h3&udp_relay_mode=native#tuic\n",
    "anytls://p@a.example:443?sni=a.example&insecure=1#anytls\n",
    "wireguard://AAAA@w.example:51820?publickey=BBBB&address=10.0.0.2%2F32&mtu=1420&reserved=1,2,3#wg\nwg://AAAA@w.example:51820?public-key=BBBB&ip=10.0.0.2#wg2\n",
    "socks://dTpw@s.example:1080#socks\nsocks5://u:p@s.example:1080#s5\nhttp://u:p@h.example:8080#http\nhttps://h.example:443#https\n",
    // Base64 subscription of a few links (standard and URL-safe, no padding)
    "dHJvamFuOi8vcEB0LmV4YW1wbGU6NDQzI3QKc3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2Y0FAcy5leGFtcGxlOjgzODgjcwo=",
    "dHJvamFuOi8vcEB0LmV4YW1wbGU6NDQzI3QKc3M6Ly9ZV1Z6TFRFeU9DMW5ZMjA2Y0FAcy5leGFtcGxlOjgzODgjcwo",
];

/// Fragments spliced into inputs to hit tokenizer edge cases.
const TOKENS: &[&str] = &[
    ",",
    "=",
    ":",
    "://",
    "%",
    "%zz",
    "%00",
    "@",
    "[",
    "]",
    "{",
    "}",
    "(",
    ")",
    "#",
    "\"",
    "'",
    "\\",
    "\n",
    "\r\n",
    "\t",
    " ",
    "*",
    "&a",
    "*a",
    "!!",
    "- ",
    "? ",
    "|",
    ">",
    "---\n",
    "...\n",
    "0",
    "-1",
    "65535",
    "65536",
    "99999999999999999999999",
    "1e309",
    "-0",
    "NaN",
    "0x10",
    "18446744073709551616",
    "-9223372036854775809",
    "4294967296",
    "true",
    "null",
    "~",
    "[]",
    "{}",
    "\u{feff}",
    "\u{0}",
    "\u{202e}",
    "é",
    "中文",
    "🇭🇰",
    "\u{ffff}",
    "..",
    "/",
    "?",
    ";",
    "+",
    "==",
    "base64",
    "[Proxy]\n",
    "[Rule]\n",
    "[server_local]\n",
    "proxies:\n",
    "rules:\n",
    "proxy-groups:\n",
    "outbounds",
    "ss://",
    "vmess://",
    "vless://",
    "trojan://",
    "hy2://",
    "tuic://",
    "anytls://",
    "wg://",
    "socks://",
    "ssr://",
    "hysteria://",
    "http://",
    "[::1]",
    "[2001:db8::",
    "1000-2000",
    "-",
    "a-b",
    ",,",
    "==",
    "type",
    "name",
];

/// Reads the seed corpus: samples, test data, synthetic snippets and every
/// target's rendering of the samples (so every output format is a seed too).
pub fn corpus() -> Vec<Vec<u8>> {
    let root = env!("CARGO_MANIFEST_DIR");
    let mut v: Vec<Vec<u8>> = Vec::new();
    for dir in ["bench/samples", "bench/samples/errors", "tests/data"] {
        let Ok(rd) = std::fs::read_dir(format!("{root}/{dir}")) else {
            continue;
        };
        let mut paths: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.is_file()
                && p.extension()
                    .is_none_or(|e| e != "json" || !p.to_string_lossy().contains("truth"))
            {
                if let Ok(b) = std::fs::read(&p) {
                    v.push(b);
                }
            }
        }
    }
    v.extend(SNIPPETS.iter().map(|s| s.as_bytes().to_vec()));
    let opts = ConvertOptions::default();
    let base = v.clone();
    for s in base.iter().take(8) {
        for t in targets() {
            if let Ok(c) = convert_bytes(s, t.id(), &opts) {
                if !c.output.is_empty() && c.output.len() < 200_000 {
                    v.push(c.output.into_bytes());
                }
            }
        }
    }
    v
}

/// Base64 encoding (standard padded, or URL-safe unpadded).
pub fn b64(data: &[u8], url: bool) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for ch in data.chunks(3) {
        let b = [ch[0], *ch.get(1).unwrap_or(&0), *ch.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for k in 0..=ch.len() {
            let c = A[((n >> (18 - 6 * k)) & 63) as usize];
            out.push(match (url, c) {
                (true, b'+') => '-',
                (true, b'/') => '_',
                (_, c) => c as char,
            });
        }
        if !url && ch.len() < 3 {
            out.push_str(if ch.len() == 1 { "==" } else { "=" });
        }
    }
    out
}

fn line_spans(b: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut start = 0;
    for (i, &c) in b.iter().enumerate() {
        if c == b'\n' {
            spans.push((start, i + 1));
            start = i + 1;
        }
    }
    if start < b.len() {
        spans.push((start, b.len()));
    }
    spans
}

/// Applies one random mutation.
pub fn mutate_once(rng: &mut Rng, m: &mut Vec<u8>, corpus: &[Vec<u8>]) {
    let len = m.len();
    match rng.below(20) {
        // bit flip / random byte
        0 if len > 0 => {
            for _ in 0..1 + rng.below(8) {
                let i = rng.below(m.len());
                m[i] ^= 1 << rng.below(8);
            }
        }
        1 if len > 0 => {
            for _ in 0..1 + rng.below(8) {
                let i = rng.below(m.len());
                m[i] = rng.next() as u8;
            }
        }
        // truncation (often inside a UTF-8 sequence)
        2 => {
            let cut = rng.below(len + 1);
            m.truncate(cut);
        }
        // splice with another seed
        3 => {
            let o = &corpus[rng.below(corpus.len())];
            let a = rng.below(len + 1);
            let b = rng.below(o.len() + 1);
            let e = b + rng.below(o.len() - b + 1);
            let mut n = m[..a].to_vec();
            n.extend_from_slice(&o[b..e]);
            if rng.chance(2) {
                let c = rng.below(len + 1);
                n.extend_from_slice(&m[c.max(a)..]);
            }
            *m = n;
        }
        // duplicate lines
        4 => {
            let spans = line_spans(m);
            if !spans.is_empty() {
                let (s, e) = spans[rng.below(spans.len())];
                let line = m[s..e].to_vec();
                let reps = 1 + {
                    let big = rng.chance(8);
                    rng.below(if big { 2000 } else { 5 })
                };
                let at = spans[rng.below(spans.len())].0;
                let mut n = m[..at].to_vec();
                for _ in 0..reps {
                    n.extend_from_slice(&line);
                    if !line.ends_with(b"\n") {
                        n.push(b'\n');
                    }
                }
                n.extend_from_slice(&m[at..]);
                *m = n;
            }
        }
        // swap / delete lines
        5 => {
            let spans = line_spans(m);
            if spans.len() > 1 {
                let mut lines: Vec<Vec<u8>> =
                    spans.iter().map(|&(s, e)| m[s..e].to_vec()).collect();
                let i = rng.below(lines.len());
                let j = rng.below(lines.len());
                if rng.chance(2) {
                    lines.swap(i, j);
                } else {
                    lines.remove(i);
                }
                *m = lines.concat();
            }
        }
        // deep nesting
        6 => {
            let depth = 1 + {
                let big = rng.chance(4);
                rng.below(if big { 3000 } else { 64 })
            };
            let (open, close): (&[u8], &[u8]) = match rng.below(6) {
                0 => (b"[", b"]"),
                1 => (b"{\"a\":", b"}"),
                2 => (b"{a: ", b"}"),
                3 => (b"(", b")"),
                4 => (b"- ", b""),
                _ => (b"((", b"))"),
            };
            let at = rng.below(len + 1);
            let mut n = m[..at].to_vec();
            for _ in 0..depth {
                n.extend_from_slice(open);
            }
            if rng.chance(2) {
                n.extend_from_slice(b"1");
            }
            for _ in 0..depth {
                n.extend_from_slice(close);
            }
            n.extend_from_slice(&m[at..]);
            *m = n;
        }
        // indentation nesting for YAML
        7 => {
            let depth = 1 + rng.below(500);
            let mut n = Vec::new();
            for d in 0..depth {
                n.extend(std::iter::repeat_n(b' ', d));
                n.extend_from_slice(b"k:\n");
            }
            let at = rng.below(len + 1);
            let mut o = m[..at].to_vec();
            o.extend_from_slice(&n);
            o.extend_from_slice(&m[at..]);
            *m = o;
        }
        // replace a number with a huge or odd one
        8 => {
            let digits: Vec<usize> = (0..len).filter(|&i| m[i].is_ascii_digit()).collect();
            if !digits.is_empty() {
                let s = digits[rng.below(digits.len())];
                let mut e = s;
                while e < len && m[e].is_ascii_digit() {
                    e += 1;
                }
                let rep: &[u8] = match rng.below(10) {
                    0 => b"99999999999999999999999999999",
                    1 => b"18446744073709551615",
                    2 => b"18446744073709551616",
                    3 => b"4294967295",
                    4 => b"65536",
                    5 => b"0",
                    6 => b"-1",
                    7 => b"9223372036854775807",
                    8 => b"1e400",
                    _ => b"340282366920938463463374607431768211456",
                };
                let mut n = m[..s].to_vec();
                n.extend_from_slice(rep);
                n.extend_from_slice(&m[e..]);
                *m = n;
            }
        }
        // invalid UTF-8 at character boundaries
        9 => {
            let bad: &[&[u8]] = &[
                b"\xc3",
                b"\xe4\xb8",
                b"\xf0\x9f\x87",
                b"\x80",
                b"\xff",
                b"\xed\xa0\x80",
                b"\xc0\xaf",
                b"\xf4\x90\x80\x80",
            ];
            let b = bad[rng.below(bad.len())];
            let mut at = rng.below(len + 1);
            // prefer a position right after a multi-byte character start
            if let Some(p) = (at..len).find(|&i| m[i] >= 0xc0) {
                if rng.chance(2) {
                    at = p + 1;
                }
            }
            let mut n = m[..at].to_vec();
            n.extend_from_slice(b);
            n.extend_from_slice(&m[at..]);
            *m = n;
        }
        // CRLF / CR-only line endings
        10 => {
            let mut n = Vec::with_capacity(len + len / 8);
            let cr_only = rng.chance(4);
            for &c in m.iter() {
                if c == b'\n' {
                    n.push(b'\r');
                    if !cr_only {
                        n.push(b'\n');
                    }
                } else {
                    n.push(c);
                }
            }
            *m = n;
        }
        // BOMs and UTF-16
        11 => match rng.below(4) {
            0 => m
                .splice(0..0, b"\xef\xbb\xbf".iter().copied())
                .for_each(drop),
            1 => {
                let s = String::from_utf8_lossy(m).into_owned();
                let mut n = vec![0xff, 0xfe];
                for u in s.encode_utf16() {
                    n.extend_from_slice(&u.to_le_bytes());
                }
                if rng.chance(3) {
                    n.pop();
                }
                *m = n;
            }
            2 => {
                let s = String::from_utf8_lossy(m).into_owned();
                let mut n = vec![0xfe, 0xff];
                for u in s.encode_utf16() {
                    n.extend_from_slice(&u.to_be_bytes());
                }
                *m = n;
            }
            _ => {
                let at = rng.below(len + 1);
                m.splice(at..at, b"\xef\xbb\xbf".iter().copied())
                    .for_each(drop);
            }
        },
        // insert a token
        12 | 13 => {
            let t = TOKENS[rng.below(TOKENS.len())].as_bytes();
            let at = rng.below(len + 1);
            m.splice(at..at, t.iter().copied()).for_each(drop);
        }
        // delete a range
        14 if len > 0 => {
            let a = rng.below(len);
            let e = (a + 1 + rng.below(64)).min(len);
            m.drain(a..e);
        }
        // duplicate a range
        15 if len > 0 => {
            let a = rng.below(len);
            let e = (a + 1 + rng.below(256)).min(len);
            let chunk = m[a..e].to_vec();
            let at = rng.below(m.len() + 1);
            m.splice(at..at, chunk).for_each(drop);
        }
        // base64-wrap the whole input (subscription style)
        16 => {
            let url = rng.chance(2);
            *m = b64(m, url).into_bytes();
        }
        // base64-encode one line in place (as in vmess:// / ss:// bodies)
        17 => {
            let spans = line_spans(m);
            if !spans.is_empty() {
                let (s, e) = spans[rng.below(spans.len())];
                let line = m[s..e].to_vec();
                let body = match line.windows(3).position(|w| w == b"://") {
                    Some(p) if rng.chance(2) => {
                        let mut v = line[..p + 3].to_vec();
                        v.extend_from_slice(b64(&line[p + 3..], rng.chance(2)).as_bytes());
                        v
                    }
                    _ => b64(&line, rng.chance(2)).into_bytes(),
                };
                let mut n = m[..s].to_vec();
                n.extend_from_slice(&body);
                n.push(b'\n');
                n.extend_from_slice(&m[e..]);
                *m = n;
            }
        }
        // percent-encode a chunk
        18 if len > 0 => {
            let a = rng.below(len);
            let e = (a + 1 + rng.below(32)).min(len);
            let mut enc = Vec::new();
            for &c in &m[a..e] {
                enc.extend_from_slice(format!("%{c:02X}").as_bytes());
            }
            m.splice(a..e, enc).for_each(drop);
        }
        // replace the whole thing with another seed
        _ => {
            *m = corpus[rng.below(corpus.len())].clone();
        }
    }
}

/// Produces one fuzz input.
pub fn generate(rng: &mut Rng, corpus: &[Vec<u8>]) -> Vec<u8> {
    let mut m = corpus[rng.below(corpus.len())].clone();
    let n = 1 + {
        let big = rng.chance(4);
        rng.below(if big { 16 } else { 4 })
    };
    for _ in 0..n {
        mutate_once(rng, &mut m, corpus);
        if m.len() > 400_000 {
            m.truncate(400_000);
        }
    }
    m
}

/// A problem found by the fuzzer.
#[derive(Debug, Clone)]
pub struct Finding {
    pub kind: &'static str,
    pub target: String,
    pub detail: String,
    pub input: Vec<u8>,
}

static PANIC_INFO: Mutex<Option<String>> = Mutex::new(None);

/// Installs a quiet panic hook that records the panic location and message.
pub fn install_hook() {
    panic::set_hook(Box::new(|info| {
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_default();
        let loc = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        *PANIC_INFO.lock().unwrap_or_else(|e| e.into_inner()) = Some(format!("{loc}: {msg}"));
    }));
}

pub struct Limits {
    pub slow: Duration,
}

/// Converts one input for every target and returns every finding.
pub fn check(input: &[u8], ids: &[&'static str], limits: &Limits) -> Vec<Finding> {
    let opts = ConvertOptions::default();
    let mut out = Vec::new();
    let as_str = std::str::from_utf8(input).ok();
    for id in ids {
        let started = Instant::now();
        let r = panic::catch_unwind(AssertUnwindSafe(|| match as_str {
            Some(s) => convert(s, id, &opts),
            None => convert_bytes(input, id, &opts),
        }));
        let took = started.elapsed();
        match r {
            Err(_) => {
                let detail = PANIC_INFO
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .unwrap_or_default();
                out.push(Finding {
                    kind: "panic",
                    target: id.to_string(),
                    detail,
                    input: input.to_vec(),
                });
            }
            Ok(r) => {
                if let Ok(c) = r {
                    if c.output.len() > 50 * input.len() + 1_000_000 {
                        out.push(Finding {
                            kind: "blowup",
                            target: id.to_string(),
                            detail: format!(
                                "{} bytes in, {} bytes out",
                                input.len(),
                                c.output.len()
                            ),
                            input: input.to_vec(),
                        });
                    }
                }
            }
        }
        if took > limits.slow {
            out.push(Finding {
                kind: "slow",
                target: id.to_string(),
                detail: format!("{took:?} for {} bytes", input.len()),
                input: input.to_vec(),
            });
        }
    }
    out
}

/// Shrinks an input while `still_fails` keeps returning true.
pub fn minimise(input: &[u8], still_fails: &dyn Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut cur = input.to_vec();
    // line-level, then byte-level chunk removal
    let mut chunk = cur.len() / 2;
    while chunk >= 1 {
        let mut i = 0;
        let mut progressed = false;
        while i < cur.len() {
            let e = (i + chunk).min(cur.len());
            let mut cand = cur[..i].to_vec();
            cand.extend_from_slice(&cur[e..]);
            if still_fails(&cand) {
                cur = cand;
                progressed = true;
            } else {
                i += chunk;
            }
        }
        if !progressed {
            chunk /= 2;
        }
    }
    cur
}

/// Target ids, in `targets()` order.
pub fn target_ids() -> Vec<&'static str> {
    targets().iter().map(|t| t.id()).collect()
}

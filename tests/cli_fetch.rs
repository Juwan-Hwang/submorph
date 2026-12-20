//! The CLI fetching subscription URLs from a local test server.
#![cfg(feature = "cli")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const LINKS: &str = "trojan://pw@hk.example.com:443?sni=hk.example.com#HK\n";
const YAML: &str = "proxies:\n  - {name: JP, type: trojan, server: jp.example.com, port: 443, password: pw}\nproxy-groups:\n  - {name: Sel, type: select, proxies: [JP]}\nrules:\n  - MATCH,Sel\n";

/// Serves: /links, /yaml, /ua (body depends on User-Agent), /slow, /big,
/// /redirect → /links, /gone (404). Records every User-Agent seen.
fn server() -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = Arc::clone(&seen);
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = Arc::clone(&seen2);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let ua = head
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("user-agent: ")
                            .or_else(|| l.strip_prefix("User-Agent: "))
                    })
                    .unwrap_or("")
                    .to_string();
                seen.lock().unwrap().push(ua.clone());
                let path = path.split('?').next().unwrap_or("").to_string();
                let (status, extra, body): (u16, &str, Vec<u8>) = match path.as_str() {
                    "/links" => (200, "", LINKS.into()),
                    "/yaml" => (200, "", YAML.into()),
                    "/ua" if ua.contains("clash") => (200, "", YAML.into()),
                    "/ua" => (200, "", LINKS.into()),
                    "/slow" => {
                        std::thread::sleep(Duration::from_secs(3));
                        (200, "", LINKS.into())
                    }
                    "/big" => (200, "", vec![b'a'; 64 * 1024]),
                    "/redirect" => (302, "Location: /links\r\n", Vec::new()),
                    _ => (404, "", b"no".to_vec()),
                };
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&body);
            });
        }
    });
    (format!("http://{addr}"), seen)
}

fn run(args: &[&str]) -> (bool, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_submorph"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn converts_a_url_like_a_file() {
    let (base, _) = server();
    let (ok, out, err) = run(&["-t", "uri", &format!("{base}/links")]);
    assert!(ok, "{err}");
    assert!(out.contains("hk.example.com"));
    let lib = submorph::convert(LINKS, "mihomo", &submorph::ConvertOptions::default()).unwrap();
    let (_, out, _) = run(&[
        "-t",
        "mihomo",
        "--diagnostics",
        "none",
        &format!("{base}/links"),
    ]);
    assert_eq!(out, lib.output);
}

#[test]
fn follows_redirects() {
    let (base, _) = server();
    let (ok, out, err) = run(&["-t", "uri", &format!("{base}/redirect")]);
    assert!(ok, "{err}");
    assert!(out.contains("hk.example.com"));
}

#[test]
fn several_inputs_are_merged_first_keeps_its_groups() {
    let (base, _) = server();
    let (ok, out, err) = run(&[
        "-t",
        "mihomo",
        &format!("{base}/yaml"),
        &format!("{base}/links"),
    ]);
    assert!(ok, "{err}");
    assert!(out.contains("jp.example.com") && out.contains("hk.example.com"));
    // the HK node joined the select-everything group of the first source
    assert!(
        out.contains("Sel") && err.contains("added 1 node(s)"),
        "{err}"
    );
}

#[test]
fn files_and_urls_mix() {
    let (base, _) = server();
    let dir = std::env::temp_dir().join(format!("submorph-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("a.yaml");
    std::fs::write(&f, YAML).unwrap();
    let (ok, out, err) = run(&["-t", "uri", f.to_str().unwrap(), &format!("{base}/links")]);
    assert!(ok, "{err}");
    assert_eq!(
        out.lines().filter(|l| l.starts_with("trojan://")).count(),
        2
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn user_agent_is_configurable_and_defaults_to_clash_meta() {
    let (base, seen) = server();
    let (_, out, _) = run(&["-t", "uri", &format!("{base}/ua")]);
    assert!(
        out.contains("jp.example.com"),
        "default UA should get the YAML"
    );
    let (_, out, _) = run(&[
        "-t",
        "uri",
        "--user-agent",
        "v2rayN/7",
        &format!("{base}/ua"),
    ]);
    assert!(out.contains("hk.example.com"));
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter().any(|u| u.starts_with("clash.meta submorph/")),
        "{seen:?}"
    );
    assert!(seen.iter().any(|u| u == "v2rayN/7"), "{seen:?}");
}

#[test]
fn timeout_size_cap_and_http_errors_fail_cleanly() {
    let (base, _) = server();
    let (ok, _, err) = run(&["-t", "uri", "--timeout", "0.5", &format!("{base}/slow")]);
    assert!(!ok);
    assert!(err.contains("network error"), "{err}");
    let (ok, _, err) = run(&["-t", "uri", "--max-size", "16K", &format!("{base}/big")]);
    assert!(!ok);
    assert!(err.contains("limit"), "{err}");
    let (ok, _, err) = run(&["-t", "uri", &format!("{base}/gone?token=SECRET")]);
    assert!(!ok);
    assert!(err.contains("404"), "{err}");
    assert!(
        !err.contains("SECRET"),
        "the query must not be printed: {err}"
    );
    let (ok, _, err) = run(&["-t", "uri", "--max-size", "lots", "x"]);
    assert!(!ok && err.contains("invalid size"));
}

#[test]
fn serve_without_the_feature_explains_how_to_get_it() {
    let (ok, out, err) = run(&["serve", "--help"]);
    if cfg!(feature = "server") {
        assert!(ok && out.contains("submorph serve"), "{err}");
    } else {
        assert!(!ok && err.contains("--features server"), "{err}");
    }
}

#[test]
fn proxy_providers_are_downloaded_for_targets_that_cannot_read_them() {
    let (base, seen) = server();
    let dir = std::env::temp_dir().join(format!("submorph-cli-prov-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("prov.yaml");
    let f = f.to_str().unwrap();
    std::fs::write(
        f,
        format!(
            "proxy-providers:\n  p: {{type: http, url: '{base}/links', filter: HK}}\n  gone: {{type: http, url: '{base}/gone'}}\nproxy-groups:\n  - {{name: G, type: select, use: [p, gone]}}\nrules:\n  - MATCH,G\n"
        ),
    )
    .unwrap();

    let (ok, out, err) = run(&["-t", "sing-box", f]);
    assert!(ok, "{err}");
    assert!(out.contains("hk.example.com"), "{out}");
    assert!(err.contains("written into the config"), "{err}");
    assert!(
        err.contains(
            "proxy-provider \"gone\" `url`: could not be downloaded (the server answered HTTP 404)"
        ),
        "{err}"
    );

    // off: nothing is downloaded, and the group left with only DIRECT says so
    let before = seen.lock().unwrap().len();
    let (ok, out, err) = run(&["-t", "sing-box", "--no-fetch-providers", f]);
    assert!(ok, "{err}");
    assert!(!out.contains("hk.example.com"));
    assert!(err.contains("only DIRECT"), "{err}");
    // mihomo reads providers itself: nothing to download either
    let (ok, out, _) = run(&["-t", "mihomo", f]);
    assert!(ok && out.contains(&format!("{base}/links")));
    assert_eq!(seen.lock().unwrap().len(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

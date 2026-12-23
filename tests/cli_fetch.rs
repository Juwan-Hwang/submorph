//! The CLI fetching subscription URLs from a local test server.
#![cfg(feature = "cli")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const LINKS: &str = "trojan://pw@hk.example.com:443?sni=hk.example.com#HK\n";
const YAML: &str = "proxies:\n  - {name: JP, type: trojan, server: jp.example.com, port: 443, password: pw}\nproxy-groups:\n  - {name: Sel, type: select, proxies: [JP]}\nrules:\n  - MATCH,Sel\n";
/// One provider's answer to mihomo and to sing-box: the same node, with an
/// SNI that differs and settings each format fills in its own way.
const AS_MIHOMO: &str = "proxies:\n  - {name: SG, type: trojan, server: sg.example.com, port: 443, password: pw, sni: sg.example.com, udp: true}\nproxy-groups:\n  - {name: Sel, type: select, proxies: [SG]}\nrules:\n  - MATCH,Sel\n";
const AS_SING_BOX: &str = r#"{"outbounds":[{"type":"trojan","tag":"SG","server":"sg.example.com","server_port":443,"password":"pw","tls":{"enabled":true,"server_name":"cdn.example.com","alpn":["h2"]}}]}"#;

/// Serves: /links, /yaml, /ua and /format (body depends on User-Agent),
/// /limited (429 to the sing-box apps, else as /format), /slow, /big,
/// /redirect → /links, /gone (404), /auth (/links to `X-Token: t` only).
/// Records every User-Agent seen.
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
                    "/format" if ua.starts_with("SFA ") => (200, "", AS_SING_BOX.into()),
                    "/format" => (200, "", AS_MIHOMO.into()),
                    "/limited" if ua.starts_with("SFA ") => {
                        (429, "Retry-After: 60\r\n", Vec::new())
                    }
                    "/limited" => (200, "", AS_MIHOMO.into()),
                    "/slow" => {
                        std::thread::sleep(Duration::from_secs(3));
                        (200, "", LINKS.into())
                    }
                    "/big" => (200, "", vec![b'a'; 64 * 1024]),
                    "/redirect" => (302, "Location: /links\r\n", Vec::new()),
                    "/auth" if head.to_ascii_lowercase().contains("\r\nx-token: t\r\n") => {
                        (200, "", LINKS.into())
                    }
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
fn user_agent_is_configurable_and_defaults_to_mihomos() {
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
    assert!(seen.iter().any(|u| u == "clash.meta/v1.19.35"), "{seen:?}");
    assert!(seen.iter().any(|u| u == "v2rayN/7"), "{seen:?}");
}

#[test]
fn one_url_fetched_as_several_clients_gives_each_target_its_own_form() {
    let (base, seen) = server();
    let url = format!("{base}/format");
    let as_both =
        |target: &str| run(&["-t", target, "--client", "mihomo", "--client", "sfa", &url]);
    let (ok, out, err) = as_both("sing-box");
    assert!(ok, "{err}");
    // one node, in the form the sing-box answer gave it
    assert_eq!(out.matches("\"type\": \"trojan\"").count(), 1, "{out}");
    assert!(
        out.contains("\"server_name\": \"cdn.example.com\""),
        "{out}"
    );
    assert!(err.contains("kept as its sing-box variant"), "{err}");
    assert!(err.contains("wrote its sing-box form"), "{err}");
    let (ok, out, err) = as_both("mihomo");
    assert!(ok, "{err}");
    assert!(out.contains("sni: sg.example.com"), "{out}");
    assert!(out.contains("x-variants"), "{out}");
    // the setting only the sing-box answer had is filled in
    assert!(out.contains("alpn: [h2]"), "{out}");
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter()
            .any(|u| u == "SFA (sing-box 1.14.10; language en_US)"),
        "{seen:?}"
    );
    drop(seen);
    // a provider that answers every client alike adds nothing
    let (ok, _, err) = run(&[
        "-t",
        "uri",
        "--user-agent",
        "a",
        "--user-agent",
        "b",
        &format!("{base}/links"),
    ]);
    assert!(ok, "{err}");
    assert!(!err.contains("source #2"), "{err}");
    let (ok, _, err) = run(&["-t", "uri", "--client", "nope", &url]);
    assert!(!ok && err.contains("unknown client"), "{err}");
    let (ok, out, _) = run(&["--list-clients"]);
    assert!(ok && out.contains("sing-box-for-android"), "{out}");
}

#[test]
fn a_later_client_refused_is_a_warning_and_the_first_one_an_error() {
    let (base, seen) = server();
    let url = format!("{base}/limited?token=SECRET");
    let alone = run(&["-t", "sing-box", "--client", "mihomo", &url]);
    assert!(alone.0, "{}", alone.2);
    seen.lock().unwrap().clear();
    let (ok, out, err) = run(&[
        "-t", "sing-box", "--client", "mihomo", "--client", "sfa", &url,
    ]);
    assert!(ok, "{err}");
    assert_eq!(out, alone.1);
    let warning = err
        .lines()
        .find(|l| l.contains("HTTP 429"))
        .unwrap_or_else(|| panic!("{err}"));
    assert!(
        warning.starts_with(&format!("warning[unsupported] {base}/limited?… (as \"SFA "))
            && warning.ends_with("this client's answer is left out"),
        "{warning}"
    );
    assert!(
        !err.contains("SECRET"),
        "the query must not be printed: {err}"
    );
    // asked one after another, the first client first
    assert_eq!(
        *seen.lock().unwrap(),
        [
            "clash.meta/v1.19.35",
            "SFA (sing-box 1.14.10; language en_US)"
        ]
    );
    // in the JSON diagnostics too, and not an error for --strict
    let (ok, _, err) = run(&[
        "-t",
        "sing-box",
        "--client",
        "mihomo",
        "--client",
        "sfa",
        "--diagnostics",
        "json",
        "--strict",
        &url,
    ]);
    assert!(ok, "{err}");
    let list: serde_json::Value = serde_json::from_str(err.trim()).unwrap();
    assert_eq!(list[0]["severity"], "warning");
    assert!(
        list[0]["message"].as_str().unwrap().contains("HTTP 429"),
        "{list}"
    );
    // the first client refused: no subscription
    let (ok, out, err) = run(&[
        "-t", "sing-box", "--client", "sfa", "--client", "mihomo", &url,
    ]);
    assert!(!ok && out.is_empty());
    assert!(err.contains("HTTP 429") && !err.contains("SECRET"), "{err}");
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

#[test]
fn proxy_providers_are_fetched_with_their_header_and_read_from_files() {
    let (base, seen) = server();
    let dir = std::env::temp_dir().join(format!("submorph-cli-hdr-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("providers")).unwrap();
    std::fs::write(
        dir.join("providers/jp.txt"),
        "trojan://pw@jp.example.com:443#JP\n",
    )
    .unwrap();
    let f = dir.join("config.yaml");
    std::fs::write(
        &f,
        format!(
            "proxy-providers:\n  auth:\n    type: http\n    url: '{base}/auth'\n    header:\n      X-Token: [t]\n      User-Agent: [provider-ua/1]\n  local: {{type: file, path: ./providers/jp.txt}}\n  away: {{type: file, path: ../jp.txt}}\nproxy-groups:\n  - {{name: G, type: select, use: [auth, local, away]}}\nrules:\n  - MATCH,G\n"
        ),
    )
    .unwrap();
    let f = f.to_str().unwrap();
    let (ok, out, err) = run(&["-t", "sing-box", f]);
    assert!(ok, "{err}");
    // the header reached the provider, and its User-Agent replaced mihomo's
    assert!(out.contains("hk.example.com"), "{out}\n{err}");
    assert!(seen.lock().unwrap().iter().any(|ua| ua == "provider-ua/1"));
    // a relative path is read from the config's directory; one outside it is refused, as mihomo does
    assert!(out.contains("jp.example.com"), "{out}\n{err}");
    assert!(
        err.contains("proxy-provider \"away\" `path`: could not be read (\"../jp.txt\" is outside"),
        "{err}"
    );

    // --home-dir takes the place of the config's directory
    let (_, out, err) = run(&[
        "-t",
        "sing-box",
        "--home-dir",
        dir.join("providers").to_str().unwrap(),
        f,
    ]);
    assert!(!out.contains("jp.example.com"), "{out}");
    assert!(
        err.contains("proxy-provider \"local\" `path`: could not be read"),
        "{err}"
    );

    // from stdin there is no directory to read from, unless one is given
    let stdin = |extra: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_submorph"));
        c.args(["-t", "sing-box"]).args(extra);
        c.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = c.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&std::fs::read(f).unwrap())
            .unwrap();
        let o = child.wait_with_output().unwrap();
        (
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    let (out, err) = stdin(&[]);
    assert!(!out.contains("jp.example.com"));
    assert!(
        err.contains("only the submorph CLI reads `file` providers"),
        "{err}"
    );
    let (out, err) = stdin(&["--home-dir", dir.to_str().unwrap()]);
    assert!(out.contains("jp.example.com"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

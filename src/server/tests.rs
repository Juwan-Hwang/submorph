use super::*;
use std::io::Write;
use std::net::TcpListener;

/// path, status, extra headers, body
type Route = (&'static str, u16, Vec<(&'static str, String)>, Vec<u8>);

/// A tiny upstream HTTP server on 127.0.0.1: path → (status, headers, body).
pub(crate) fn upstream(routes: Vec<Route>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
            let r = routes.iter().find(|(p, ..)| *p == path);
            let (status, hdrs, body) = match r {
                Some((_, st, h, b)) => (*st, h.clone(), b.clone()),
                None => (404, vec![], b"nope".to_vec()),
            };
            let mut out = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in hdrs {
                out.push_str(&format!("{k}: {v}\r\n"));
            }
            out.push_str("\r\n");
            let _ = s.write_all(out.as_bytes());
            let _ = s.write_all(&body);
        }
    });
    format!("http://{addr}")
}

const LINKS: &str = "trojan://pw@hk.example.com:443?sni=hk.example.com#HK\nss://YWVzLTEyOC1nY206cGFzcw@jp.example.com:8388#JP\n";

fn state(f: impl FnOnce(&mut Settings)) -> State {
    let mut s = Settings {
        quiet: true,
        ..Settings::default()
    };
    f(&mut s);
    State::new(s).unwrap()
}

fn get(st: &State, path_query: &str) -> Resp {
    req(st, "GET", path_query, vec![], vec![])
}

fn req(
    st: &State,
    method: &str,
    path_query: &str,
    headers: Vec<(&str, &str)>,
    body: Vec<u8>,
) -> Resp {
    let (path, query) = path_query.split_once('?').unwrap_or((path_query, ""));
    handle(
        st,
        &Req {
            method: method.into(),
            path: path.into(),
            query: query.into(),
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
            body,
            ip: "203.0.113.9".parse().unwrap(),
        },
    )
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn body(r: &Resp) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

#[test]
fn health_is_public_and_describes_the_server() {
    let st = state(|s| s.token = Some("t0ken".into()));
    let r = get(&st, "/api/health");
    assert_eq!(r.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["name"], "submorph");
    assert_eq!(v["auth"], true);
    assert_eq!(v["shortLinks"], false);
    // the clients `client=` takes, for the web app's choice
    assert_eq!(
        v["clients"][0],
        json!({"id": "mihomo", "name": "mihomo (Clash.Meta)"})
    );
    assert_eq!(
        v["clients"].as_array().unwrap().len(),
        crate::user_agents::CLIENTS.len()
    );
    assert_eq!(r.get_header("Access-Control-Allow-Origin"), Some("*"));
}

#[test]
fn ssrf_guard_blocks_loopback_private_and_metadata_targets() {
    let up = upstream(vec![("/sub", 200, vec![], LINKS.as_bytes().to_vec())]);
    let st = state(|_| {});
    for u in [
        format!("{up}/sub"),
        "http://localhost:1/x".into(),
        "http://169.254.169.254/latest/meta-data/".into(),
        "http://[::1]:80/".into(),
        "http://10.0.0.1/".into(),
        "http://0x7f000001/".into(),
    ] {
        let r = get(&st, &format!("/sub?target=mihomo&url={}", enc(&u)));
        assert_eq!(r.status, 403, "{u}: {}", body(&r));
        assert!(
            body(&r).contains("private or reserved"),
            "{u}: {}",
            body(&r)
        );
    }
    for u in [
        "file:///etc/passwd",
        "gopher://example.com/",
        "ftp://example.com/x",
    ] {
        let r = get(&st, &format!("/sub?target=mihomo&url={}", enc(u)));
        assert_eq!(r.status, 400, "{u}");
    }
}

#[test]
fn redirects_to_private_addresses_are_blocked_even_when_allowed_hosts_redirect() {
    // The first hop is private too here (the test has no public host), so
    // check the hop logic directly: a redirect target is re-checked.
    let up = upstream(vec![
        (
            "/r",
            302,
            vec![("Location", "file:///etc/passwd".into())],
            vec![],
        ),
        ("/loop", 302, vec![("Location", "/loop".into())], vec![]),
    ]);
    let fo = FetchOptions {
        block_private: false,
        max_redirects: 3,
        ..FetchOptions::default()
    };
    assert!(matches!(
        fetch::fetch(&format!("{up}/r"), &fo),
        Err(FetchError::BadUrl(_))
    ));
    assert_eq!(
        fetch::fetch(&format!("{up}/loop"), &fo).unwrap_err(),
        FetchError::TooManyRedirects
    );
}

#[test]
fn sub_fetches_converts_and_passes_headers_through() {
    let up = upstream(vec![
        (
            "/a",
            200,
            vec![
                (
                    "subscription-userinfo",
                    "upload=1; download=2; total=100; expire=2000".into(),
                ),
                (
                    "Content-Disposition",
                    "attachment; filename*=UTF-8''%E6%9C%BA%E5%9C%BA.yaml".into(),
                ),
                ("profile-update-interval", "12".into()),
            ],
            LINKS.as_bytes().to_vec(),
        ),
        (
            "/b",
            200,
            vec![(
                "subscription-userinfo",
                "upload=10; download=20; total=50; expire=1000".into(),
            )],
            b"trojan://pw@us.example.com:443?sni=us.example.com#US\n".to_vec(),
        ),
    ]);
    let st = state(|s| s.fetch.block_private = false);
    let r = get(
        &st,
        &format!("/sub?target=mihomo&url={}", enc(&format!("{up}/a"))),
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).contains("hk.example.com"));
    assert_eq!(
        r.get_header("Content-Type"),
        Some("text/yaml; charset=utf-8")
    );
    assert_eq!(
        r.get_header("subscription-userinfo"),
        Some("upload=1; download=2; total=100; expire=2000")
    );
    assert_eq!(r.get_header("profile-update-interval"), Some("12"));
    assert_eq!(r.get_header("X-Submorph-Nodes"), Some("2"));
    assert!(
        r.get_header("Access-Control-Expose-Headers")
            .unwrap()
            .contains("X-Submorph-Nodes")
    );
    let cd = r.get_header("Content-Disposition").unwrap();
    assert!(
        cd.contains("filename*=UTF-8''%E6%9C%BA%E5%9C%BA.yaml"),
        "{cd}"
    );
    assert_eq!(r.get_header("Cache-Control"), Some("no-store"));
    // two sources: nodes merged, traffic summed, earliest expiry
    let r = get(
        &st,
        &format!(
            "/sub?target=sing-box&url={}&url={}&filename=mine",
            enc(&format!("{up}/a")),
            enc(&format!("{up}/b"))
        ),
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    let out = body(&r);
    assert!(out.contains("us.example.com") && out.contains("hk.example.com"));
    assert_eq!(
        r.get_header("subscription-userinfo"),
        Some("upload=11; download=22; total=150; expire=1000")
    );
    assert!(
        r.get_header("Content-Disposition")
            .unwrap()
            .contains("mine.json")
    );
    // upstream error and limits
    let r = get(
        &st,
        &format!("/sub?target=mihomo&url={}", enc(&format!("{up}/missing"))),
    );
    assert_eq!(r.status, 502);
    assert!(body(&r).contains("404"));
    assert_eq!(get(&st, "/sub?target=mihomo").status, 400);
    assert_eq!(
        get(
            &st,
            &format!("/sub?target=nope&url={}", enc(&format!("{up}/a")))
        )
        .status,
        400
    );
    let many: String = (0..9)
        .map(|_| format!("&url={}", enc(&format!("{up}/a"))))
        .collect();
    assert_eq!(get(&st, &format!("/sub?target=uri{many}")).status, 400);
}

/// An upstream that answers `/s` by User-Agent: sing-box JSON to the
/// sing-box apps, mihomo YAML to everyone else, each with the same account.
fn upstream_by_agent() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            let ua = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(": ")?;
                    k.eq_ignore_ascii_case("user-agent").then_some(v)
                })
                .unwrap_or("");
            let body = if ua.contains("(sing-box ") {
                r#"{"outbounds":[{"type":"trojan","tag":"SG","server":"sg.example.com","server_port":443,"password":"pw","tls":{"enabled":true,"server_name":"cdn.example.com"}}]}"#
            } else {
                "proxies:\n  - {name: SG, type: trojan, server: sg.example.com, port: 443, password: pw, sni: sg.example.com}\n"
            };
            let out = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\nsubscription-userinfo: upload=1; download=2; total=100\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(out.as_bytes());
        }
    });
    format!("http://{addr}")
}

#[test]
fn sub_fetches_a_url_as_several_clients_and_merges_the_answers() {
    let up = upstream_by_agent();
    let st = state(|s| s.fetch.block_private = false);
    let url = enc(&format!("{up}/s"));
    let r = get(
        &st,
        &format!("/sub?target=sing-box&url={url}&client=mihomo&client=sfi"),
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    let out = body(&r);
    assert_eq!(out.matches("\"type\": \"trojan\"").count(), 1, "{out}");
    assert!(out.contains("cdn.example.com"), "{out}");
    assert_eq!(r.get_header("X-Submorph-Nodes"), Some("1"));
    // the same account, counted once
    assert_eq!(
        r.get_header("subscription-userinfo"),
        Some("upload=1; download=2; total=100")
    );
    let r = get(
        &st,
        &format!(
            "/sub?target=mihomo&url={url}&ua={}&client=sfa",
            enc("clash.meta/v1.19.36")
        ),
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).contains("x-variants"), "{}", body(&r));
    // one agent: as before
    let r = get(&st, &format!("/sub?target=sing-box&url={url}&client=sfa"));
    assert!(body(&r).contains("cdn.example.com"));
    let r = get(&st, &format!("/sub?target=sing-box&url={url}"));
    assert!(body(&r).contains("sg.example.com") && !body(&r).contains("cdn."));
    // unknown clients and too many fetches are refused
    let r = get(&st, &format!("/sub?target=mihomo&url={url}&client=nope"));
    assert_eq!(r.status, 400);
    assert!(body(&r).contains("unknown client"));
    let r = get(
        &st,
        &format!(
            "/sub?target=mihomo&url={url}&client=sfa&client=sfi&client=sfm&client=sft&client=v2rayn"
        ),
    );
    assert_eq!(r.status, 400);
    let urls: String = (0..3).map(|_| format!("&url={url}")).collect();
    let r = get(
        &st,
        &format!("/sub?target=mihomo{urls}&client=sfa&client=mihomo&client=v2rayn"),
    );
    assert_eq!(r.status, 400);
    assert!(body(&r).contains("URLs × user agents"), "{}", body(&r));
}

#[test]
fn api_fetch_returns_the_raw_body_with_the_same_guard() {
    let up = upstream(vec![(
        "/a",
        200,
        vec![(
            "subscription-userinfo",
            "upload=1; download=2; total=3".into(),
        )],
        LINKS.as_bytes().to_vec(),
    )]);
    let guarded = state(|_| {});
    assert_eq!(
        get(
            &guarded,
            &format!("/api/fetch?url={}", enc(&format!("{up}/a")))
        )
        .status,
        403
    );
    let st = state(|s| s.fetch.block_private = false);
    let r = get(&st, &format!("/api/fetch?url={}", enc(&format!("{up}/a"))));
    assert_eq!(r.status, 200);
    assert_eq!(body(&r), LINKS);
    assert_eq!(
        r.get_header("subscription-userinfo"),
        Some("upload=1; download=2; total=3")
    );
    assert_eq!(get(&st, "/api/fetch").status, 400);
    let tok = state(|s| s.token = Some("t".into()));
    assert_eq!(
        get(&tok, "/api/fetch?url=https%3A%2F%2Fexample.com").status,
        401
    );
}

#[test]
fn api_fetch_takes_clients_like_sub_and_merges_several_answers() {
    let up = upstream_by_agent();
    let st = state(|s| s.fetch.block_private = false);
    let url = enc(&format!("{up}/s"));
    // one client: its answer, unchanged
    let r = get(&st, &format!("/api/fetch?url={url}&client=sfa"));
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).starts_with("{\"outbounds\""), "{}", body(&r));
    let r = get(
        &st,
        &format!("/api/fetch?url={url}&ua={}", enc("SFA/1.0 (sing-box 1.14)")),
    );
    assert!(body(&r).contains("cdn.example.com"));
    // two clients answered differently: merged, every form of the node kept
    let r = get(
        &st,
        &format!("/api/fetch?url={url}&client=mihomo&client=sfi"),
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    let out = body(&r);
    assert!(
        out.contains("x-variants") && out.contains("cdn.example.com"),
        "{out}"
    );
    assert_eq!(out.matches("server: sg.example.com").count(), 1, "{out}");
    assert_eq!(
        r.get_header("subscription-userinfo"),
        Some("upload=1; download=2; total=100")
    );
    // converted locally, it gives what /sub gives
    for target in ["sing-box", "mihomo"] {
        for defaults in [true, false] {
            let opts = ConvertOptions {
                add_defaults: defaults,
                ..ConvertOptions::default()
            };
            let local = crate::convert(&out, target, &opts).unwrap();
            let served = get(
                &st,
                &format!(
                    "/sub?target={target}&url={url}&client=mihomo&client=sfi&add_defaults={}",
                    u8::from(defaults)
                ),
            );
            assert_eq!(local.output, body(&served), "{target} {defaults}");
        }
    }
    // the provider gives every client the same answer: nothing to merge
    let links = upstream(vec![("/l", 200, vec![], LINKS.as_bytes().to_vec())]);
    let r = get(
        &st,
        &format!(
            "/api/fetch?url={}&client=sfa&client=v2rayn",
            enc(&format!("{links}/l"))
        ),
    );
    assert_eq!(body(&r), LINKS);
    // same limits as /sub
    let r = get(&st, &format!("/api/fetch?url={url}&client=nope"));
    assert_eq!(r.status, 400);
    assert!(body(&r).contains("unknown client"));
    let five = "&client=sfa&client=sfi&client=sfm&client=sft&client=v2rayn";
    assert_eq!(get(&st, &format!("/api/fetch?url={url}{five}")).status, 400);
    let urls: String = (0..3).map(|_| format!("&url={url}")).collect();
    let r = get(
        &st,
        &format!(
            "/api/fetch?{}&client=sfa&client=mihomo&client=v2rayn",
            &urls[1..]
        ),
    );
    assert_eq!(r.status, 400);
    assert!(body(&r).contains("URLs × user agents"), "{}", body(&r));
}

/// What [`upstream_limiting`] saw: each request's User-Agent in order, how
/// many are in flight, and whether two ever were together.
#[derive(Default)]
struct Seen {
    agents: Vec<String>,
    in_flight: usize,
    overlapped: bool,
}

/// An upstream that rate-limits one token: `/s` answers mihomo YAML, but
/// `429 Too Many Requests` to the sing-box apps. Records each request's
/// User-Agent in order, and whether two were ever in flight together.
fn upstream_limiting() -> (String, Arc<Mutex<Seen>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let shared = Arc::clone(&seen);
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let seen = Arc::clone(&shared);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let ua = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(": ")?;
                        k.eq_ignore_ascii_case("user-agent").then_some(v)
                    })
                    .unwrap_or("")
                    .to_string();
                {
                    let mut g = seen.lock().unwrap();
                    g.agents.push(ua.clone());
                    g.in_flight += 1;
                    g.overlapped |= g.in_flight > 1;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
                seen.lock().unwrap().in_flight -= 1;
                let out = if ua.contains("(sing-box ") {
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: close\r\nRetry-After: 60\r\n\r\nslow".to_string()
                } else {
                    let body = "proxies:\n  - {name: SG, type: trojan, server: sg.example.com, port: 443, password: pw, sni: sg.example.com}\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\nsubscription-userinfo: upload=1; download=2; total=100\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = s.write_all(out.as_bytes());
            });
        }
    });
    (format!("http://{addr}"), seen)
}

#[test]
fn a_later_client_refused_leaves_its_answer_out_with_a_warning() {
    let (up, seen) = upstream_limiting();
    let st = state(|s| s.fetch.block_private = false);
    let url = enc(&format!("{up}/s"));
    let mihomo = crate::user_agents::client("mihomo").unwrap().user_agent;
    let sfa = crate::user_agents::client("sfa").unwrap().user_agent;
    let alone = get(
        &st,
        &format!("/sub?target=sing-box&url={url}&client=mihomo"),
    );
    assert_eq!(alone.status, 200, "{}", body(&alone));
    assert_eq!(alone.get_header("X-Submorph-Fetch-Warnings"), None);
    seen.lock().unwrap().agents.clear();
    // the second client is refused: the first one's answer, with a warning
    let r = get(
        &st,
        &format!("/sub?target=sing-box&url={url}&client=mihomo&client=sfa"),
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    assert_eq!(body(&r), body(&alone));
    assert_eq!(
        r.get_header("subscription-userinfo"),
        Some("upload=1; download=2; total=100")
    );
    let count = |r: &Resp, s: &str| {
        let h = r.get_header("X-Submorph-Diagnostics").unwrap_or_default();
        h.split("; ")
            .find_map(|kv| kv.strip_prefix(s)?.strip_prefix('='))
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap()
    };
    assert_eq!(count(&r, "warning"), count(&alone, "warning") + 1);
    assert_eq!(count(&r, "error"), count(&alone, "error"));
    let w = r.get_header("X-Submorph-Fetch-Warnings").unwrap();
    assert!(
        w.contains("subscription (as %22SFA ")
            && w.contains("the server answered HTTP 429")
            && !w.contains(&up),
        "{w}"
    );
    // one after another, the first client first
    let g = seen.lock().unwrap();
    assert_eq!(g.agents, [mihomo, sfa]);
    assert!(!g.overlapped, "requests for one subscription overlapped");
    drop(g);
    // a warning is not a dropped item
    let strict = get(
        &st,
        &format!("/sub?target=sing-box&url={url}&client=mihomo&client=sfa&strict=1"),
    );
    assert_eq!(strict.status, alone.status, "{}", body(&strict));
    // /api/fetch: the first client's answer, unchanged, with the warning
    let r = get(
        &st,
        &format!("/api/fetch?url={url}&client=mihomo&client=sfa"),
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).starts_with("proxies:"), "{}", body(&r));
    assert_eq!(
        r.get_header("X-Submorph-Diagnostics"),
        Some("error=0; warning=1; info=0")
    );
    assert!(r.get_header("X-Submorph-Fetch-Warnings").is_some());
    // the first client refused: the subscription cannot be had
    for path in ["/sub?target=sing-box&", "/api/fetch?"] {
        let r = get(&st, &format!("{path}url={url}&client=sfa&client=mihomo"));
        assert_eq!(r.status, 502, "{}", body(&r));
        assert!(
            body(&r).starts_with("subscription (as \"SFA ") && body(&r).contains("HTTP 429"),
            "{}",
            body(&r)
        );
    }
}

#[test]
fn proxy_provider_headers_are_sent() {
    // answers /p only to the provider's own token and User-Agent
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            let ok = head.contains("\r\nx-token: a, b\r\n")
                && head.contains("\r\nuser-agent: custom/1\r\n")
                && head.contains(&format!("\r\nhost: {addr}\r\n"));
            let (status, body) = if ok { (200, LINKS) } else { (403, "no") };
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    });
    let config = format!(
        "proxy-providers:\n  p:\n    type: http\n    url: 'http://{addr}/p'\n    header:\n      X-Token: [a, b]\n      User-Agent: [custom/1]\n      Host: [evil.example.com]\nproxy-groups:\n  - {{name: G, type: select, use: [p]}}\nrules:\n  - MATCH,G\n"
    );
    let open = state(|s| s.fetch.block_private = false);
    let r = req(
        &open,
        "POST",
        "/convert?target=sing-box",
        vec![],
        config.into(),
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).contains("jp.example.com"), "{}", body(&r));
}

#[test]
fn file_providers_are_never_read_by_the_server() {
    let dir = std::env::temp_dir().join(format!("submorph-serve-file-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("p.txt"), LINKS).unwrap();
    let config = format!(
        "proxy-providers:\n  p: {{type: file, path: '{}'}}\nproxy-groups:\n  - {{name: G, type: select, use: [p]}}\nrules:\n  - MATCH,G\n",
        dir.join("p.txt").display()
    );
    let open = state(|s| s.fetch.block_private = false);
    let r = req(
        &open,
        "POST",
        "/convert?target=sing-box",
        vec![],
        config.into(),
    );
    assert_eq!(r.status, 200);
    assert!(!body(&r).contains("jp.example.com"));
    assert!(
        !r.get_header("X-Submorph-Diagnostics")
            .unwrap()
            .contains("warning=0")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn upstream_size_cap_is_enforced() {
    let up = upstream(vec![("/big", 200, vec![], vec![b'a'; 4096])]);
    let st = state(|s| {
        s.fetch.block_private = false;
        s.fetch.max_bytes = 1000;
    });
    let r = get(
        &st,
        &format!("/sub?target=mihomo&url={}", enc(&format!("{up}/big"))),
    );
    assert_eq!(r.status, 502);
    assert!(body(&r).contains("limit"), "{}", body(&r));
}

#[test]
fn strict_sub_fails_when_something_is_dropped() {
    let up = upstream(vec![(
        "/a",
        200,
        vec![],
        b"vless://11111111-2222-3333-4444-555555555555@v.example.com:443?security=tls#V\n".to_vec(),
    )]);
    let st = state(|s| s.fetch.block_private = false);
    let r = get(
        &st,
        &format!("/sub?target=clash&strict=1&url={}", enc(&format!("{up}/a"))),
    );
    assert_eq!(r.status, 422, "{}", body(&r));
}

#[test]
fn token_is_required_everywhere_but_health_and_short_links() {
    let st = state(|s| s.token = Some("s3cret".into()));
    assert_eq!(
        get(&st, "/sub?target=mihomo&url=https%3A%2F%2Fexample.com").status,
        401
    );
    assert_eq!(
        req(&st, "POST", "/convert?target=mihomo", vec![], LINKS.into()).status,
        401
    );
    assert_eq!(
        req(&st, "POST", "/api/convert", vec![], b"{}".to_vec()).status,
        401
    );
    assert_eq!(
        req(
            &st,
            "POST",
            "/convert?target=mihomo&token=wrong",
            vec![],
            LINKS.into()
        )
        .status,
        401
    );
    assert_eq!(
        req(
            &st,
            "POST",
            "/convert?target=mihomo&token=s3cret",
            vec![],
            LINKS.into()
        )
        .status,
        200
    );
    assert_eq!(
        req(
            &st,
            "POST",
            "/convert?target=mihomo",
            vec![("Authorization", "Bearer s3cret")],
            LINKS.into()
        )
        .status,
        200
    );
    assert_eq!(
        req(
            &st,
            "POST",
            "/convert?target=mihomo",
            vec![("X-Submorph-Token", "s3cret")],
            LINKS.into()
        )
        .status,
        200
    );
}

#[test]
fn sing_box_version_reaches_sub_and_convert() {
    const NAIVE: &[u8] = b"naive+https://u:p@n.example.com:443#N\n";
    let up = upstream(vec![("/a", 200, vec![], NAIVE.to_vec())]);
    let st = state(|s| s.fetch.block_private = false);
    let sub = |q: &str| {
        get(
            &st,
            &format!("/sub?target=sing-box&url={}{q}", enc(&format!("{up}/a"))),
        )
    };
    // 1.12 by default: no NaiveProxy outbound
    let r = sub("");
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(!body(&r).contains("\"naive\""));
    assert!(
        r.get_header("X-Submorph-Diagnostics")
            .unwrap()
            .starts_with("error=1")
    );
    let r = sub("&sing_box_version=1.13");
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).contains("\"naive\""));
    let r = sub("&sing_box_version=1.11");
    assert_eq!(r.status, 400);
    assert!(
        body(&r).starts_with("sing_box_version: sing-box 1.11 is not supported"),
        "{}",
        body(&r)
    );

    let convert = |q: &str| {
        req(
            &st,
            "POST",
            &format!("/convert?target=sing-box{q}"),
            vec![],
            NAIVE.into(),
        )
    };
    let r = convert("&sing_box_version=1.14.10");
    assert_eq!(r.status, 200);
    let opts = ConvertOptions {
        sing_box_version: crate::SingBoxVersion::V1_14,
        ..Default::default()
    };
    let lib = crate::convert_bytes(NAIVE, "sing-box", &opts).unwrap();
    assert_eq!(body(&r), lib.output);
    assert_eq!(convert("&sing_box_version=latest").status, 400);

    let j = serde_json::json!({"input": "naive+https://u:p@n.example.com:443#N", "target": "sing-box", "options": {"sing_box_version": "1.13"}});
    let r = req(&st, "POST", "/api/convert", vec![], j.to_string().into());
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["result"]["nodes"][0]["keptByTarget"], true, "{v}");
    let j = serde_json::json!({"input": "naive+https://u:p@n.example.com:443#N", "target": "sing-box", "options": {"sing_box_version": 1.13}});
    let r = req(&st, "POST", "/api/convert", vec![], j.to_string().into());
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["message"], "options.sing_box_version must be a string");
}

#[test]
fn mihomo_version_reaches_sub_and_convert() {
    const NAIVE: &[u8] = b"naive+https://u:p@n.example.com:443#N\n";
    let up = upstream(vec![("/a", 200, vec![], NAIVE.to_vec())]);
    let st = state(|s| s.fetch.block_private = false);
    let sub = |q: &str| {
        get(
            &st,
            &format!("/sub?target=mihomo&url={}{q}", enc(&format!("{up}/a"))),
        )
    };
    // 1.19.34 by default: no NaiveProxy proxy
    let r = sub("");
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(!body(&r).contains("type: naive"), "{}", body(&r));
    assert!(
        r.get_header("X-Submorph-Diagnostics")
            .unwrap()
            .starts_with("error=1")
    );
    let r = sub("&mihomo_version=1.19.36");
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).contains("type: naive"), "{}", body(&r));
    // 1.19.35 is the 1.19.34 line
    let r = sub("&mihomo_version=v1.19.35");
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(!body(&r).contains("type: naive"), "{}", body(&r));
    let r = sub("&mihomo_version=1.19.30");
    assert_eq!(r.status, 400);
    assert!(
        body(&r).starts_with("mihomo_version: mihomo 1.19.30 is not supported"),
        "{}",
        body(&r)
    );
    assert_eq!(sub("&mihomo_version=latest").status, 400);

    let convert = |q: &str| {
        req(
            &st,
            "POST",
            &format!("/convert?target=mihomo{q}"),
            vec![],
            NAIVE.into(),
        )
    };
    let r = convert("&mihomo_version=1.19.36");
    assert_eq!(r.status, 200);
    let opts = ConvertOptions {
        mihomo_version: crate::MihomoVersion::V1_19_36,
        ..Default::default()
    };
    let lib = crate::convert_bytes(NAIVE, "mihomo", &opts).unwrap();
    assert_eq!(body(&r), lib.output);
    assert!(lib.output.contains("type: naive"));
    let r = convert("&mihomo_version=2");
    assert_eq!(r.status, 400);
    assert!(body(&r).starts_with("mihomo_version: "), "{}", body(&r));

    let j = serde_json::json!({"input": "naive+https://u:p@n.example.com:443#N", "target": "mihomo", "options": {"mihomo_version": "1.19.36"}});
    let r = req(&st, "POST", "/api/convert", vec![], j.to_string().into());
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["result"]["nodes"][0]["keptByTarget"], true, "{v}");
    let j = serde_json::json!({"input": "naive+https://u:p@n.example.com:443#N", "target": "mihomo", "options": {"mihomo_version": 1.19}});
    let r = req(&st, "POST", "/api/convert", vec![], j.to_string().into());
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["message"], "options.mihomo_version must be a string");
}

/// A Clash config with a `REJECT` rule, so the xray target writes its
/// reject outbound.
const REJECTING: &[u8] = b"proxies:\n  - {name: T, type: trojan, server: t.example.com, port: 443, password: pw}\nrules:\n  - DOMAIN,ads.example.com,REJECT\n  - MATCH,T\n";

#[test]
fn xray_version_reaches_sub_and_convert() {
    let up = upstream(vec![("/a", 200, vec![], REJECTING.to_vec())]);
    let st = state(|s| s.fetch.block_private = false);
    let sub = |q: &str| {
        get(
            &st,
            &format!("/sub?target=xray&url={}{q}", enc(&format!("{up}/a"))),
        )
    };
    // 26.11.9 by default: blackhole
    let r = sub("");
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).contains("\"blackhole\""), "{}", body(&r));
    assert!(!body(&r).contains("\"firewall\""), "{}", body(&r));
    let r = sub("&xray_version=26.12.22");
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(!body(&r).contains("\"blackhole\""), "{}", body(&r));
    assert!(body(&r).contains("\"firewall\""), "{}", body(&r));
    let r = sub("&xray_version=26.1.1");
    assert_eq!(r.status, 400);
    assert!(
        body(&r).starts_with("xray_version: Xray 26.1.1 is not supported"),
        "{}",
        body(&r)
    );
    assert_eq!(sub("&xray_version=latest").status, 400);

    let convert = |q: &str| {
        req(
            &st,
            "POST",
            &format!("/convert?target=xray{q}"),
            vec![],
            REJECTING.into(),
        )
    };
    let r = convert("&xray_version=v26.12.22");
    assert_eq!(r.status, 200);
    let opts = ConvertOptions {
        xray_version: crate::XrayVersion::V26_12_22,
        ..Default::default()
    };
    let lib = crate::convert_bytes(REJECTING, "xray", &opts).unwrap();
    assert_eq!(body(&r), lib.output);
    assert!(lib.output.contains("\"firewall\""));
    let r = convert("&xray_version=x");
    assert_eq!(r.status, 400);
    assert!(body(&r).starts_with("xray_version: "), "{}", body(&r));

    let input = String::from_utf8(REJECTING.to_vec()).unwrap();
    let j = serde_json::json!({"input": input, "target": "xray", "options": {"xray_version": "26.12.22"}});
    let r = req(&st, "POST", "/api/convert", vec![], j.to_string().into());
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert!(v.to_string().contains("firewall"), "{v}");
    let j = serde_json::json!({"input": input, "target": "xray", "options": {"xray_version": 26}});
    let r = req(&st, "POST", "/api/convert", vec![], j.to_string().into());
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["message"], "options.xray_version must be a string");
}

#[test]
fn convert_endpoints_match_the_library() {
    let st = state(|_| {});
    let r = req(
        &st,
        "POST",
        "/convert?target=sing-box",
        vec![],
        LINKS.into(),
    );
    assert_eq!(r.status, 200);
    let lib = crate::convert(LINKS, "sing-box", &ConvertOptions::default()).unwrap();
    assert_eq!(body(&r), lib.output);
    assert!(
        r.get_header("X-Submorph-Diagnostics")
            .unwrap()
            .starts_with("error=0")
    );
    assert_eq!(
        req(
            &st,
            "POST",
            "/convert?target=sing-box",
            vec![],
            b"<html>".to_vec()
        )
        .status,
        422
    );
    let j =
        serde_json::json!({"input": LINKS, "target": "surge", "options": {"add_defaults": false}});
    let r = req(&st, "POST", "/api/convert", vec![], j.to_string().into());
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["ok"], true);
    let opts = ConvertOptions {
        add_defaults: false,
        ..Default::default()
    };
    assert_eq!(
        v["result"]["output"],
        crate::convert(LINKS, "surge", &opts).unwrap().output
    );
    let m = req(
        &st,
        "POST",
        "/api/matrix",
        vec![],
        serde_json::json!({"input": LINKS}).to_string().into(),
    );
    let v: serde_json::Value = serde_json::from_slice(&m.body).unwrap();
    assert_eq!(
        v["result"]["targets"].as_array().unwrap().len(),
        crate::api::UI_ORDER.len()
    );
    assert_eq!(
        req(&st, "POST", "/api/convert", vec![], b"not json".to_vec()).status,
        400
    );
    assert_eq!(get(&st, "/convert").status, 405);
}

#[test]
fn proxy_providers_are_downloaded_through_the_guard() {
    let prov = upstream(vec![("/p", 200, vec![], LINKS.as_bytes().to_vec())]);
    let config = format!(
        "proxy-providers:\n  p: {{type: http, url: '{prov}/p'}}\nproxy-groups:\n  - {{name: G, type: select, use: [p]}}\nrules:\n  - MATCH,G\n"
    );
    let up = upstream(vec![("/c", 200, vec![], config.clone().into_bytes())]);
    let open = state(|s| s.fetch.block_private = false);
    let sub = |st: &State, extra: &str| {
        get(
            st,
            &format!(
                "/sub?target=sing-box&url={}{extra}",
                enc(&format!("{up}/c"))
            ),
        )
    };
    let r = sub(&open, "");
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).contains("jp.example.com"));
    let r = sub(&open, "&fetch_providers=0");
    assert!(!body(&r).contains("jp.example.com"));
    assert!(
        !r.get_header("X-Submorph-Diagnostics")
            .unwrap()
            .contains("warning=0")
    );
    // POST /convert downloads them too, and the private-address guard
    // applies to provider URLs like to subscriptions
    let r = req(
        &open,
        "POST",
        "/convert?target=surge",
        vec![],
        config.clone().into(),
    );
    assert!(body(&r).contains("jp.example.com"), "{}", body(&r));
    let guarded = state(|_| {});
    let r = req(
        &guarded,
        "POST",
        "/convert?target=surge",
        vec![],
        config.into(),
    );
    assert_eq!(r.status, 200);
    assert!(!body(&r).contains("jp.example.com"));
}

#[test]
fn short_links_round_trip_without_the_token_and_hide_the_query() {
    let up = upstream(vec![("/a", 200, vec![], LINKS.as_bytes().to_vec())]);
    let dir = std::env::temp_dir().join(format!("submorph-srv-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("short.jsonl");
    let _ = std::fs::remove_file(&file);
    let st = state(|s| {
        s.fetch.block_private = false;
        s.token = Some("tok".into());
        s.short_links = Some(file.clone());
    });
    let link = format!(
        "https://sub.example.com/sub?target=mihomo&token=tok&url={}",
        enc(&format!("{up}/a"))
    );
    let r = req(
        &st,
        "POST",
        "/api/short?token=tok",
        vec![],
        serde_json::json!({"link": link}).to_string().into(),
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let path = v["path"].as_str().unwrap().to_string();
    assert!(path.starts_with("/s/"));
    // no token needed for the short link itself
    let r = get(&st, &path);
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).contains("hk.example.com"));
    let stored = std::fs::read_to_string(&file).unwrap();
    assert!(!stored.contains("127.0.0.1") && !stored.contains("tok"));
    assert_eq!(get(&st, "/s/AAAAAAAAAAAAAAAAAAAAAA").status, 404);
    // bad links are refused
    let bad = req(
        &st,
        "POST",
        "/api/short?token=tok",
        vec![],
        br#"{"link":"https://x/sub?target=nope&url=https%3A%2F%2Fa"}"#.to_vec(),
    );
    assert_eq!(bad.status, 400);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn short_links_keep_the_sing_box_version() {
    let up = upstream(vec![(
        "/a",
        200,
        vec![],
        b"naive+https://u:p@n.example.com:443#N\n".to_vec(),
    )]);
    let dir = std::env::temp_dir().join(format!("submorph-srv-sbv-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("short.jsonl");
    let _ = std::fs::remove_file(&file);
    let st = state(|s| {
        s.fetch.block_private = false;
        s.short_links = Some(file.clone());
    });
    let link = format!(
        "/sub?target=sing-box&sing_box_version=1.13&url={}",
        enc(&format!("{up}/a"))
    );
    let r = req(
        &st,
        "POST",
        "/api/short",
        vec![],
        serde_json::json!({"link": link}).to_string().into(),
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let r = get(&st, v["path"].as_str().unwrap());
    assert_eq!(r.status, 200, "{}", body(&r));
    assert!(body(&r).contains("\"naive\""), "{}", body(&r));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn short_links_keep_the_mihomo_and_xray_versions() {
    let up = upstream(vec![
        (
            "/n",
            200,
            vec![],
            b"naive+https://u:p@n.example.com:443#N\n".to_vec(),
        ),
        ("/r", 200, vec![], REJECTING.to_vec()),
    ]);
    let dir = std::env::temp_dir().join(format!("submorph-srv-kv-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("short.jsonl");
    let _ = std::fs::remove_file(&file);
    let st = state(|s| {
        s.fetch.block_private = false;
        s.short_links = Some(file.clone());
    });
    let short = |link: String| {
        let r = req(
            &st,
            "POST",
            "/api/short",
            vec![],
            serde_json::json!({"link": link}).to_string().into(),
        );
        assert_eq!(r.status, 200, "{}", body(&r));
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        let r = get(&st, v["path"].as_str().unwrap());
        assert_eq!(r.status, 200, "{}", body(&r));
        body(&r)
    };
    let out = short(format!(
        "/sub?target=mihomo&mihomo_version=1.19.36&url={}",
        enc(&format!("{up}/n"))
    ));
    assert!(out.contains("type: naive"), "{out}");
    let out = short(format!(
        "/sub?target=xray&xray_version=26.12.22&url={}",
        enc(&format!("{up}/r"))
    ));
    assert!(out.contains("\"firewall\""), "{out}");
    assert!(!out.contains("\"blackhole\""), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn short_links_keep_the_clients_to_fetch_as() {
    let up = upstream_by_agent();
    let dir = std::env::temp_dir().join(format!("submorph-srv-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("short.jsonl");
    let _ = std::fs::remove_file(&file);
    let st = state(|s| {
        s.fetch.block_private = false;
        s.short_links = Some(file.clone());
    });
    let link = format!(
        "/sub?target=sing-box&sing_box_version=1.14&url={}&client=mihomo&ua={}",
        enc(&format!("{up}/s")),
        enc("SFA (sing-box 1.14.10; language en_US)")
    );
    let r = req(
        &st,
        "POST",
        "/api/short",
        vec![],
        serde_json::json!({"link": link}).to_string().into(),
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let r = get(&st, v["path"].as_str().unwrap());
    assert_eq!(r.status, 200, "{}", body(&r));
    // fetched as both clients: one node, in the sing-box answer's form
    let out = body(&r);
    assert_eq!(out.matches("\"type\": \"trojan\"").count(), 1, "{out}");
    assert!(out.contains("cdn.example.com"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rate_limit_answers_429_with_retry_after() {
    let st = state(|s| s.rate_limit = 2);
    assert_eq!(
        req(&st, "POST", "/convert?target=uri", vec![], LINKS.into()).status,
        200
    );
    assert_eq!(
        req(&st, "POST", "/convert?target=uri", vec![], LINKS.into()).status,
        200
    );
    let r = req(&st, "POST", "/convert?target=uri", vec![], LINKS.into());
    assert_eq!(r.status, 429);
    assert!(r.get_header("Retry-After").unwrap().parse::<u64>().unwrap() >= 1);
    assert!(
        r.get_header("Access-Control-Expose-Headers")
            .unwrap()
            .contains("Retry-After")
    );
    // health is never limited
    assert_eq!(get(&st, "/api/health").status, 200);
}

#[test]
fn static_files_are_served_safely() {
    let dir = std::env::temp_dir().join(format!("submorph-web-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    std::fs::write(dir.join("index.html"), "<!doctype html>hi").unwrap();
    std::fs::write(dir.join("assets/a-1.wasm"), [0, 97, 115, 109]).unwrap();
    let st = state(|s| s.web_root = Some(dir.clone()));
    let r = get(&st, "/");
    assert_eq!(r.status, 200);
    assert_eq!(
        r.get_header("Content-Type"),
        Some("text/html; charset=utf-8")
    );
    let r = get(&st, "/assets/a-1.wasm");
    assert_eq!(r.get_header("Content-Type"), Some("application/wasm"));
    assert!(r.get_header("Cache-Control").unwrap().contains("immutable"));
    for p in [
        "/../etc/passwd",
        "/assets/../../x",
        "/%2e%2e/x",
        "/a\\b",
        "/missing",
    ] {
        assert_eq!(get(&st, p).status, 404, "{p}");
    }
    // with a 404 page in the web root, missing files get it (still 404),
    // and nothing outside the root is ever read
    std::fs::write(dir.join("404.html"), "<!doctype html>lost").unwrap();
    let r = get(&st, "/missing");
    assert_eq!(r.status, 404);
    assert_eq!(body(&r), "<!doctype html>lost");
    assert_eq!(
        r.get_header("Content-Type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(get(&st, "/../etc/passwd").status, 404);
    assert_ne!(body(&get(&st, "/../etc/passwd")), "<!doctype html>lost");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn index_page_is_marked_as_served() {
    let dir = std::env::temp_dir().join(format!("submorph-web-mark-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("index.html"),
        "<!doctype html><html lang=\"en\"><p>hi</p></html>",
    )
    .unwrap();
    std::fs::write(
        dir.join("privacy.html"),
        "<!doctype html><html lang=\"en\"></html>",
    )
    .unwrap();
    let st = state(|s| s.web_root = Some(dir.clone()));
    assert_eq!(
        body(&get(&st, "/")),
        "<!doctype html><html data-srv lang=\"en\"><p>hi</p></html>"
    );
    assert_eq!(
        body(&get(&st, "/index.html")),
        "<!doctype html><html data-srv lang=\"en\"><p>hi</p></html>"
    );
    // other pages are served unchanged
    assert_eq!(
        body(&get(&st, "/privacy.html")),
        "<!doctype html><html lang=\"en\"></html>"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trusted_proxy_headers_only_count_when_enabled() {
    let peer: IpAddr = "127.0.0.1".parse().unwrap();
    let h = vec![(
        "X-Forwarded-For".to_string(),
        "198.51.100.7, 203.0.113.5".to_string(),
    )];
    assert_eq!(client_ip(&state(|_| {}), peer, &h), peer);
    let st = state(|s| s.trust_proxy = true);
    assert_eq!(
        client_ip(&st, peer, &h),
        "203.0.113.5".parse::<IpAddr>().unwrap()
    );
}

#[test]
fn filenames_and_log_paths_are_sanitised() {
    assert_eq!(
        upstream_filename("attachment; filename=\"my sub.yaml\"").as_deref(),
        Some("my sub")
    );
    assert_eq!(
        upstream_filename("attachment; filename*=UTF-8''..%2F..%2Fetc.yaml").as_deref(),
        Some("etc")
    );
    assert_eq!(clean_filename("../\u{0}"), None);
    assert!(
        content_disposition("机场", "yaml").contains("filename*=UTF-8''%E6%9C%BA%E5%9C%BA.yaml")
    );
    assert_eq!(log_path("/s/abcdef"), "/s/…");
    assert!(utc_now().ends_with('Z'));
}

#[test]
fn args_parse_with_safe_defaults() {
    let s = parse_args(&["--web-root".into(), "none".into()])
        .unwrap()
        .unwrap();
    assert_eq!(s.listen, "127.0.0.1:8787");
    assert!(s.fetch.block_private);
    assert!(s.web_root.is_none());
    let s = parse_args(
        &[
            "--listen",
            "0.0.0.0:9000",
            "--rate-limit",
            "0",
            "--allow-private",
            "--max-size",
            "2M",
            "--web-root",
            "none",
        ]
        .map(String::from),
    )
    .unwrap()
    .unwrap();
    assert_eq!(s.listen, "0.0.0.0:9000");
    assert_eq!(s.rate_limit, 0);
    assert!(!s.fetch.block_private);
    assert_eq!(s.fetch.max_bytes, 2 << 20);
    assert!(parse_args(&["--bogus".into()]).is_err());
    assert!(is_loopback_listen("127.0.0.1:1"));
    assert!(!is_loopback_listen("0.0.0.0:1"));
}

#[test]
fn real_http_server_answers() {
    let st = Arc::new(state(|s| s.threads = 2));
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let addr = server.server_addr().to_ip().unwrap();
    std::thread::spawn(move || run(server, st));
    let base = format!("http://{addr}");
    let r = ureq::get(&format!("{base}/api/health")).call().unwrap();
    assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
    assert!(r.into_string().unwrap().contains("submorph"));
    let r = ureq::post(&format!("{base}/convert?target=uri"))
        .send_bytes(LINKS.as_bytes())
        .unwrap();
    assert!(r.into_string().unwrap().contains("trojan://"));
    // oversized body
    let big = vec![b'a'; (8 << 20) + 10];
    match ureq::post(&format!("{base}/convert?target=uri")).send_bytes(&big) {
        Err(ureq::Error::Status(413, _)) => {}
        other => panic!("expected 413, got {other:?}"),
    }
}

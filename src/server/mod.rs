//! `submorph serve`: subscription links that clients refresh, a conversion
//! API for the web UI, and the built web UI itself.
//!
//! Built on `tiny_http` (blocking, a handful of small dependencies, no async
//! runtime): a converter does a bounded amount of CPU work per request and a
//! few outbound fetches, which a small pool of worker threads handles well.
//!
//! Routes:
//! - `GET /api/health` — server info for the UI (never needs the token).
//! - `GET /sub?target=ID&url=URL[&url=URL...]` — fetch, merge, convert.
//!   Optional: `strict=1`, `add_defaults=0`, `fetch_providers=0`,
//!   `sing_box_version=` (`1.12` to `1.14`), `mihomo_version=` (`1.19.34`
//!   or `1.19.36`), `xray_version=` (`26.11.9` or `26.12.22`), `ua=`, `client=`, `filename=`,
//!   `token=`. Proxy providers the target cannot read are downloaded
//!   (through the same guard) unless `fetch_providers=0`. Several `ua=` /
//!   `client=` fetch each URL once per User-Agent and merge the answers
//!   (see [`crate::model::Variants`]): the URLs at the same time, each
//!   URL's User-Agents one after another. The first User-Agent's failure
//!   fails the request; a later one's only leaves its answer out, as a
//!   warning in the diagnostics and in `X-Submorph-Fetch-Warnings`.
//! - `GET /s/TOKEN` — a short link made by `POST /api/short`.
//! - `POST /convert?target=ID` — raw subscription body in, config out
//!   (same options as `/sub`, providers downloaded likewise).
//! - `POST /api/convert`, `POST /api/matrix` — the web UI's JSON contract.
//! - `POST /api/short` — `{"link": "<a /sub link or its query>"}`.
//! - `GET /api/fetch?url=URL[&url=URL...]` — the subscription, for the web
//!   UI to convert locally when the provider blocks browsers (CORS) or a
//!   client's User-Agent is wanted. Takes `ua=` and `client=` like `/sub`;
//!   one answer comes back unchanged, several merged (mihomo YAML that
//!   keeps each format's form of every node). Left-out answers are
//!   reported as on `/sub`.
//! - anything else: files of the built web UI (`--web-root`).
//!
//! Outbound fetches only reach public addresses unless `--allow-private`.
//! The access log records method, path (never the query), status, size and
//! time; subscription URLs, tokens and contents are never logged.

pub mod short;

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::fetch::{self, FetchError, FetchOptions, UserInfo};
use crate::{ConvertOptions, Severity};

const HELP: &str = "\
usage: submorph serve [options]

Runs an HTTP server with subscription links (/sub), a conversion API and the
web UI. Binds to 127.0.0.1 by default, so only this computer can reach it;
use --listen 0.0.0.0:8787 (behind a reverse proxy with HTTPS) to expose it.

options:
  --listen ADDR        address to bind (default 127.0.0.1:8787; env SUBMORPH_LISTEN)
  --token TOKEN        require this token on /sub, /convert and /api/* (as ?token=,
                       `Authorization: Bearer`, or `X-Submorph-Token`; env SUBMORPH_TOKEN)
  --web-root DIR       serve the built web UI from DIR (default: $SUBMORPH_WEB_ROOT,
                       else ./web/dist when present); `none` disables it
  --short-links FILE   enable short links, stored encrypted in FILE
  --short-max N        most short links kept (default 100000)
  --user-agent UA      User-Agent for fetching subscriptions (default: mihomo's,
                       clash.meta/v1.19.36); a /sub link can ask for others
                       with ua= and client= (see `submorph --list-clients`)
  --timeout SECS       timeout per upstream request (default 20)
  --max-size SIZE      largest upstream response (default 16M)
  --max-body SIZE      largest POST body (default 8M)
  --max-urls N         most subscription fetches in one /sub request, URLs times
                       user agents (default 8)
  --rate-limit N       requests per minute per client IP, 0 = off (default 60)
  --trust-proxy        take the client IP from X-Forwarded-For / X-Real-IP
                       (only behind a reverse proxy you control)
  --allow-private      allow fetching subscriptions from private/loopback addresses
                       (a LAN-only helper; never on a public server)
  --cors-origin ORIGIN Access-Control-Allow-Origin for the API (default *)
  --threads N          worker threads (default 4)
  --quiet              no access log
  -h, --help           show this help";

/// Server settings.
#[derive(Debug, Clone)]
pub struct Settings {
    pub listen: String,
    pub token: Option<String>,
    pub web_root: Option<PathBuf>,
    pub short_links: Option<PathBuf>,
    pub short_max: usize,
    pub fetch: FetchOptions,
    pub max_body: usize,
    pub max_urls: usize,
    pub rate_limit: u32,
    pub trust_proxy: bool,
    pub cors_origin: String,
    pub threads: usize,
    pub quiet: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            listen: "127.0.0.1:8787".into(),
            token: None,
            web_root: None,
            short_links: None,
            short_max: 100_000,
            fetch: FetchOptions {
                block_private: true,
                ..FetchOptions::default()
            },
            max_body: 8 << 20,
            max_urls: 8,
            rate_limit: 60,
            trust_proxy: false,
            cors_origin: "*".into(),
            threads: 4,
            quiet: false,
        }
    }
}

fn parse_size(s: &str) -> Result<usize, String> {
    let s = s.trim();
    let (num, mult) = match s.chars().last().map(|c| c.to_ascii_uppercase()) {
        Some('K') => (&s[..s.len() - 1], 1usize << 10),
        Some('M') => (&s[..s.len() - 1], 1 << 20),
        Some('G') => (&s[..s.len() - 1], 1 << 30),
        _ => (s, 1),
    };
    num.trim()
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("invalid size {s:?} (expected e.g. 16M)"))
}

/// Parses `serve` arguments (environment variables give defaults).
pub fn parse_args(args: &[String]) -> Result<Option<Settings>, String> {
    let mut s = Settings::default();
    if let Ok(v) = std::env::var("SUBMORPH_LISTEN")
        && !v.is_empty()
    {
        s.listen = v;
    }
    if let Ok(v) = std::env::var("SUBMORPH_TOKEN")
        && !v.is_empty()
    {
        s.token = Some(v);
    }
    let mut web_root = std::env::var("SUBMORPH_WEB_ROOT")
        .ok()
        .filter(|v| !v.is_empty());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} needs a value"))
        };
        let num = |v: String| {
            v.parse::<usize>()
                .map_err(|_| format!("{a}: {v:?} is not a number"))
        };
        match a.as_str() {
            "-h" | "--help" => {
                println!("{HELP}");
                return Ok(None);
            }
            "--listen" => s.listen = val()?,
            "--token" => s.token = Some(val()?).filter(|t| !t.is_empty()),
            "--web-root" => web_root = Some(val()?),
            "--short-links" => s.short_links = Some(PathBuf::from(val()?)),
            "--short-max" => s.short_max = num(val()?)?,
            "--user-agent" => s.fetch.user_agent = val()?,
            "--timeout" => {
                let v = val()?;
                let secs: f64 = v
                    .parse()
                    .ok()
                    .filter(|x: &f64| *x > 0.0 && x.is_finite())
                    .ok_or_else(|| format!("invalid --timeout {v:?}"))?;
                s.fetch.timeout = Duration::from_secs_f64(secs);
            }
            "--max-size" => s.fetch.max_bytes = parse_size(&val()?)?,
            "--max-body" => s.max_body = parse_size(&val()?)?,
            "--max-urls" => s.max_urls = num(val()?)?.max(1),
            "--rate-limit" => {
                s.rate_limit = u32::try_from(num(val()?)?).map_err(|_| "--rate-limit too large")?
            }
            "--trust-proxy" => s.trust_proxy = true,
            "--allow-private" => s.fetch.block_private = false,
            "--cors-origin" => s.cors_origin = val()?,
            "--threads" => s.threads = num(val()?)?.clamp(1, 64),
            "--quiet" => s.quiet = true,
            other => return Err(format!("unknown serve option {other}\n\n{HELP}")),
        }
    }
    s.web_root = match web_root.as_deref() {
        Some("none") => None,
        Some(d) => Some(PathBuf::from(d)),
        None => Some(PathBuf::from("web/dist")).filter(|p| p.join("index.html").is_file()),
    };
    if let Some(d) = &s.web_root
        && !d.join("index.html").is_file()
    {
        return Err(format!("--web-root {}: no index.html there", d.display()));
    }
    Ok(Some(s))
}

/// Entry point used by `submorph serve`.
pub fn main(args: Vec<String>) -> Result<(), String> {
    let Some(settings) = parse_args(&args)? else {
        return Ok(());
    };
    let state = Arc::new(State::new(settings)?);
    let server = tiny_http::Server::http(&state.settings.listen)
        .map_err(|e| format!("cannot listen on {}: {e}", state.settings.listen))?;
    let addr = server
        .server_addr()
        .to_ip()
        .map_or_else(|| state.settings.listen.clone(), |a| a.to_string());
    eprintln!(
        "submorph serve {} listening on http://{addr}/",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(w) = &state.settings.web_root {
        eprintln!("  web UI: {}", w.display());
    } else {
        eprintln!("  web UI: off (build web/ and pass --web-root)");
    }
    if state.settings.token.is_none() && !is_loopback_listen(&state.settings.listen) {
        eprintln!(
            "  warning: listening beyond this computer without --token; anyone who can reach it can use it"
        );
    }
    if !state.settings.fetch.block_private {
        eprintln!(
            "  warning: --allow-private: subscriptions may be fetched from private and loopback addresses"
        );
    }
    run(server, state);
    Ok(())
}

fn is_loopback_listen(listen: &str) -> bool {
    listen
        .parse::<SocketAddr>()
        .map(|a| a.ip().is_loopback())
        .unwrap_or_else(|_| listen.starts_with("localhost:"))
}

/// Serves requests on `threads` workers until the process exits.
pub fn run(server: tiny_http::Server, state: Arc<State>) {
    let server = Arc::new(server);
    let workers: Vec<_> = (0..state.settings.threads)
        .map(|_| {
            let server = Arc::clone(&server);
            let state = Arc::clone(&state);
            std::thread::spawn(move || {
                while let Ok(rq) = server.recv() {
                    serve_one(&state, rq);
                }
            })
        })
        .collect();
    for w in workers {
        let _ = w.join();
    }
}

/// Shared server state.
pub struct State {
    pub settings: Settings,
    short: Option<short::ShortStore>,
    limiter: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

impl State {
    pub fn new(settings: Settings) -> Result<State, String> {
        let short = match &settings.short_links {
            Some(p) => {
                let (s, skipped) = short::ShortStore::open(Some(p.clone()), settings.short_max)
                    .map_err(|e| format!("--short-links {}: {e}", p.display()))?;
                if skipped > 0 {
                    eprintln!("  short links: skipped {skipped} unreadable line(s)");
                }
                Some(s)
            }
            None => None,
        };
        Ok(State {
            settings,
            short,
            limiter: Mutex::new(HashMap::new()),
        })
    }

    /// Token-bucket rate limit per client IP; `Err(seconds)` when over.
    fn allow(&self, ip: IpAddr) -> Result<(), u64> {
        let rate = self.settings.rate_limit;
        if rate == 0 {
            return Ok(());
        }
        let cap = f64::from(rate);
        let per_sec = cap / 60.0;
        let now = Instant::now();
        let mut m = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 50_000 {
            m.retain(|_, (tokens, t)| {
                *tokens + now.duration_since(*t).as_secs_f64() * per_sec < cap
            });
        }
        let (tokens, last) = m.entry(ip).or_insert((cap, now));
        *tokens = (*tokens + now.duration_since(*last).as_secs_f64() * per_sec).min(cap);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            Ok(())
        } else {
            Err(((1.0 - *tokens) / per_sec).ceil() as u64)
        }
    }
}

/// A request, independent of the HTTP library (so handlers are testable).
#[derive(Debug, Clone)]
pub struct Req {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub ip: IpAddr,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn params(&self) -> Vec<(String, String)> {
        url::form_urlencoded::parse(self.query.as_bytes())
            .into_owned()
            .collect()
    }
}

/// A response.
#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Resp {
        Resp {
            status,
            headers: vec![("Content-Type".into(), content_type.into())],
            body: body.into(),
        }
    }
    fn text(status: u16, msg: impl Into<String>) -> Resp {
        let mut m = msg.into();
        m.push('\n');
        Resp::new(status, "text/plain; charset=utf-8", m)
    }
    fn json(status: u16, v: &serde_json::Value) -> Resp {
        Resp::new(status, "application/json", v.to_string())
    }
    fn header(mut self, k: &str, v: impl Into<String>) -> Resp {
        self.headers.push((k.into(), v.into()));
        self
    }
    pub fn get_header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn authorized(st: &State, rq: &Req) -> bool {
    let Some(want) = &st.settings.token else {
        return true;
    };
    let given = rq
        .header("authorization")
        .and_then(|h| {
            h.strip_prefix("Bearer ")
                .or_else(|| h.strip_prefix("bearer "))
        })
        .map(str::to_string)
        .or_else(|| rq.header("x-submorph-token").map(str::to_string))
        .or_else(|| {
            rq.params()
                .into_iter()
                .find(|(k, _)| k == "token")
                .map(|(_, v)| v)
        });
    given.is_some_and(|g| ct_eq(g.as_bytes(), want.as_bytes()))
}

/// Routes one request. Rate limiting, CORS and security headers included.
pub fn handle(st: &State, rq: &Req) -> Resp {
    let mut r = route(st, rq);
    let api = rq.path.starts_with("/api/")
        || rq.path == "/sub"
        || rq.path == "/convert"
        || rq.path.starts_with("/s/");
    if api {
        r = r
            .header(
                "Access-Control-Allow-Origin",
                st.settings.cors_origin.clone(),
            )
            .header("Vary", "Origin");
        if r.get_header("Access-Control-Expose-Headers").is_none() {
            // Lets a page on another origin (the web UI pointed at this
            // server) test a link and read why it was refused.
            r = r.header(
                "Access-Control-Expose-Headers",
                "subscription-userinfo, X-Submorph-Nodes, X-Submorph-Diagnostics, X-Submorph-Fetch-Warnings, Retry-After",
            );
        }
        if r.get_header("Cache-Control").is_none() {
            r = r.header("Cache-Control", "no-store");
        }
    }
    r.header("X-Content-Type-Options", "nosniff")
        .header("Referrer-Policy", "no-referrer")
}

fn route(st: &State, rq: &Req) -> Resp {
    let path = rq.path.as_str();
    if rq.method == "OPTIONS" {
        return Resp::new(204, "text/plain", Vec::new())
            .header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            .header(
                "Access-Control-Allow-Headers",
                "Authorization, Content-Type, X-Submorph-Token",
            )
            .header("Access-Control-Max-Age", "86400");
    }
    if path == "/api/health" {
        return Resp::json(
            200,
            &json!({
                "ok": true,
                "name": "submorph",
                "version": env!("CARGO_PKG_VERSION"),
                "auth": st.settings.token.is_some(),
                "shortLinks": st.short.is_some(),
                "maxUrls": st.settings.max_urls,
                "web": st.settings.web_root.is_some(),
                "clients": crate::user_agents::CLIENTS
                    .iter()
                    .map(|c| json!({"id": c.id, "name": c.name}))
                    .collect::<Vec<_>>(),
            }),
        );
    }
    let limited =
        matches!(path, "/sub" | "/convert") || path.starts_with("/api/") || path.starts_with("/s/");
    if limited && let Err(wait) = st.allow(rq.ip) {
        return Resp::text(429, "too many requests; slow down")
            .header("Retry-After", wait.to_string());
    }
    if let Some(token) = path.strip_prefix("/s/") {
        if rq.method != "GET" && rq.method != "HEAD" {
            return Resp::text(405, "use GET");
        }
        let Some(store) = &st.short else {
            return Resp::text(404, "short links are not enabled on this server");
        };
        return match store.resolve(token) {
            Some(query) => sub(st, &query),
            None => Resp::text(404, "unknown short link"),
        };
    }
    match (rq.method.as_str(), path) {
        ("GET" | "HEAD", "/sub") => {
            if !authorized(st, rq) {
                return unauthorized();
            }
            sub(st, &rq.query)
        }
        ("POST", "/convert") => {
            if !authorized(st, rq) {
                return unauthorized();
            }
            convert_raw(st, rq)
        }
        ("GET", "/api/fetch") => {
            if !authorized(st, rq) {
                return unauthorized();
            }
            raw_fetch(st, rq)
        }
        ("POST", "/api/convert" | "/api/matrix" | "/api/short") => {
            if !authorized(st, rq) {
                return unauthorized();
            }
            api_post(st, rq)
        }
        (_, "/sub" | "/convert" | "/api/convert" | "/api/matrix" | "/api/short" | "/api/fetch") => {
            Resp::text(405, "method not allowed")
        }
        ("GET" | "HEAD", _) => static_file(st, path),
        _ => Resp::text(405, "method not allowed"),
    }
}

fn unauthorized() -> Resp {
    Resp::text(
        401,
        "a valid token is required (?token=, Authorization: Bearer, or X-Submorph-Token)",
    )
    .header("WWW-Authenticate", "Bearer")
}

fn flag(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn content_type(ext: &str) -> &'static str {
    match ext {
        "yaml" => "text/yaml; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        _ => "text/plain; charset=utf-8",
    }
}

/// `filename*=` value from an upstream Content-Disposition, without extension.
fn upstream_filename(cd: &str) -> Option<String> {
    let mut name = None;
    for part in cd.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("filename*=") {
            let v = v.split_once("''").map_or(v, |(_, rest)| rest);
            name = percent_encoding::percent_decode_str(v)
                .decode_utf8()
                .ok()
                .map(|s| s.into_owned());
            break;
        }
        if let Some(v) = part.strip_prefix("filename=") {
            name = Some(v.trim_matches('"').to_string());
        }
    }
    let n = name?;
    let stem = n.rsplit_once('.').map_or(n.as_str(), |(s, _)| s).trim();
    clean_filename(stem)
}

fn clean_filename(s: &str) -> Option<String> {
    let c: String = s
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '/' | '\\' | '"' | ':' | '*' | '?' | '<' | '>' | '|')
        })
        .take(80)
        .collect();
    let c = c.trim().trim_matches('.').to_string();
    (!c.is_empty()).then_some(c)
}

fn content_disposition(name: &str, ext: &str) -> String {
    const SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.');
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_. ".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!(
        "attachment; filename=\"{ascii}.{ext}\"; filename*=UTF-8''{}.{ext}",
        percent_encoding::utf8_percent_encode(name, SET)
    )
}

fn diag_counts(d: &crate::Diagnostics) -> String {
    let n = |s: Severity| d.items.iter().filter(|x| x.severity == s).count();
    format!(
        "error={}; warning={}; info={}",
        n(Severity::Error),
        n(Severity::Warning),
        n(Severity::Info)
    )
}

/// The subscriptions a `/sub` or `/api/fetch` query names, fetched as
/// every User-Agent it asks for.
struct Fetches {
    urls: usize,
    /// The User-Agents, the first one also for proxy providers.
    agents: Vec<String>,
    /// Each URL's distinct answers (see [`fetch::fetch_each_lenient`]).
    answers: Vec<Vec<fetch::Fetched>>,
    /// The fetches as a later User-Agent that failed, left out.
    skipped: Vec<fetch::FailedFetch>,
}

/// Which fetch of a query: `subscription`, `subscription #2`, and
/// ` (as "UA")` when the query fetches as several User-Agents. Never the
/// URL, which carries the subscription token.
fn which_fetch(urls: usize, agents: &[String], f: &fetch::FailedFetch) -> String {
    let mut which = if urls > 1 {
        format!("subscription #{}", f.url + 1)
    } else {
        "subscription".into()
    };
    if agents.len() > 1 {
        which.push_str(&format!(" (as {:?})", agents[f.agent]));
    }
    which
}

impl Fetches {
    /// A warning for each answer left out because its fetch failed.
    fn diagnostics(&self) -> crate::Diagnostics {
        let mut d = crate::Diagnostics::default();
        for f in &self.skipped {
            d.warn(
                crate::Kind::Unsupported,
                which_fetch(self.urls, &self.agents, f),
                None,
                format!(
                    "could not be fetched ({}); this client's answer is left out",
                    f.error
                ),
            );
        }
        d
    }

    /// `X-Submorph-Fetch-Warnings`: each left-out fetch as
    /// `location: message`, percent-encoded (the error may quote anything)
    /// and separated by `, `; `None` when nothing was left out.
    fn warnings_header(&self) -> Option<String> {
        const SET: &percent_encoding::AsciiSet =
            &percent_encoding::CONTROLS.add(b'%').add(b',').add(b'"');
        let d = self.diagnostics();
        (!d.is_empty()).then(|| {
            d.iter()
                .map(|w| {
                    let line = format!("{}: {}", w.location, w.message);
                    percent_encoding::utf8_percent_encode(&line, SET).to_string()
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
    }

    /// Every answer's body, URL by URL.
    fn bodies(&self) -> Vec<&[u8]> {
        self.answers
            .iter()
            .flatten()
            .map(|f| f.body.as_slice())
            .collect()
    }

    /// The accounts' traffic and expiry added up: one account per URL,
    /// however many clients it was fetched as.
    fn userinfo(&self) -> Option<UserInfo> {
        let infos: Vec<UserInfo> = self
            .answers
            .iter()
            .filter_map(|a| a.first()?.userinfo.as_deref().and_then(UserInfo::parse))
            .collect();
        UserInfo::sum(&infos)
    }
}

/// Fetches the `url=`s of a query (`|` also separates them) as each of its
/// `ua=` and `client=` (see [`user_agents`]), within `--max-urls`; the
/// response to send instead when the query is refused or a fetch fails.
fn fetch_query(st: &State, params: &[(String, String)]) -> Result<Fetches, Resp> {
    let urls: Vec<&str> = params
        .iter()
        .filter(|(k, _)| k == "url")
        .flat_map(|(_, v)| v.split('|'))
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .collect();
    let max = st.settings.max_urls;
    if urls.is_empty() {
        return Err(Resp::text(
            400,
            "missing ?url= (the subscription URL, URL-encoded; repeat for several)",
        ));
    }
    if urls.len() > max {
        return Err(Resp::text(
            400,
            format!("at most {max} subscription URLs per request"),
        ));
    }
    for u in &urls {
        if let Err(e) = fetch::check_url(u) {
            return Err(Resp::text(400, e.to_string()));
        }
    }
    let agents = match user_agents(params) {
        Ok(a) if a.is_empty() => vec![st.settings.fetch.user_agent.clone()],
        Ok(a) => a,
        Err(e) => return Err(Resp::text(400, e)),
    };
    if urls.len() * agents.len() > max {
        return Err(Resp::text(
            400,
            format!("at most {max} subscription fetches per request (URLs × user agents)"),
        ));
    }
    // the first User-Agent's answer is the subscription; a later one's
    // failure (a provider refusing a second request for one token, say)
    // only leaves its answer out, with a warning
    match fetch::fetch_each_lenient(&urls, &agents, &st.settings.fetch) {
        Ok(got) => Ok(Fetches {
            urls: urls.len(),
            agents,
            answers: got.answers,
            skipped: got.skipped,
        }),
        Err(f) => {
            let status = match f.error {
                FetchError::Blocked(_) => 403,
                FetchError::BadUrl(_) => 400,
                _ => 502,
            };
            let which = which_fetch(urls.len(), &agents, &f);
            Err(Resp::text(status, format!("{which}: {}", f.error)))
        }
    }
}

/// `/sub` with an already-authorized query string.
fn sub(st: &State, query: &str) -> Resp {
    let params: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let Some(target) = get("target") else {
        return Resp::text(400, "missing ?target= (e.g. mihomo, sing-box, surge)");
    };
    let Some(t) = crate::target_by_id(target.trim()) else {
        return Resp::text(
            400,
            crate::ConvertError::UnknownTarget(target.into()).to_string(),
        );
    };
    let mut opts = ConvertOptions::default();
    let mut strict = false;
    let mut fetch_providers = true;
    for (k, v) in &params {
        match k.as_str() {
            "strict" => strict = flag(v).unwrap_or(false),
            "add_defaults" => opts.add_defaults = flag(v).unwrap_or(true),
            "fetch_providers" => fetch_providers = flag(v).unwrap_or(true),
            _ => {
                if let Err(e) = set_kernel_version(&mut opts, k, v) {
                    return Resp::text(400, e);
                }
            }
        }
    }
    let fetched = match fetch_query(st, &params) {
        Ok(f) => f,
        Err(r) => return r,
    };
    // proxy providers are downloaded as the first client
    let mut fo = st.settings.fetch.clone();
    fo.user_agent.clone_from(&fetched.agents[0]);
    let slices = fetched.bodies();
    let res = if fetch_providers {
        fetch::convert_sources(&slices, t.id(), &opts, &fo)
    } else {
        crate::convert_sources(&slices, t.id(), &opts)
    };
    let mut res = match res {
        Ok(r) => r,
        Err(e) => return Resp::text(422, format!("cannot convert: {e}")),
    };
    // the fetches came first, so their warnings do too
    let mut diags = fetched.diagnostics();
    diags.extend(std::mem::take(&mut res.diagnostics));
    res.diagnostics = diags;
    let dropped = res
        .diagnostics
        .items
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();
    if strict && dropped > 0 {
        let lines: Vec<String> = res
            .diagnostics
            .items
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(ToString::to_string)
            .collect();
        return Resp::text(
            422,
            format!("strict: {dropped} item(s) dropped\n{}", lines.join("\n")),
        );
    }
    let first = fetched.answers.iter().flatten().next();
    let ext = t.extension();
    let name = get("filename")
        .and_then(clean_filename)
        .or_else(|| {
            (fetched.urls == 1)
                .then(|| {
                    first?
                        .content_disposition
                        .as_deref()
                        .and_then(upstream_filename)
                })
                .flatten()
        })
        .unwrap_or_else(|| format!("submorph-{}", t.id()));
    let mut r = Resp::new(200, content_type(ext), res.output)
        .header("Content-Disposition", content_disposition(&name, ext))
        .header("X-Submorph-Diagnostics", diag_counts(&res.diagnostics))
        .header("X-Submorph-Nodes", res.nodes_in.to_string());
    if let Some(u) = fetched.userinfo() {
        r = r.header("subscription-userinfo", u.header_value());
    }
    if let Some(w) = fetched.warnings_header() {
        r = r.header("X-Submorph-Fetch-Warnings", w);
    }
    if let Some(f) = first {
        if let Some(v) = f
            .update_interval
            .as_deref()
            .filter(|v| v.trim().parse::<u32>().is_ok())
        {
            r = r.header("profile-update-interval", v.trim());
        }
        if fetched.urls == 1
            && let Some(v) = f
                .web_page_url
                .as_deref()
                .filter(|v| fetch::check_url(v).is_ok())
        {
            r = r.header("profile-web-page-url", v);
        }
    }
    r
}

/// The User-Agents a `/sub` or `/api/fetch` query asks for, in order: each `ua=` as given
/// and each `client=` as that client's (see [`crate::user_agents`]), once
/// each. Empty when there are none; an error message for an unknown client
/// or too many.
fn user_agents(params: &[(String, String)]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for (k, v) in params {
        let ua = match k.as_str() {
            // an unusable value is ignored, as it always was
            "ua" if v.is_empty() || v.len() > 256 || v.chars().any(char::is_control) => continue,
            "ua" => v.clone(),
            "client" => crate::user_agents::client(v)
                .ok_or_else(|| {
                    format!(
                        "client: unknown client {v:?} (expected one of: {})",
                        crate::user_agents::ids()
                    )
                })?
                .user_agent
                .to_string(),
            _ => continue,
        };
        if !out.contains(&ua) {
            out.push(ua);
        }
    }
    if out.len() > MAX_USER_AGENTS {
        return Err(format!("at most {MAX_USER_AGENTS} user agents per request"));
    }
    Ok(out)
}

/// Most User-Agents one request fetches each URL as.
const MAX_USER_AGENTS: usize = 4;

/// `GET /api/fetch?url=`: the subscription for the web app to convert
/// itself, fetched with the same guard, limits, `ua=` and `client=` as
/// `/sub`. A single answer is returned unchanged; several (more URLs, or
/// clients the provider answers differently) are merged as `/sub` merges
/// them and returned as mihomo YAML that keeps every form of each node
/// (see [`crate::output::mihomo::render_lossless`]). Passes the summed
/// subscription-userinfo on.
fn raw_fetch(st: &State, rq: &Req) -> Resp {
    let params = rq.params();
    let fetched = match fetch_query(st, &params) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let fetch_diags = fetched.diagnostics();
    let mut r = match fetched.bodies()[..] {
        [one] => {
            let r = Resp::new(200, "text/plain; charset=utf-8", one.to_vec());
            if fetch_diags.is_empty() {
                r
            } else {
                r.header("X-Submorph-Diagnostics", diag_counts(&fetch_diags))
            }
        }
        ref several => {
            // no default group, rule or port: the web app adds those (or
            // not) when it converts, as its options say
            let opts = ConvertOptions {
                add_defaults: false,
                ..ConvertOptions::default()
            };
            match crate::parse_sources(several, &opts) {
                Ok((cfg, parsed)) => {
                    let mut d = fetch_diags;
                    d.extend(parsed);
                    let out = crate::output::mihomo::render_lossless(&cfg, &opts, &mut d);
                    Resp::new(200, "text/yaml; charset=utf-8", out)
                        .header("X-Submorph-Diagnostics", diag_counts(&d))
                }
                Err(e) => return Resp::text(422, format!("cannot merge: {e}")),
            }
        }
    };
    if let Some(u) = fetched.userinfo() {
        r = r.header("subscription-userinfo", u.header_value());
    }
    if let Some(w) = fetched.warnings_header() {
        r = r.header("X-Submorph-Fetch-Warnings", w);
    }
    r
}

/// Applies a `sing_box_version=`, `mihomo_version=` or `xray_version=`
/// query parameter; any other key is left alone.
fn set_kernel_version(opts: &mut ConvertOptions, k: &str, v: &str) -> Result<(), String> {
    let err = |e: String| format!("{k}: {e}");
    match k {
        "sing_box_version" => opts.sing_box_version = v.parse().map_err(err)?,
        "mihomo_version" => opts.mihomo_version = v.parse().map_err(err)?,
        "xray_version" => opts.xray_version = v.parse().map_err(err)?,
        _ => {}
    }
    Ok(())
}

/// `POST /convert?target=`: raw body in, config out.
fn convert_raw(st: &State, rq: &Req) -> Resp {
    let params = rq.params();
    let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let Some(target) = get("target") else {
        return Resp::text(400, "missing ?target=");
    };
    let mut opts = ConvertOptions::default();
    if let Some(v) = get("add_defaults").and_then(flag) {
        opts.add_defaults = v;
    }
    for (k, v) in &params {
        if let Err(e) = set_kernel_version(&mut opts, k, v) {
            return Resp::text(400, e);
        }
    }
    let strict = get("strict").and_then(flag).unwrap_or(false);
    let res = if get("fetch_providers").and_then(flag).unwrap_or(true) {
        fetch::convert_sources(&[&rq.body], target.trim(), &opts, &st.settings.fetch)
    } else {
        crate::convert_bytes(&rq.body, target.trim(), &opts)
    };
    match res {
        Err(e @ crate::ConvertError::UnknownTarget(_)) => Resp::text(400, e.to_string()),
        Err(e) => Resp::text(422, e.to_string()),
        Ok(res) => {
            let dropped = res
                .diagnostics
                .items
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .count();
            if strict && dropped > 0 {
                return Resp::text(422, format!("strict: {dropped} item(s) dropped"));
            }
            let ext = crate::target_by_id(target.trim()).map_or("txt", |t| t.extension());
            Resp::new(200, content_type(ext), res.output)
                .header("X-Submorph-Diagnostics", diag_counts(&res.diagnostics))
        }
    }
}

fn api_post(st: &State, rq: &Req) -> Resp {
    let v: serde_json::Value = match serde_json::from_slice(&rq.body) {
        Ok(v) => v,
        Err(e) => {
            return Resp::json(
                400,
                &json!({"ok": false, "code": "internal", "message": format!("body must be JSON: {e}")}),
            );
        }
    };
    let options = v
        .get("options")
        .map_or_else(|| "{}".to_string(), ToString::to_string);
    let input = v.get("input").and_then(|x| x.as_str()).unwrap_or("");
    let body = match rq.path.as_str() {
        "/api/convert" => {
            let target = v.get("target").and_then(|x| x.as_str()).unwrap_or("");
            let t0 = Instant::now();
            crate::api::convert_json(input, target, &options, &|| {
                t0.elapsed().as_secs_f64() * 1000.0
            })
        }
        "/api/matrix" => crate::api::matrix_json(input, &options),
        _ => return short_create(st, &v),
    };
    Resp::new(200, "application/json", body)
}

fn short_create(st: &State, v: &serde_json::Value) -> Resp {
    let Some(store) = &st.short else {
        return Resp::json(
            404,
            &json!({"ok": false, "message": "short links are not enabled on this server (start it with --short-links FILE)"}),
        );
    };
    let Some(link) = v.get("link").and_then(|x| x.as_str()) else {
        return Resp::json(
            400,
            &json!({"ok": false, "message": "expected {\"link\": \"<a /sub link or its query>\"}"}),
        );
    };
    let query = link.split_once('?').map_or(link, |(_, q)| q);
    let query = query.split('#').next().unwrap_or("");
    // Keep only what /sub understands, and never the server token: whoever
    // holds the short link may use it.
    let kept: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .filter(|(k, _)| {
            matches!(
                k.as_str(),
                "target"
                    | "url"
                    | "strict"
                    | "add_defaults"
                    | "fetch_providers"
                    | "sing_box_version"
                    | "mihomo_version"
                    | "xray_version"
                    | "ua"
                    | "client"
                    | "filename"
            )
        })
        .collect();
    let target_ok = kept
        .iter()
        .any(|(k, v)| k == "target" && crate::target_by_id(v.trim()).is_some());
    let urls: Vec<&str> = kept
        .iter()
        .filter(|(k, _)| k == "url")
        .map(|(_, v)| v.as_str())
        .collect();
    if !target_ok || urls.is_empty() {
        return Resp::json(
            400,
            &json!({"ok": false, "message": "the link needs a valid target= and at least one url="}),
        );
    }
    if urls.len() > st.settings.max_urls {
        return Resp::json(
            400,
            &json!({"ok": false, "message": format!("at most {} subscription URLs", st.settings.max_urls)}),
        );
    }
    if let Some(bad) = urls.iter().find_map(|u| fetch::check_url(u).err()) {
        return Resp::json(400, &json!({"ok": false, "message": bad.to_string()}));
    }
    let q = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(kept.iter())
        .finish();
    match store.create(&q) {
        Ok(token) => Resp::json(200, &json!({"ok": true, "path": format!("/s/{token}")})),
        Err(e) => Resp::json(503, &json!({"ok": false, "message": e})),
    }
}

fn static_file(st: &State, path: &str) -> Resp {
    let Some(root) = &st.settings.web_root else {
        return Resp::text(404, "not found (this server has no web UI; see --web-root)");
    };
    let rel = path.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    if rel.contains('\\') || rel.contains('%') || rel.contains('\0') {
        return Resp::text(404, "not found");
    }
    let p = Path::new(rel);
    if !p.components().all(|c| matches!(c, Component::Normal(_))) {
        return Resp::text(404, "not found");
    }
    let full = root.join(p);
    let Ok(data) = std::fs::read(&full) else {
        // A friendly page for a mistyped address, when the web UI ships one.
        return match std::fs::read(root.join("404.html")) {
            Ok(page) => {
                Resp::new(404, "text/html; charset=utf-8", page).header("Cache-Control", "no-cache")
            }
            Err(_) => Resp::text(404, "not found"),
        };
    };
    let ext = full.extension().and_then(|e| e.to_str()).unwrap_or("");
    let ctype = match ext {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "json" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    };
    let cache = if rel.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let data = if rel == "index.html" {
        mark_served(data)
    } else {
        data
    };
    Resp::new(200, ctype, data).header("Cache-Control", cache)
}

/// Marks the page as served by `submorph serve` (`<html data-srv>`), so its
/// first paint already shows the server-mode wording instead of swapping it in
/// after the health check.
fn mark_served(data: Vec<u8>) -> Vec<u8> {
    const TAG: &[u8] = b"<html";
    match data.windows(TAG.len()).position(|w| w == TAG) {
        Some(i) => {
            let at = i + TAG.len();
            let mut out = Vec::with_capacity(data.len() + 9);
            out.extend_from_slice(&data[..at]);
            out.extend_from_slice(b" data-srv");
            out.extend_from_slice(&data[at..]);
            out
        }
        None => data,
    }
}

/// Client IP: the socket peer, or the proxy's header with --trust-proxy.
fn client_ip(st: &State, peer: IpAddr, headers: &[(String, String)]) -> IpAddr {
    if !st.settings.trust_proxy {
        return peer;
    }
    let h = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_str())
    };
    h("x-forwarded-for")
        .and_then(|v| v.split(',').next_back())
        .or_else(|| h("x-real-ip"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(peer)
}

/// Seconds since the epoch → `YYYY-MM-DDTHH:MM:SSZ`.
fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // civil-from-days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The path as logged: no query, and short-link tokens hidden.
fn log_path(path: &str) -> String {
    if path.starts_with("/s/") {
        "/s/…".into()
    } else {
        path.chars().take(200).collect()
    }
}

fn serve_one(st: &State, mut rq: tiny_http::Request) {
    let t0 = Instant::now();
    let raw_url = rq.url().to_string();
    let (path, query) = raw_url.split_once('?').unwrap_or((&raw_url, ""));
    let headers: Vec<(String, String)> = rq
        .headers()
        .iter()
        .map(|h| {
            (
                h.field.as_str().as_str().to_string(),
                h.value.as_str().to_string(),
            )
        })
        .collect();
    let peer = rq
        .remote_addr()
        .map_or(IpAddr::from([127, 0, 0, 1]), |a| a.ip());
    let ip = client_ip(st, peer, &headers);
    let method = rq.method().as_str().to_ascii_uppercase();
    let max = st.settings.max_body;
    let mut body = Vec::new();
    let too_big = rq.body_length().is_some_and(|n| n > max) || {
        let r = rq.as_reader().take(max as u64 + 1).read_to_end(&mut body);
        r.is_err() || body.len() > max
    };
    let resp = if too_big {
        Resp::text(413, format!("request body over {max} bytes"))
    } else {
        let req = Req {
            method: method.clone(),
            path: path.to_string(),
            query: query.to_string(),
            headers,
            body,
            ip,
        };
        handle(st, &req)
    };
    let status = resp.status;
    let len = resp.body.len();
    let mut out = tiny_http::Response::from_data(if method == "HEAD" {
        Vec::new()
    } else {
        resp.body
    })
    .with_status_code(status);
    for (k, v) in &resp.headers {
        if let Ok(h) = tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()) {
            out.add_header(h);
        }
    }
    let _ = rq.respond(out);
    if !st.settings.quiet {
        eprintln!(
            "{} {ip} {method} {} {status} {len}B {}ms",
            utc_now(),
            log_path(path),
            t0.elapsed().as_millis()
        );
    }
}

#[cfg(test)]
mod tests;

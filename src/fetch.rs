//! Fetching subscription URLs over HTTP(S).
//!
//! Used by the CLI (`submorph https://... -t mihomo`) and by `submorph serve`.
//! The server turns on [`FetchOptions::block_private`], which makes every
//! connection go only to public addresses: the host is resolved here, every
//! address is checked, and the connection is made to the checked addresses
//! (so a DNS answer cannot change between the check and the connect).
//! Redirects are followed by hand so each hop is checked the same way.
//!
//! [`convert_sources`] also downloads the proxy providers a target cannot
//! read, so their nodes are written into the output (see
//! [`crate::ConvertOptions::proxy_provider_contents`]); provider URLs go
//! through the same guard, with the provider's `header`. `file` providers
//! are read only when [`FetchOptions::provider_dir`] is set (the CLI sets
//! it, the server never does).
//!
//! ```no_run
//! use submorph::fetch::{FetchOptions, convert_sources, fetch};
//!
//! let mut opts = FetchOptions::default();
//! opts.block_private = true;
//! let sub = fetch("https://example.com/sub", &opts)?;
//! let out = convert_sources(&[&sub.body], "sing-box", &Default::default(), &opts)?;
//! println!("{}", out.output);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::diag::{Diagnostics, Kind};
use crate::value::Value;

/// Default `User-Agent`: exactly what mihomo sends (see
/// [`crate::user_agents`]). Many providers pick the format by user agent;
/// mihomo's gets the full YAML (groups, rules, DNS) where they offer it.
pub const DEFAULT_USER_AGENT: &str = crate::user_agents::CLIENTS[0].user_agent;

/// How to fetch.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FetchOptions {
    /// `User-Agent` header; see [`crate::user_agents`] for the strings
    /// clients send.
    pub user_agent: String,
    /// Whole-request timeout, per hop.
    pub timeout: Duration,
    /// Largest body accepted, after decompression.
    pub max_bytes: usize,
    /// Redirects followed at most.
    pub max_redirects: u32,
    /// Refuse loopback, private, link-local, metadata and other
    /// non-public addresses (on for the server, off for the CLI).
    pub block_private: bool,
    /// Further request headers. A `User-Agent` here replaces
    /// [`user_agent`](Self::user_agent); a header [`sendable_header`]
    /// refuses is not sent. [`fetch_proxy_providers`] sets a provider's
    /// `header` here.
    pub headers: Vec<(String, String)>,
    /// Where `file` proxy providers are read from, as mihomo's home
    /// directory (`-d`): a relative `path` is taken from here, and a path
    /// outside it is refused, as mihomo refuses it. `None` (the default)
    /// reads no local files.
    pub provider_dir: Option<PathBuf>,
}

impl Default for FetchOptions {
    fn default() -> Self {
        FetchOptions {
            user_agent: DEFAULT_USER_AGENT.to_string(),
            timeout: Duration::from_secs(20),
            max_bytes: 16 << 20,
            max_redirects: 5,
            block_private: false,
            headers: Vec::new(),
            provider_dir: None,
        }
    }
}

/// A fetched body and the headers worth passing on.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Fetched {
    /// The response body, decompressed.
    pub body: Vec<u8>,
    /// The URL after redirects.
    pub final_url: String,
    /// `subscription-userinfo` (traffic and expiry).
    pub userinfo: Option<String>,
    /// `content-disposition` (often carries the profile name).
    pub content_disposition: Option<String>,
    /// `profile-update-interval` (hours).
    pub update_interval: Option<String>,
    /// `profile-web-page-url`.
    pub web_page_url: Option<String>,
}

/// Why a fetch failed.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum FetchError {
    /// Not an http(s) URL, or no host.
    BadUrl(String),
    /// The host resolves only to addresses the guard refuses.
    Blocked(String),
    /// The server answered with an error status.
    Status(u16),
    /// The body is over [`FetchOptions::max_bytes`] (the limit).
    TooLarge(usize),
    /// More than [`FetchOptions::max_redirects`] redirects.
    TooManyRedirects,
    /// DNS, connect, TLS or read failure, or a timeout.
    Network(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchError::BadUrl(m) => write!(f, "bad URL: {m}"),
            FetchError::Blocked(m) => write!(f, "blocked: {m}"),
            FetchError::Status(s) => write!(f, "the server answered HTTP {s}"),
            FetchError::TooLarge(n) => write!(f, "the response is over the {n} byte limit"),
            FetchError::TooManyRedirects => f.write_str("too many redirects"),
            FetchError::Network(m) => write!(f, "network error: {m}"),
        }
    }
}

impl std::error::Error for FetchError {}

/// Whether `ip` is a globally routable unicast address. Everything else
/// (loopback, private, CGNAT, link-local including cloud metadata
/// 169.254.169.254, multicast, documentation, benchmarking, reserved, and
/// IPv6 forms that embed such an IPv4 address) is refused by the guard.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0                                   // "this network"
        || a == 10                             // private
        || a == 127                            // loopback
        || (a == 100 && (64..128).contains(&b)) // CGNAT
        || (a == 169 && b == 254)              // link-local, cloud metadata
        || (a == 172 && (16..32).contains(&b)) // private
        || (a == 192 && b == 0 && c == 0)      // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2)      // TEST-NET-1
        || (a == 192 && b == 88 && c == 99)    // 6to4 relay anycast
        || (a == 192 && b == 168)              // private
        || (a == 198 && (b == 18 || b == 19))  // benchmarking
        || (a == 198 && b == 51 && c == 100)   // TEST-NET-2
        || (a == 203 && b == 0 && c == 113)    // TEST-NET-3
        || a >= 224) // multicast, reserved, broadcast
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let s = ip.segments();
    if ip.is_unspecified() || ip.is_loopback() {
        return false;
    }
    // IPv4-compatible (deprecated) ::a.b.c.d
    if s[..6] == [0; 6] {
        return false;
    }
    // NAT64 64:ff9b::/96 and 64:ff9b:1::/48 embed an IPv4 address
    if s[0] == 0x64 && s[1] == 0xff9b {
        let v4 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return is_public_v4(v4);
    }
    // 6to4 2002::/16 embeds an IPv4 address
    if s[0] == 0x2002 {
        let v4 = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
        return is_public_v4(v4);
    }
    !((s[0] & 0xfe00) == 0xfc00          // unique local fc00::/7
        || (s[0] & 0xffc0) == 0xfe80     // link-local fe80::/10
        || (s[0] & 0xffc0) == 0xfec0     // site-local (deprecated)
        || (s[0] & 0xff00) == 0xff00     // multicast
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x2001 && s[1] < 0x0200)  // Teredo, ORCHID, benchmarking...
        || s[0] == 0x0100 && s[1..4] == [0; 3]) // discard-only 100::/64
}

/// Checks that `raw` is an http(s) URL with a host and returns it parsed.
pub fn check_url(raw: &str) -> Result<url::Url, FetchError> {
    let u = url::Url::parse(raw.trim()).map_err(|e| FetchError::BadUrl(e.to_string()))?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return Err(FetchError::BadUrl(format!(
            "only http and https are allowed, not {}",
            u.scheme()
        )));
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err(FetchError::BadUrl("the URL has no host".into()));
    }
    if !u.username().is_empty() || u.password().is_some() {
        // Kept simple and explicit: credentials belong in the path or query
        // the provider gave, not in userinfo the server would log or forward.
        return Err(FetchError::BadUrl(
            "user:password@ in the URL is not supported".into(),
        ));
    }
    Ok(u)
}

/// Resolves `netloc` (`host:port`), keeping only addresses the guard allows.
fn resolve(netloc: &str, block_private: bool) -> std::io::Result<Vec<SocketAddr>> {
    let all: Vec<SocketAddr> = netloc.to_socket_addrs()?.collect();
    if !block_private {
        return Ok(all);
    }
    let ok: Vec<SocketAddr> = all
        .iter()
        .copied()
        .filter(|a| is_public_ip(a.ip()))
        .collect();
    if ok.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{netloc} resolves only to private or reserved addresses"),
        ));
    }
    Ok(ok)
}

fn header(r: &ureq::Response, name: &str) -> Option<String> {
    r.header(name).map(str::to_string)
}

/// Why a request header is not sent, or `None` when it is. Not sent:
/// `Host` (the URL names the host; Go's HTTP client, which mihomo uses,
/// ignores it too), the framing and hop-by-hop headers HTTP/1.1 leaves to
/// the connection (`Content-Length`, `Transfer-Encoding`, `Connection`,
/// `Keep-Alive`, `TE`, `Trailer`, `Upgrade`, `Proxy-*`), and
/// `Accept-Encoding` (submorph asks only for what it can decode).
pub fn sendable_header(name: &str) -> Option<&'static str> {
    let n = name.to_ascii_lowercase();
    match n.as_str() {
        "host" => Some("the request goes to the host the URL names"),
        "accept-encoding" => Some("submorph asks only for the encodings it can decode"),
        "content-length" | "transfer-encoding" | "trailer" => {
            Some("a request without a body has no framing to set")
        }
        "connection" | "keep-alive" | "te" | "upgrade" => {
            Some("it is about the connection, which submorph manages")
        }
        _ if n.starts_with("proxy-") => Some("it is meant for a proxy, and none is used"),
        _ => None,
    }
}

/// Headers Go's HTTP client (and so mihomo) drops when a redirect leaves
/// the original host and its subdomains.
const SENSITIVE: &[&str] = &["authorization", "www-authenticate", "cookie", "cookie2"];

/// Whether `to` is `from` or one of its subdomains (Go's rule for keeping
/// credentials across a redirect).
fn same_site(from: &str, to: &str) -> bool {
    let (from, to) = (from.to_ascii_lowercase(), to.to_ascii_lowercase());
    to == from || to.ends_with(&format!(".{from}"))
}

/// Fetches `url`, following redirects and enforcing the limits.
pub fn fetch(url: &str, o: &FetchOptions) -> Result<Fetched, FetchError> {
    let block = o.block_private;
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(o.timeout)
        .user_agent(&o.user_agent)
        .resolver(move |netloc: &str| resolve(netloc, block))
        .build();
    let mut current = check_url(url)?;
    let origin = current.host_str().unwrap_or_default().to_string();
    // several values of one header are sent as one line, which HTTP treats
    // the same (RFC 9110, 5.3); cookies are joined the way RFC 6265 asks
    let mut headers: Vec<(String, String)> = Vec::new();
    for (k, v) in o
        .headers
        .iter()
        .filter(|(k, _)| sendable_header(k).is_none())
    {
        match headers.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(k)) {
            Some((n, joined)) => {
                let sep = if n.eq_ignore_ascii_case("cookie") {
                    "; "
                } else {
                    ", "
                };
                joined.push_str(sep);
                joined.push_str(v);
            }
            None => headers.push((k.clone(), v.clone())),
        }
    }
    for _ in 0..=o.max_redirects {
        let crossed = !same_site(&origin, current.host_str().unwrap_or_default());
        let mut rq = agent.request_url("GET", &current);
        for (k, v) in &headers {
            if !(crossed && SENSITIVE.contains(&k.to_ascii_lowercase().as_str())) {
                rq = rq.set(k, v);
            }
        }
        let res = match rq.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => return Err(FetchError::Status(code)),
            Err(ureq::Error::Transport(t)) => {
                let msg = t.to_string();
                if msg.contains("private or reserved addresses") {
                    return Err(FetchError::Blocked(format!(
                        "{} resolves only to private or reserved addresses",
                        current.host_str().unwrap_or("")
                    )));
                }
                return Err(FetchError::Network(msg));
            }
        };
        if (300..400).contains(&res.status()) {
            let loc = res
                .header("location")
                .ok_or(FetchError::Status(res.status()))?;
            let next = current
                .join(loc)
                .map_err(|e| FetchError::BadUrl(format!("redirect: {e}")))?;
            current = check_url(next.as_str())?;
            continue;
        }
        if let Some(len) = res
            .header("content-length")
            .and_then(|l| l.parse::<usize>().ok())
            && len > o.max_bytes
        {
            return Err(FetchError::TooLarge(o.max_bytes));
        }
        let mut out = Fetched {
            final_url: current.to_string(),
            userinfo: header(&res, "subscription-userinfo"),
            content_disposition: header(&res, "content-disposition"),
            update_interval: header(&res, "profile-update-interval"),
            web_page_url: header(&res, "profile-web-page-url"),
            body: Vec::new(),
        };
        res.into_reader()
            .take(o.max_bytes as u64 + 1)
            .read_to_end(&mut out.body)
            .map_err(|e| FetchError::Network(e.to_string()))?;
        if out.body.len() > o.max_bytes {
            return Err(FetchError::TooLarge(o.max_bytes));
        }
        return Ok(out);
    }
    Err(FetchError::TooManyRedirects)
}

/// A subscription fetch that failed: which URL, as which User-Agent, and why.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct FailedFetch {
    /// Index into the URLs.
    pub url: usize,
    /// Index into the User-Agents.
    pub agent: usize,
    /// What went wrong.
    pub error: FetchError,
}

/// What [`fetch_each_lenient`] got: each URL's answers, and the fetches as
/// a later User-Agent that failed and were left out.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Answers {
    /// Each URL's distinct answers, in the order of the User-Agents. The
    /// first is always the first User-Agent's answer.
    pub answers: Vec<Vec<Fetched>>,
    /// The fetches as a User-Agent other than the first that failed, in URL
    /// then User-Agent order. Their answers are not in
    /// [`answers`](Self::answers); report them as warnings.
    pub skipped: Vec<FailedFetch>,
}

/// Fetches every URL once per User-Agent in `agents` and gives each URL's
/// answers in the order of `agents`. An answer identical to an earlier
/// answer for the same URL is left out: the provider does not tell those
/// clients apart, so it adds nothing. With one agent this is [`fetch`] for
/// each URL.
///
/// The URLs are fetched at the same time, but each URL's User-Agents one
/// after another, the first first: the requests carry the same subscription
/// token, and a provider that limits how often one token is fetched would
/// refuse requests sent together.
///
/// The first User-Agent's answer is the subscription: when it fails, so
/// does the call (the first such URL is reported). A later User-Agent only
/// adds its client's form of the nodes, so when its fetch fails (a provider
/// answering `429 Too Many Requests` to a second request, say) its answer is
/// left out and the failure is listed in [`Answers::skipped`]. Nothing is
/// retried.
pub fn fetch_each_lenient(
    urls: &[&str],
    agents: &[String],
    o: &FetchOptions,
) -> Result<Answers, FailedFetch> {
    let mut out = Answers::default();
    for (u, row) in fetch_rows(urls, agents, o, true).into_iter().enumerate() {
        let mut answers: Vec<Fetched> = Vec::new();
        for (a, r) in row.into_iter().enumerate() {
            match r {
                Ok(f) => {
                    if answers.iter().all(|g| g.body != f.body) {
                        answers.push(f);
                    }
                }
                Err(error) if a == 0 => {
                    return Err(FailedFetch {
                        url: u,
                        agent: a,
                        error,
                    });
                }
                Err(error) => out.skipped.push(FailedFetch {
                    url: u,
                    agent: a,
                    error,
                }),
            }
        }
        out.answers.push(answers);
    }
    Ok(out)
}

/// [`fetch_each_lenient`], failing on any failed fetch instead of leaving
/// a later User-Agent's answer out: the first failure in URL then agent
/// order is returned, and a URL's later User-Agents are not fetched once
/// one of its fetches fails.
pub fn fetch_each(
    urls: &[&str],
    agents: &[String],
    o: &FetchOptions,
) -> Result<Vec<Vec<Fetched>>, FailedFetch> {
    let mut out = Vec::with_capacity(urls.len());
    for (u, row) in fetch_rows(urls, agents, o, false).into_iter().enumerate() {
        let mut answers: Vec<Fetched> = Vec::new();
        for (a, r) in row.into_iter().enumerate() {
            let f = r.map_err(|error| FailedFetch {
                url: u,
                agent: a,
                error,
            })?;
            if answers.iter().all(|g| g.body != f.body) {
                answers.push(f);
            }
        }
        out.push(answers);
    }
    Ok(out)
}

/// Each URL's fetches, one per User-Agent in order, the URLs at the same
/// time and each URL's User-Agents one after another. A URL stops at its
/// first User-Agent's failure, and at any failure unless `past_later`.
fn fetch_rows(
    urls: &[&str],
    agents: &[String],
    o: &FetchOptions,
    past_later: bool,
) -> Vec<Vec<Result<Fetched, FetchError>>> {
    let row = |url: &str| {
        let mut row = Vec::with_capacity(agents.len());
        for agent in agents {
            let mut o = o.clone();
            o.user_agent.clone_from(agent);
            let r = fetch(url, &o);
            let stop = r.is_err() && (row.is_empty() || !past_later);
            row.push(r);
            if stop {
                break;
            }
        }
        row
    };
    std::thread::scope(|s| {
        let hs: Vec<_> = urls.iter().map(|&url| s.spawn(move || row(url))).collect();
        hs.into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    vec![Err(FetchError::Network("fetch thread panicked".into()))]
                })
            })
            .collect()
    })
}

/// Most proxy providers downloaded for one conversion; the rest are
/// reported and left to the target.
pub const MAX_PROXY_PROVIDERS: usize = 16;
/// Provider downloads run at once.
const PROVIDER_FETCHES_AT_ONCE: usize = 8;

/// Downloads the `http` proxy providers in `cfg` that `target` cannot read
/// itself, as [`crate::ConvertOptions::proxy_provider_contents`], each with
/// its `header` (a `User-Agent` there replaces [`FetchOptions::user_agent`],
/// as in mihomo). With [`FetchOptions::provider_dir`] set, `file` providers
/// are read from there too. A provider that cannot be loaded is reported in
/// `d` and stays for the target to report.
pub fn fetch_proxy_providers(
    cfg: &crate::Config,
    target: &dyn crate::Target,
    o: &FetchOptions,
    d: &mut Diagnostics,
) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut wanted = Vec::new();
    for (name, v, kind) in
        crate::proxy_providers::to_load(cfg, &|k| target.reads_proxy_providers(k))
    {
        let loc = format!("proxy-provider {name:?}");
        match kind.as_str() {
            "http" => {
                let Some(url) = v.get("url").and_then(Value::as_string) else {
                    continue;
                };
                let mut po = o.clone();
                po.headers.extend(provider_headers(v, &loc, d));
                wanted.push((name, url, po));
            }
            "file" => {
                if let Some(dir) = &o.provider_dir {
                    match read_file_provider(v, dir, o.max_bytes) {
                        Ok(body) => out.push((name.to_string(), body)),
                        Err(e) => d.warn(
                            Kind::Unsupported,
                            loc,
                            Some("path"),
                            format!("could not be read ({e})"),
                        ),
                    }
                }
            }
            _ => {}
        }
    }
    for (name, ..) in wanted.iter().skip(MAX_PROXY_PROVIDERS) {
        d.warn(
            Kind::Unsupported,
            format!("proxy-provider {name:?}"),
            None,
            format!("not downloaded: at most {MAX_PROXY_PROVIDERS} proxy providers are downloaded for one conversion"),
        );
    }
    wanted.truncate(MAX_PROXY_PROVIDERS);
    for batch in wanted.chunks(PROVIDER_FETCHES_AT_ONCE) {
        let results: Vec<Result<Fetched, FetchError>> = std::thread::scope(|s| {
            let hs: Vec<_> = batch
                .iter()
                .map(|(_, url, po)| s.spawn(move || fetch(url, po)))
                .collect();
            hs.into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        Err(FetchError::Network("fetch thread panicked".into()))
                    })
                })
                .collect()
        });
        for ((name, ..), r) in batch.iter().zip(results) {
            match r {
                Ok(f) => out.push((name.to_string(), f.body)),
                Err(e) => d.warn(
                    Kind::Unsupported,
                    format!("proxy-provider {name:?}"),
                    Some("url"),
                    format!("could not be downloaded ({e})"),
                ),
            }
        }
    }
    out
}

/// A provider's `header` (mihomo: a map of names to lists of values) as
/// request headers. A header that cannot or must not be sent is reported.
fn provider_headers(v: &Value, loc: &str, d: &mut Diagnostics) -> Vec<(String, String)> {
    let Some(h) = v.get("header") else {
        return Vec::new();
    };
    let Some(map) = h.as_map() else {
        d.warn(
            Kind::FieldDropped,
            loc,
            Some("header"),
            "not a mapping of header names to lists of values; not sent",
        );
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, vals) in map {
        let field = format!("header.{k}");
        let valid_name = !k.is_empty()
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        if !valid_name {
            d.warn(
                Kind::FieldDropped,
                loc,
                Some(&field),
                "not a valid header name; not sent",
            );
            continue;
        }
        if let Some(why) = sendable_header(k) {
            d.info(
                Kind::FieldDropped,
                loc,
                Some(&field),
                format!("not sent: {why}"),
            );
            continue;
        }
        let list = match vals {
            Value::Seq(items) => items.iter().filter_map(Value::as_string).collect(),
            other => other.as_string().into_iter().collect::<Vec<_>>(),
        };
        for val in list {
            if val.chars().any(|c| c.is_control() && c != '\t') {
                d.warn(
                    Kind::FieldDropped,
                    loc,
                    Some(&field),
                    "a value with a line break or control character cannot be sent; not sent",
                );
                continue;
            }
            out.push((k.clone(), val));
        }
    }
    out
}

/// `path` with `.` and `..` worked out without touching the disk, as Go's
/// `filepath.Clean` does (which mihomo's path check relies on).
fn clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(c);
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// Reads a `file` provider the way mihomo does (`constant/path.go`
/// `Resolve` and `IsSafePath`): a relative `path` is taken from `dir`, and a
/// path that ends up outside `dir` is refused.
fn read_file_provider(v: &Value, dir: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let raw = v
        .get("path")
        .and_then(Value::as_string)
        .filter(|p| !p.is_empty())
        .ok_or("it has no `path`")?;
    let dir = clean(dir);
    let path = clean(&dir.join(&raw));
    if !path.starts_with(&dir) {
        return Err(format!(
            "{raw:?} is outside {}, the directory providers are read from; mihomo refuses such a path too",
            dir.display()
        ));
    }
    let f = std::fs::File::open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut body = Vec::new();
    f.take(max_bytes as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if body.len() > max_bytes {
        return Err(format!(
            "{} is over the {max_bytes} byte limit",
            path.display()
        ));
    }
    Ok(body)
}

/// [`crate::convert_sources`], downloading the proxy providers the target
/// cannot read first, so their nodes are part of the output.
pub fn convert_sources(
    inputs: &[&[u8]],
    target: &str,
    opts: &crate::ConvertOptions,
    o: &FetchOptions,
) -> Result<crate::Converted, crate::ConvertError> {
    let t = crate::target_by_id(target)
        .ok_or_else(|| crate::ConvertError::UnknownTarget(target.to_string()))?;
    let (cfg, mut d) = crate::parse_sources(inputs, opts)?;
    let fetched = fetch_proxy_providers(&cfg, t.as_ref(), o, &mut d);
    if fetched.is_empty() {
        return Ok(crate::convert_config(&cfg, d, t.as_ref(), opts));
    }
    let mut opts = opts.clone();
    opts.proxy_provider_contents.extend(fetched);
    Ok(crate::convert_config(&cfg, d, t.as_ref(), &opts))
}

/// Parsed `subscription-userinfo`: `upload=..; download=..; total=..; expire=..`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct UserInfo {
    /// Bytes uploaded.
    pub upload: u64,
    /// Bytes downloaded.
    pub download: u64,
    /// Traffic allowance in bytes.
    pub total: u64,
    /// Expiry as a Unix timestamp (seconds).
    pub expire: Option<u64>,
}

impl UserInfo {
    /// Reads a header value; `None` when it has no known field.
    ///
    /// ```
    /// # #[cfg(feature = "fetch")] {
    /// let u = submorph::fetch::UserInfo::parse("upload=1; download=2; total=10; expire=0").unwrap();
    /// assert_eq!((u.upload, u.download, u.total, u.expire), (1, 2, 10, None));
    /// # }
    /// ```
    pub fn parse(s: &str) -> Option<UserInfo> {
        let mut u = UserInfo::default();
        let mut any = false;
        for part in s.split(';') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            let v = v.trim();
            // Some panels send floats; keep the integer part.
            let n = v.split('.').next().unwrap_or("").parse::<u64>().ok();
            match (k.trim().to_ascii_lowercase().as_str(), n) {
                ("upload", Some(n)) => u.upload = n,
                ("download", Some(n)) => u.download = n,
                ("total", Some(n)) => u.total = n,
                ("expire", Some(n)) if n > 0 => u.expire = Some(n),
                _ => continue,
            }
            any = true;
        }
        any.then_some(u)
    }

    /// Several subscriptions merged: traffic adds up, the earliest expiry wins.
    pub fn sum(list: &[UserInfo]) -> Option<UserInfo> {
        let first = *list.first()?;
        Some(list[1..].iter().fold(first, |a, b| UserInfo {
            upload: a.upload.saturating_add(b.upload),
            download: a.download.saturating_add(b.download),
            total: a.total.saturating_add(b.total),
            expire: match (a.expire, b.expire) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (x, y) => x.or(y),
            },
        }))
    }

    /// The `subscription-userinfo` header value.
    pub fn header_value(&self) -> String {
        let mut s = format!(
            "upload={}; download={}; total={}",
            self.upload, self.download, self.total
        );
        if let Some(e) = self.expire {
            s.push_str(&format!("; expire={e}"));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn private_and_reserved_addresses_are_not_public() {
        for s in [
            "0.0.0.0",
            "10.1.2.3",
            "127.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "192.0.0.8",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
        ] {
            assert!(!is_public_ip(ip(s)), "{s} should be blocked");
        }
    }

    #[test]
    fn public_addresses_are_allowed() {
        for s in [
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "2400:cb00::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::",
        ] {
            assert!(is_public_ip(ip(s)), "{s} should be allowed");
        }
    }

    #[test]
    fn urls_are_checked() {
        assert!(check_url("https://example.com/sub?token=x").is_ok());
        assert!(check_url("http://example.com").is_ok());
        for bad in [
            "file:///etc/passwd",
            "gopher://example.com",
            "ftp://example.com",
            "javascript:alert(1)",
            "https://user:pw@example.com/",
            "not a url",
            "http://",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn guarded_resolution_refuses_loopback_literals_and_names() {
        assert!(resolve("127.0.0.1:80", true).is_err());
        assert!(resolve("[::1]:80", true).is_err());
        assert!(resolve("localhost:80", true).is_err());
        assert!(resolve("169.254.169.254:80", true).is_err());
        assert!(resolve("127.0.0.1:80", false).is_ok());
        assert_eq!(resolve("1.1.1.1:443", true).unwrap().len(), 1);
    }

    /// Answers every request with `answer(request head)`, once per connection.
    fn serve(answer: impl Fn(&str) -> String + Send + 'static) -> std::net::SocketAddr {
        use std::io::Write;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let _ = s.write_all(answer(&head).as_bytes());
            }
        });
        addr
    }

    fn ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn headers_are_sent_and_credentials_stay_on_their_site() {
        // echoes the headers that matter back as the body
        let b = serve(|head| {
            let keep: Vec<&str> = head
                .lines()
                .filter(|l| {
                    ["authorization", "cookie", "x-token", "user-agent", "host:"]
                        .iter()
                        .any(|k| l.starts_with(k))
                })
                .collect();
            ok(&keep.join("|"))
        });
        let a = serve(move |_| {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: http://localhost:{}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                b.port()
            )
        });
        let o = FetchOptions {
            headers: vec![
                ("Authorization".into(), "Bearer t".into()),
                ("Cookie".into(), "a=1".into()),
                ("cookie".into(), "b=2".into()),
                ("X-Token".into(), "x".into()),
                ("X-Token".into(), "y".into()),
                ("User-Agent".into(), "custom/1".into()),
                ("Host".into(), "evil.example.com".into()),
                ("Transfer-Encoding".into(), "chunked".into()),
            ],
            ..FetchOptions::default()
        };
        let same = String::from_utf8(fetch(&format!("http://{b}/"), &o).unwrap().body).unwrap();
        assert_eq!(
            same,
            format!(
                "host: {b}|authorization: bearer t|cookie: a=1; b=2|x-token: x, y|user-agent: custom/1"
            )
        );
        // redirected to another host: like Go's client, no credentials
        let moved = String::from_utf8(fetch(&format!("http://{a}/"), &o).unwrap().body).unwrap();
        assert_eq!(
            moved,
            format!(
                "host: localhost:{}|x-token: x, y|user-agent: custom/1",
                b.port()
            )
        );
        assert!(same_site("example.com", "sub.example.com"));
        assert!(!same_site("example.com", "badexample.com"));
    }

    /// What [`limiting_server`] saw: each request's path and User-Agent in
    /// the order they arrived, whether two requests for one path were ever
    /// in flight together, and the most requests in flight at once.
    #[derive(Default)]
    struct Seen {
        order: Vec<(String, String)>,
        in_flight: Vec<String>,
        same_path_overlap: bool,
        most_at_once: usize,
    }

    /// Answers every path after a short wait, `429` to a User-Agent that
    /// contains `limited` and the same body to everyone else, one thread
    /// per connection so overlapping requests show.
    fn limiting_server() -> (String, std::sync::Arc<std::sync::Mutex<Seen>>) {
        use std::io::Write;
        use std::sync::{Arc, Mutex};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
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
                    let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let ua = head
                        .lines()
                        .find_map(|l| l.strip_prefix("user-agent: "))
                        .unwrap_or("")
                        .to_string();
                    {
                        let mut g = seen.lock().unwrap();
                        g.same_path_overlap |= g.in_flight.contains(&path);
                        g.in_flight.push(path.clone());
                        g.most_at_once = g.most_at_once.max(g.in_flight.len());
                        g.order.push((path.clone(), ua.clone()));
                    }
                    std::thread::sleep(Duration::from_millis(150));
                    seen.lock().unwrap().in_flight.retain(|p| *p != path);
                    let answer = if ua.contains("limited") {
                        "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else {
                        ok(&format!(
                            "trojan://pw@{}.example.com:443#N\n",
                            path.trim_matches('/')
                        ))
                    };
                    let _ = s.write_all(answer.as_bytes());
                });
            }
        });
        (format!("http://{addr}"), seen)
    }

    #[test]
    fn each_url_is_fetched_as_its_agents_one_after_another() {
        let (base, seen) = limiting_server();
        let (a, b) = (format!("{base}/a"), format!("{base}/b"));
        let agents: Vec<String> = ["one", "two", "three"].map(String::from).to_vec();
        let got = fetch_each_lenient(&[&a, &b], &agents, &FetchOptions::default()).unwrap();
        // every client got the same answer: one each
        assert_eq!(got.answers.len(), 2);
        assert!(got.answers.iter().all(|x| x.len() == 1));
        assert!(got.skipped.is_empty());
        let g = seen.lock().unwrap();
        assert!(!g.same_path_overlap, "{:?}", g.order);
        // the two URLs went at the same time
        assert_eq!(g.most_at_once, 2, "{:?}", g.order);
        for path in ["/a", "/b"] {
            let uas: Vec<&str> = g
                .order
                .iter()
                .filter(|(p, _)| p == path)
                .map(|(_, ua)| ua.as_str())
                .collect();
            assert_eq!(uas, ["one", "two", "three"], "{path}");
        }
    }

    #[test]
    fn a_later_agent_refused_is_left_out_and_the_first_one_refused_fails() {
        let (base, seen) = limiting_server();
        let url = format!("{base}/a");
        let o = FetchOptions::default();
        let agents: Vec<String> = ["one", "limited", "three"].map(String::from).to_vec();
        let got = fetch_each_lenient(&[&url], &agents, &o).unwrap();
        assert_eq!(got.answers.len(), 1);
        assert_eq!(got.answers[0].len(), 1);
        assert_eq!(got.answers[0][0].body, b"trojan://pw@a.example.com:443#N\n");
        assert_eq!(
            got.skipped,
            [FailedFetch {
                url: 0,
                agent: 1,
                error: FetchError::Status(429)
            }]
        );
        // the third client was still asked
        assert_eq!(seen.lock().unwrap().order.len(), 3);
        // fetch_each fails on it, and asks no further
        seen.lock().unwrap().order.clear();
        let e = fetch_each(&[&url], &agents, &o).unwrap_err();
        assert_eq!((e.url, e.agent, e.error), (0, 1, FetchError::Status(429)));
        assert_eq!(seen.lock().unwrap().order.len(), 2);
        // the first client's answer is the subscription
        seen.lock().unwrap().order.clear();
        let agents: Vec<String> = ["limited", "one"].map(String::from).to_vec();
        let e = fetch_each_lenient(&[&url], &agents, &o).unwrap_err();
        assert_eq!((e.url, e.agent, e.error), (0, 0, FetchError::Status(429)));
        assert_eq!(seen.lock().unwrap().order.len(), 1);
    }

    #[test]
    fn provider_headers_are_read_like_mihomo_and_unsafe_ones_reported() {
        let (v, _) = crate::yaml::parse(
            "header:\n  X-Token: [a, b]\n  User-Agent: ua/1\n  Host: [evil]\n  Proxy-Authorization: [x]\n  'bad name': [x]\n  X-Bad: [\"a\\r\\nInjected: 1\"]\n",
            crate::yaml::Limits::default(),
        )
        .unwrap();
        let mut d = Diagnostics::default();
        let h = provider_headers(&v, "p", &mut d);
        assert_eq!(
            h,
            [
                ("X-Token".to_string(), "a".to_string()),
                ("X-Token".into(), "b".into()),
                ("User-Agent".into(), "ua/1".into())
            ]
        );
        let fields: Vec<&str> = d.items.iter().filter_map(|x| x.field.as_deref()).collect();
        assert_eq!(
            fields,
            [
                "header.Host",
                "header.Proxy-Authorization",
                "header.bad name",
                "header.X-Bad"
            ]
        );
    }

    #[test]
    fn file_providers_resolve_like_mihomo() {
        let dir = std::env::temp_dir().join(format!("submorph-fp-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("p")).unwrap();
        std::fs::write(dir.join("p/n.txt"), "x").unwrap();
        let prov = |path: &str| Value::Map(vec![("path".into(), Value::str(path))]);
        assert_eq!(
            read_file_provider(&prov("./p/n.txt"), &dir, 16),
            Ok(b"x".to_vec())
        );
        assert_eq!(
            read_file_provider(&prov("p/../p/n.txt"), &dir, 16),
            Ok(b"x".to_vec())
        );
        let abs = dir.join("p/n.txt");
        assert_eq!(
            read_file_provider(&prov(abs.to_str().unwrap()), &dir, 16),
            Ok(b"x".to_vec())
        );
        for outside in ["../n.txt", "p/../../n.txt", "/etc/hostname"] {
            let e = read_file_provider(&prov(outside), &dir, 16).unwrap_err();
            assert!(e.contains("mihomo refuses"), "{outside}: {e}");
        }
        assert!(
            read_file_provider(&prov("p/n.txt"), &dir, 0)
                .unwrap_err()
                .contains("limit")
        );
        assert!(
            read_file_provider(&Value::Map(vec![]), &dir, 16)
                .unwrap_err()
                .contains("no `path`")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn userinfo_parses_and_sums() {
        let a = UserInfo::parse("upload=10; download=20; total=100; expire=2000").unwrap();
        let b = UserInfo::parse("upload=1;download=2.5;total=50;expire=1000").unwrap();
        assert_eq!(a.total, 100);
        assert_eq!(b.download, 2);
        let s = UserInfo::sum(&[a, b]).unwrap();
        assert_eq!(
            s.header_value(),
            "upload=11; download=22; total=150; expire=1000"
        );
        assert!(UserInfo::parse("garbage").is_none());
        let no_exp = UserInfo::parse("upload=1; download=1; total=0; expire=0").unwrap();
        assert_eq!(no_exp.expire, None);
    }
}

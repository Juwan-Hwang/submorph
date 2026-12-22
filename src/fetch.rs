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
//! through the same guard.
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
use std::time::Duration;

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
}

impl Default for FetchOptions {
    fn default() -> Self {
        FetchOptions {
            user_agent: DEFAULT_USER_AGENT.to_string(),
            timeout: Duration::from_secs(20),
            max_bytes: 16 << 20,
            max_redirects: 5,
            block_private: false,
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
    for _ in 0..=o.max_redirects {
        let res = match agent.request_url("GET", &current).call() {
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
#[derive(Debug)]
#[non_exhaustive]
pub struct FailedFetch {
    /// Index into the URLs.
    pub url: usize,
    /// Index into the User-Agents.
    pub agent: usize,
    /// What went wrong.
    pub error: FetchError,
}

/// Fetches every URL once per User-Agent in `agents`, all at once, and
/// gives each URL's answers in the order of `agents`. An answer identical to
/// an earlier answer for the same URL is left out: the provider does not
/// tell those clients apart, so it adds nothing. With one agent this is
/// [`fetch`] for each URL. Stops at the first failure, in URL then agent
/// order.
pub fn fetch_each(
    urls: &[&str],
    agents: &[String],
    o: &FetchOptions,
) -> Result<Vec<Vec<Fetched>>, FailedFetch> {
    let jobs: Vec<(usize, usize)> = (0..urls.len())
        .flat_map(|u| (0..agents.len()).map(move |a| (u, a)))
        .collect();
    let results: Vec<Result<Fetched, FetchError>> = std::thread::scope(|s| {
        let hs: Vec<_> = jobs
            .iter()
            .map(|&(u, a)| {
                let mut o = o.clone();
                o.user_agent.clone_from(&agents[a]);
                let url = urls[u];
                s.spawn(move || fetch(url, &o))
            })
            .collect();
        hs.into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err(FetchError::Network("fetch thread panicked".into())))
            })
            .collect()
    });
    let mut out: Vec<Vec<Fetched>> = vec![Vec::new(); urls.len()];
    for ((u, a), r) in jobs.into_iter().zip(results) {
        let f = r.map_err(|error| FailedFetch {
            url: u,
            agent: a,
            error,
        })?;
        if out[u].iter().all(|g| g.body != f.body) {
            out[u].push(f);
        }
    }
    Ok(out)
}

/// Most proxy providers downloaded for one conversion; the rest are
/// reported and left to the target.
pub const MAX_PROXY_PROVIDERS: usize = 16;
/// Provider downloads run at once.
const PROVIDER_FETCHES_AT_ONCE: usize = 8;

/// Downloads the `http` proxy providers in `cfg` that `target` cannot read
/// itself, as [`crate::ConvertOptions::proxy_provider_contents`]. A failed
/// download is reported in `d`; that provider stays for the target to report.
pub fn fetch_proxy_providers(
    cfg: &crate::Config,
    target: &dyn crate::Target,
    o: &FetchOptions,
    d: &mut crate::Diagnostics,
) -> Vec<(String, Vec<u8>)> {
    let mut wanted = crate::proxy_providers::to_fetch(cfg, &|k| target.reads_proxy_providers(k));
    for (name, _) in wanted.iter().skip(MAX_PROXY_PROVIDERS) {
        d.warn(
            crate::Kind::Unsupported,
            format!("proxy-provider {name:?}"),
            None,
            format!("not downloaded: at most {MAX_PROXY_PROVIDERS} proxy providers are downloaded for one conversion"),
        );
    }
    wanted.truncate(MAX_PROXY_PROVIDERS);
    let mut out = Vec::new();
    for batch in wanted.chunks(PROVIDER_FETCHES_AT_ONCE) {
        let results: Vec<Result<Fetched, FetchError>> = std::thread::scope(|s| {
            let hs: Vec<_> = batch
                .iter()
                .map(|(_, url)| s.spawn(move || fetch(url, o)))
                .collect();
            hs.into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        Err(FetchError::Network("fetch thread panicked".into()))
                    })
                })
                .collect()
        });
        for ((name, _), r) in batch.iter().zip(results) {
            match r {
                Ok(f) => out.push((name.clone(), f.body)),
                Err(e) => d.warn(
                    crate::Kind::Unsupported,
                    format!("proxy-provider {name:?}"),
                    Some("url"),
                    format!("could not be downloaded ({e})"),
                ),
            }
        }
    }
    out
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

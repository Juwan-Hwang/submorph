//! Stash and original Clash / Clash Premium YAML output.
//!
//! Both clients read a Clash-style YAML file, so they reuse the mihomo
//! renderer ([`mihomo::render_with`]) with a [`Profile`] that first adapts the
//! IR to what the client can express and then renames the keys it spells
//! differently. The capability tables below follow the clients' own docs:
//!
//! - Stash: <https://stash.wiki/en/proxy-protocols/proxy-types>,
//!   <https://stash.wiki/en/proxy-protocols/proxy-groups>,
//!   <https://stash.wiki/en/proxy-protocols/dialer-proxy>,
//!   <https://stash.wiki/en/proxy-protocols/proxy-providers>,
//!   <https://stash.wiki/en/rules/rule-types>, <https://stash.wiki/en/rules/rule-set>,
//!   <https://stash.wiki/en/features/dns-server>,
//!   <https://stash.wiki/en/configuration/example-config>.
//! - Clash (open source core plus the Premium features):
//!   <https://en.clash.wiki/configuration/configuration-reference.html>,
//!   <https://en.clash.wiki/configuration/outbound.html>,
//!   <https://en.clash.wiki/configuration/rules.html>,
//!   <https://en.clash.wiki/premium/rule-providers.html>,
//!   <https://en.clash.wiki/premium/script-shortcuts.html>,
//!   <https://en.clash.wiki/premium/tun-device.html>.
//!
//! Anything not carried over gets a diagnostic naming the item, why, and what
//! to do instead.

use std::collections::HashSet;

use crate::ConvertOptions;
use crate::diag::{Diagnostics, Kind, group_loc, proxy_loc, rule_loc};
use crate::model::*;
use crate::output::mihomo::{self, Profile};
use crate::value::{Map, Value, get, set, take};

/// Which Clash-family client is being written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    /// Stash (iOS, tvOS, macOS).
    Stash,
    /// The original Clash core, with Clash Premium features (rule providers,
    /// SCRIPT shortcuts, TUN).
    Clash,
}

impl Flavor {
    fn client(self) -> &'static str {
        match self {
            Flavor::Stash => "Stash",
            Flavor::Clash => "Clash",
        }
    }
}

/// Stash profile for the shared renderer.
pub const STASH: Profile = Profile {
    prepare: Some(prepare_stash),
    finish: Some(finish_stash),
};

/// Original Clash / Clash Premium profile for the shared renderer.
pub const CLASH: Profile = Profile {
    prepare: Some(prepare_clash),
    finish: Some(finish_clash),
};

/// Renders Stash YAML.
pub fn render_stash(cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
    mihomo::render_with(cfg, opts, d, &STASH)
}

/// Renders original Clash / Clash Premium YAML.
pub fn render_clash(cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
    mihomo::render_with(cfg, opts, d, &CLASH)
}

fn prepare_stash(cfg: &mut Config, opts: &ConvertOptions, d: &mut Diagnostics) {
    prepare(cfg, opts, d, Flavor::Stash)
}

fn prepare_clash(cfg: &mut Config, opts: &ConvertOptions, d: &mut Diagnostics) {
    prepare(cfg, opts, d, Flavor::Clash)
}

const HC_URL: &str = "https://www.gstatic.com/generate_204";
const HC_INTERVAL: u64 = 300;

fn prepare(cfg: &mut Config, opts: &ConvertOptions, d: &mut Diagnostics, f: Flavor) {
    general(cfg, f, d);
    top_level_extra(cfg, f, d);
    tun(cfg, f, d);
    hosts(cfg, f, d);

    // proxies
    let mut direct_groups = Vec::new();
    let mut kept = Vec::new();
    for mut p in std::mem::take(&mut cfg.proxies) {
        if f == Flavor::Clash && matches!(p.protocol, Protocol::Direct) {
            direct_groups.push(direct_group(p, d));
            continue;
        }
        match proxy(&mut p, f, d) {
            Ok(()) => kept.push(p),
            Err(why) => d.error(
                Kind::Unsupported,
                proxy_loc(&p.name),
                None,
                format!("node dropped: {why}"),
            ),
        }
    }
    cfg.proxies = kept;

    proxy_providers(cfg, f, d);
    rule_providers(cfg, f, d);

    if cfg.groups.is_empty() && cfg.rules.is_empty() && opts.add_defaults {
        let (g, r) = crate::output::default_groups(cfg, opts, d);
        cfg.groups = g;
        cfg.rules = r;
    }
    cfg.groups.splice(0..0, direct_groups);
    groups(cfg, f, d);
    detours(cfg, f, d);
    rules(cfg, f, d);
    if !cfg.sub_rules.is_empty() {
        for (name, _) in &cfg.sub_rules {
            d.warn(
                Kind::Unsupported,
                format!("sub-rules {name:?}"),
                None,
                format!(
                    "dropped: {} has no sub-rules; rewrite them as AND rules in the main list",
                    f.client()
                ),
            );
        }
        cfg.sub_rules.clear();
    }
    dns(cfg, f, d);
    if f == Flavor::Clash {
        premium_note(cfg, d);
    }
}

/// Rule providers, SCRIPT and TUN exist only in the Premium core; the
/// open-source core rejects a config that uses them.
fn premium_note(cfg: &Config, d: &mut Diagnostics) {
    let mut uses = Vec::new();
    if cfg
        .general
        .mode
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("script"))
    {
        uses.push("mode: script");
    }
    if !cfg.rule_providers.is_empty() {
        uses.push("rule-providers/RULE-SET");
    }
    if cfg
        .rules
        .iter()
        .any(|r| matches!(&r.matcher, Matcher::Other(t, _) if t == "SCRIPT"))
        || get(&cfg.extra, "script").is_some()
    {
        uses.push("script/SCRIPT");
    }
    if cfg.tun.is_some() {
        uses.push("tun");
    }
    if cfg
        .proxies
        .iter()
        .any(|p| matches!(p.protocol, Protocol::WireGuard(_)))
    {
        uses.push("wireguard");
    }
    if !uses.is_empty() {
        d.info(
            Kind::Approximated,
            "general",
            None,
            format!(
                "this config needs the Clash Premium core ({}); the open-source Clash core rejects it. Use Premium, or the mihomo target",
                uses.join(", ")
            ),
        );
    }
}

// ------------------------------------------------------------ helpers

fn drop_field(d: &mut Diagnostics, loc: &str, field: &str, why: impl Into<String>) {
    d.warn(Kind::FieldDropped, loc, Some(field), why.into());
}

fn drop_field_info(d: &mut Diagnostics, loc: &str, field: &str, why: impl Into<String>) {
    d.info(Kind::FieldDropped, loc, Some(field), why.into());
}

fn lc_in(v: &str, list: &[&str]) -> bool {
    let v = v.to_ascii_lowercase();
    list.contains(&v.as_str())
}

/// Renames a key in place, keeping its position.
fn rename(m: &mut Map, from: &str, to: &str) {
    if let Some(slot) = m.iter_mut().find(|(k, _)| k == from) {
        slot.0 = to.to_string();
    }
}

fn insert_after(m: &mut Map, after: &str, key: &str, v: Value) {
    if m.iter().any(|(k, _)| k == key) {
        return;
    }
    let i = m
        .iter()
        .position(|(k, _)| k == after)
        .map(|i| i + 1)
        .unwrap_or(m.len());
    m.insert(i, (key.to_string(), v));
}

/// Bandwidth such as `50 Mbps`, `1 Gbps`, `100` (Mbps) in whole Mbps.
pub fn mbps(s: &str) -> Option<u64> {
    let s = s.trim();
    let i = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let n: f64 = s[..i].parse().ok()?;
    let unit = s[i..].trim();
    let factor = match unit {
        "" => 1.0,
        "MB/s" | "MBps" => 8.0,
        "GB/s" | "GBps" => 8000.0,
        "KB/s" | "KBps" => 0.008,
        u => match u.to_ascii_lowercase().as_str() {
            "m" | "mb" | "mbps" | "mbit" | "mbit/s" | "mb/s" => 1.0,
            "g" | "gb" | "gbps" | "gbit" | "gbit/s" => 1000.0,
            "k" | "kb" | "kbps" | "kbit" | "kbit/s" => 0.001,
            "b" | "bps" => 0.000_001,
            _ => return None,
        },
    };
    let v = (n * factor).round();
    if v.is_finite() && v >= 0.0 {
        Some((v as u64).max(1))
    } else {
        None
    }
}

/// Built-in policies, as written for the client. `Err` means the client has
/// no equivalent; `Ok((name, note))` carries an approximation note.
fn builtin(name: &str, f: Flavor) -> Option<Result<(String, Option<String>), String>> {
    let up = name.to_ascii_uppercase();
    Some(match (up.as_str(), f) {
        ("DIRECT" | "REJECT", _) => Ok((up, None)),
        ("REJECT-DROP" | "REJECT-NO-DROP" | "REJECT-TINYGIF", Flavor::Stash) => Ok((up, None)),
        ("REJECT-DROP" | "REJECT-NO-DROP" | "REJECT-TINYGIF", Flavor::Clash) => Ok((
            "REJECT".into(),
            Some(format!("Clash has no {up}; REJECT used instead")),
        )),
        ("PASS", _) => Err(format!(
            "{} has no PASS policy (skip to the next rule)",
            f.client()
        )),
        ("COMPATIBLE", _) => Err(format!("{} has no COMPATIBLE policy", f.client())),
        _ => return None,
    })
}

fn regexes(pat: &Option<String>) -> Vec<regex::Regex> {
    pat.as_deref()
        .map(|p| {
            p.split('`')
                .filter(|s| !s.is_empty())
                .filter_map(|s| regex::Regex::new(s).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// mihomo adapter type names, for `exclude-type`.
pub(crate) fn adapter_name(clash_type: &str) -> &'static str {
    match clash_type {
        "ss" => "Shadowsocks",
        "ssr" => "ShadowsocksR",
        "vmess" => "VMess",
        "vless" => "VLESS",
        "trojan" => "Trojan",
        "hysteria" => "Hysteria",
        "hysteria2" => "Hysteria2",
        "tuic" => "TUIC",
        "anytls" => "AnyTLS",
        "wireguard" => "WireGuard",
        "ssh" => "SSH",
        "socks5" => "Socks5",
        "http" => "Http",
        "snell" => "Snell",
        "mieru" => "Mieru",
        "naive" => "Naive",
        "direct" => "Direct",
        _ => "",
    }
}

/// Whether mihomo's `exclude-type` tokens name this node type (by its
/// config name, `ss`, or its adapter name, `Shadowsocks`).
pub(crate) fn type_excluded(clash_type: &str, tokens: &[String]) -> bool {
    tokens.iter().any(|t| {
        t.eq_ignore_ascii_case(clash_type) || t.eq_ignore_ascii_case(adapter_name(clash_type))
    })
}

fn script_shortcuts(cfg: &Config) -> Vec<String> {
    get(&cfg.extra, "script")
        .and_then(|s| s.get("shortcuts"))
        .and_then(Value::as_map)
        .map(|m| m.iter().map(|(k, _)| k.clone()).collect())
        .unwrap_or_default()
}

// ------------------------------------------------------------ general

fn general(cfg: &mut Config, f: Flavor, d: &mut Diagnostics) {
    let g = &mut cfg.general;
    let why_stash = "Stash manages this in the app";
    macro_rules! drop_opt {
        ($field:expr, $key:literal, $why:expr) => {
            if $field.take().is_some() {
                drop_field_info(d, "general", $key, $why);
            }
        };
    }
    match f {
        Flavor::Stash => {
            // Stash keeps the Clash-style `port`, `socks-port`, `allow-lan`,
            // `external-controller` and `secret` keys (seen in provider-made
            // Stash profiles); the rest are not Stash settings.
            drop_opt!(
                g.mixed_port,
                "mixed-port",
                format!("{why_stash}; its HTTP and SOCKS proxy listens on 7890 by default")
            );
            drop_opt!(g.redir_port, "redir-port", why_stash);
            drop_opt!(g.tproxy_port, "tproxy-port", why_stash);
            drop_opt!(g.bind_address, "bind-address", why_stash);
            drop_opt!(g.find_process_mode, "find-process-mode", why_stash);
            drop_opt!(
                g.interface_name,
                "interface-name",
                "Stash has no global outbound interface; set `interface-name` on a direct proxy instead (macOS)"
            );
            drop_opt!(g.routing_mark, "routing-mark", "Stash has no routing marks");
        }
        Flavor::Clash => {
            drop_opt!(
                g.find_process_mode,
                "find-process-mode",
                "Clash has no find-process-mode; process rules always look the process up"
            );
        }
    }
    if let Some(m) = &g.mode {
        let ok: &[&str] = match f {
            Flavor::Stash => &["rule", "global", "direct"],
            Flavor::Clash => &["rule", "global", "direct", "script"],
        };
        if !lc_in(m, ok) {
            drop_field(
                d,
                "general",
                "mode",
                format!(
                    "{} has no mode {m:?}; the default (rule) applies",
                    f.client()
                ),
            );
            g.mode = None;
        }
    }
    if let Some(l) = &g.log_level
        && !lc_in(l, &["silent", "info", "warning", "error", "debug"])
    {
        drop_field_info(
            d,
            "general",
            "log-level",
            format!("unknown log level {l:?}"),
        );
        g.log_level = None;
    }
}

fn top_level_extra(cfg: &mut Config, f: Flavor, d: &mut Diagnostics) {
    let allowed: &[&str] = match f {
        Flavor::Stash => &["http", "cron", "script", "script-providers", "proxy-hosts"],
        Flavor::Clash => &[
            "authentication",
            "external-ui",
            "profile",
            "tunnels",
            "script",
            "ebpf",
        ],
    };
    cfg.extra.retain(|(k, _)| {
        if allowed.contains(&k.as_str()) {
            return true;
        }
        drop_field(
            d,
            "general",
            k,
            format!(
                "{} has no `{k}` setting (mihomo-only); it was left out",
                f.client()
            ),
        );
        false
    });
    if f == Flavor::Clash
        && let Some(Value::Map(s)) = cfg
            .extra
            .iter_mut()
            .find(|(k, _)| k == "script")
            .map(|(_, v)| v)
    {
        s.retain(|(k, _)| {
            let ok = matches!(k.as_str(), "code" | "engine" | "shortcuts");
            if !ok {
                drop_field(d, "script", k, "not a Clash Premium script setting");
            }
            ok
        });
    }
}

fn tun(cfg: &mut Config, f: Flavor, d: &mut Diagnostics) {
    let Some(t) = &mut cfg.tun else { return };
    if f == Flavor::Stash {
        d.info(
            Kind::FieldDropped,
            "tun",
            None,
            "Stash runs as a system VPN and manages TUN itself; the tun block was left out",
        );
        cfg.tun = None;
        return;
    }
    let loc = "tun";
    if let Some(s) = &t.stack {
        match s.to_ascii_lowercase().as_str() {
            "system" | "gvisor" => {}
            "mixed" => {
                d.warn(
                    Kind::Approximated,
                    loc,
                    Some("stack"),
                    "Clash has no mixed stack; system used",
                );
                t.stack = Some("system".into());
            }
            other => {
                drop_field(
                    d,
                    loc,
                    "stack",
                    format!("Clash has no {other:?} stack; the default applies"),
                );
                t.stack = None;
            }
        }
    }
    let why = "not a Clash Premium TUN setting";
    if t.strict_route.take().is_some() {
        drop_field(d, loc, "strict-route", why);
    }
    if t.mtu.take().is_some() {
        drop_field(d, loc, "mtu", why);
    }
    if t.device.take().is_some() {
        drop_field(d, loc, "device", why);
    }
    for (k, v) in [
        ("inet4-address", &mut t.inet4_address),
        ("inet6-address", &mut t.inet6_address),
        ("route-address", &mut t.route_address),
        ("route-exclude-address", &mut t.route_exclude_address),
    ] {
        if !v.is_empty() {
            v.clear();
            drop_field(d, loc, k, why);
        }
    }
    t.extra.retain(|(k, _)| {
        let ok = k == "auto-redir";
        if !ok {
            drop_field(d, loc, k, why);
        }
        ok
    });
}

fn hosts(cfg: &mut Config, f: Flavor, d: &mut Diagnostics) {
    if f == Flavor::Stash {
        return;
    }
    for (k, v) in &mut cfg.hosts {
        if v.len() > 1 {
            d.warn(
                Kind::Approximated,
                format!("hosts {k:?}"),
                None,
                "Clash maps a host to one address; only the first was kept",
            );
            v.truncate(1);
        }
    }
}

// ------------------------------------------------------------ proxies

const SS_COMMON: &[&str] = &[
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "aead_aes_128_gcm",
    "aead_aes_192_gcm",
    "aead_aes_256_gcm",
    "aead_chacha20_poly1305",
    "aead_xchacha20_poly1305",
];
const SS_STASH_ONLY: &[&str] = &[
    "chacha20",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
];
const SS_STREAM: &[&str] = &[
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
];
const SSR_OBFS: &[&str] = &[
    "plain",
    "http_simple",
    "http_post",
    "random_head",
    "tls1.2_ticket_auth",
    "tls1.2_ticket_fastauth",
];
const SSR_PROTOCOL: &[&str] = &[
    "origin",
    "auth_sha1_v4",
    "auth_aes128_md5",
    "auth_aes128_sha1",
    "auth_chain_a",
    "auth_chain_b",
];
const VMESS_CIPHERS: &[&str] = &["auto", "aes-128-gcm", "chacha20-poly1305", "none"];
/// Stash proxy types the IR does not model; kept verbatim.
const STASH_NATIVE: &[&str] = &["juicity", "masque", "tailscale", "trusttunnel"];

fn proxy(p: &mut Proxy, f: Flavor, d: &mut Diagnostics) -> Result<(), String> {
    let loc = proxy_loc(&p.name);
    let client = f.client();
    let stash = f == Flavor::Stash;
    let alt = if stash {
        "mihomo or sing-box"
    } else {
        "mihomo, Stash or sing-box"
    };
    let no_server = p.server.is_empty();
    match &mut p.protocol {
        Protocol::Shadowsocks {
            cipher,
            plugin,
            udp_over_tcp,
            udp_over_tcp_version,
            ..
        } => {
            if !stash && lc_in(cipher, &["none", "plain"]) {
                // Clash's name for the no-encryption cipher is `dummy`
                d.warn(
                    Kind::Approximated,
                    &loc,
                    Some("cipher"),
                    format!("Clash has no cipher {cipher:?}; written as `dummy`, Clash's name for no encryption"),
                );
                *cipher = "dummy".into();
            }
            let ok = lc_in(cipher, SS_COMMON)
                || (stash && lc_in(cipher, SS_STASH_ONLY))
                || (!stash && cipher.eq_ignore_ascii_case("dummy"));
            if !ok {
                return Err(format!(
                    "{client} does not support the Shadowsocks cipher {cipher:?}; use the {alt} target"
                ));
            }
            match plugin {
                None | Some(SsPlugin::Obfs { .. }) => {}
                Some(SsPlugin::V2ray { mode, .. }) => {
                    if !mode.eq_ignore_ascii_case("websocket") {
                        return Err(format!(
                            "{client}'s v2ray-plugin supports websocket mode only, not {mode:?}"
                        ));
                    }
                }
                Some(SsPlugin::ShadowTls { version, .. }) => {
                    if !stash {
                        return Err(format!(
                            "Clash has no shadow-tls plugin; use the {alt} target"
                        ));
                    }
                    if !matches!(version, 2 | 3) {
                        return Err(format!(
                            "Stash supports shadow-tls v2 and v3 only, not v{version}"
                        ));
                    }
                }
                Some(SsPlugin::Other { name, .. }) => {
                    return Err(format!("{client} has no Shadowsocks plugin {name:?}"));
                }
            }
            if !stash {
                if udp_over_tcp.take().is_some() {
                    drop_field(
                        d,
                        &loc,
                        "udp-over-tcp",
                        "Clash has no UDP over TCP for Shadowsocks; UDP goes over plain UDP if the server allows it",
                    );
                }
                if udp_over_tcp_version.take().is_some() {
                    drop_field_info(d, &loc, "udp-over-tcp-version", "Clash has no UDP over TCP");
                }
            }
        }
        Protocol::ShadowsocksR {
            cipher,
            obfs,
            protocol,
            ..
        } => {
            let ciphers_ok = if stash {
                lc_in(cipher, SS_COMMON) || lc_in(cipher, SS_STASH_ONLY)
            } else {
                lc_in(cipher, SS_STREAM)
            };
            if !ciphers_ok {
                return Err(format!(
                    "{client} does not support the ShadowsocksR cipher {cipher:?}"
                ));
            }
            if !lc_in(obfs, SSR_OBFS) {
                return Err(format!(
                    "{client} does not support the ShadowsocksR obfs {obfs:?}"
                ));
            }
            if !lc_in(protocol, SSR_PROTOCOL) {
                return Err(format!(
                    "{client} does not support the ShadowsocksR protocol {protocol:?}"
                ));
            }
        }
        Protocol::Vmess {
            security,
            global_padding,
            authenticated_length,
            packet_encoding,
            ..
        } => {
            if security.eq_ignore_ascii_case("zero") {
                d.warn(
                    Kind::Approximated,
                    &loc,
                    Some("cipher"),
                    format!("{client} has no VMess cipher `zero`; `none` used (no encryption, but the server must accept it)"),
                );
                *security = "none".into();
            } else if !lc_in(security, VMESS_CIPHERS) {
                return Err(format!(
                    "{client} does not support the VMess cipher {security:?}"
                ));
            }
            if global_padding.take().is_some() {
                drop_field(
                    d,
                    &loc,
                    "global-padding",
                    format!("{client} has no VMess global padding"),
                );
            }
            if authenticated_length.take().is_some() {
                drop_field(
                    d,
                    &loc,
                    "authenticated-length",
                    format!("{client} has no VMess authenticated length"),
                );
            }
            if !stash && packet_encoding.take().is_some() {
                drop_field(
                    d,
                    &loc,
                    "packet-encoding",
                    "Clash has no VMess packet encoding (xudp/packetaddr)",
                );
            }
        }
        Protocol::Vless {
            flow, encryption, ..
        } if stash => {
            if let Some(fl) = flow
                && !fl.starts_with("xtls-rprx-")
            {
                return Err(format!("Stash has no VLESS flow {fl:?}"));
            }
            if encryption
                .as_deref()
                .is_some_and(|e| e.is_empty() || e.eq_ignore_ascii_case("none"))
            {
                *encryption = None;
            }
        }
        Protocol::Trojan { .. } | Protocol::Socks5 { .. } => {}
        Protocol::Http { headers, .. } => {
            if !stash && !headers.is_empty() {
                headers.clear();
                drop_field(
                    d,
                    &loc,
                    "headers",
                    "Clash's HTTP proxy cannot send custom headers",
                );
            }
        }
        Protocol::Snell { version, .. } => {
            let max = if stash { 6 } else { 3 };
            if let Some(v) = version
                && !(1..=max).contains(v)
            {
                return Err(format!(
                    "{client} supports Snell v1 to v{max}, not v{v}{}",
                    if stash {
                        ""
                    } else {
                        "; use the Stash or mihomo target"
                    }
                ));
            }
        }
        Protocol::Hysteria {
            up,
            down,
            recv_window_conn,
            recv_window,
            disable_mtu_discovery,
            ..
        } if stash => {
            bandwidth(up, "up", &loc, d);
            bandwidth(down, "down", &loc, d);
            if recv_window_conn.take().is_some() {
                drop_field(
                    d,
                    &loc,
                    "recv-window-conn",
                    "Stash has no Hysteria receive window setting",
                );
            }
            if recv_window.take().is_some() {
                drop_field(
                    d,
                    &loc,
                    "recv-window",
                    "Stash has no Hysteria receive window setting",
                );
            }
            if disable_mtu_discovery.take().is_some() {
                drop_field(
                    d,
                    &loc,
                    "disable-mtu-discovery",
                    "Stash has no such Hysteria setting",
                );
            }
        }
        Protocol::Hysteria2 { up, down, obfs, .. } if stash => {
            if let Some(o) = obfs
                && !lc_in(o, &["salamander", "gecko"])
            {
                return Err(format!(
                    "Stash has no Hysteria2 obfs {o:?} (salamander and gecko only)"
                ));
            }
            bandwidth(up, "up", &loc, d);
            bandwidth(down, "down", &loc, d);
        }
        Protocol::Tuic {
            uuid,
            token,
            udp_relay_mode,
            zero_rtt,
            heartbeat,
            ..
        } if stash => {
            if uuid.is_none() && token.is_none() {
                return Err("TUIC needs a uuid (v5) or a token (v4)".into());
            }
            if udp_relay_mode.take().is_some() {
                drop_field(
                    d,
                    &loc,
                    "udp-relay-mode",
                    "Stash has no TUIC UDP relay mode setting; its default applies",
                );
            }
            if zero_rtt.take().is_some() {
                drop_field(d, &loc, "reduce-rtt", "Stash has no TUIC 0-RTT setting");
            }
            if heartbeat.take().is_some() {
                drop_field(
                    d,
                    &loc,
                    "heartbeat-interval",
                    "Stash has no TUIC heartbeat setting",
                );
            }
        }
        Protocol::AnyTls {
            idle_session_check_interval,
            idle_session_timeout,
            min_idle_session,
            ..
        } if stash => {
            for (k, v) in [
                ("idle-session-check-interval", idle_session_check_interval),
                ("idle-session-timeout", idle_session_timeout),
                ("min-idle-session", min_idle_session),
            ] {
                if v.take().is_some() {
                    drop_field(d, &loc, k, "Stash has no AnyTLS session pool settings");
                }
            }
        }
        Protocol::WireGuard(wg) if stash => {
            let full = wg
                .allowed_ips
                .iter()
                .all(|a| a == "0.0.0.0/0" || a == "::/0");
            if !full {
                drop_field(
                    d,
                    &loc,
                    "allowed-ips",
                    "Stash routes everything sent to a WireGuard proxy through it; use rules to choose what goes there",
                );
            }
            wg.allowed_ips.clear();
            if !wg.extra_peers.is_empty() {
                if wg.public_key.is_empty() || no_server {
                    return Err(
                        "Stash's WireGuard proxy takes one peer, set with server/port/public-key"
                            .into(),
                    );
                }
                drop_field(
                    d,
                    &loc,
                    "peers",
                    "Stash's WireGuard proxy takes one peer; only the first was kept",
                );
                wg.extra_peers.clear();
            }
        }
        Protocol::WireGuard(wg) => {
            // Clash Premium: one peer with ip, ipv6, private-key,
            // public-key, preshared-key, mtu, dns, remote-dns-resolve, udp
            if p.extra.iter().any(|(k, _)| k.starts_with("amnezia")) {
                return Err(
                    "Clash Premium has no AmneziaWG obfuscation, so a plain WireGuard handshake would not reach the server; use the mihomo target".into(),
                );
            }
            let full = wg
                .allowed_ips
                .iter()
                .all(|a| a == "0.0.0.0/0" || a == "::/0");
            if !full {
                drop_field(
                    d,
                    &loc,
                    "allowed-ips",
                    "Clash Premium routes everything sent to a WireGuard proxy through it; use rules to choose what goes there",
                );
            }
            wg.allowed_ips.clear();
            if wg.reserved.take().is_some() {
                drop_field(
                    d,
                    &loc,
                    "reserved",
                    "Clash Premium's WireGuard has no reserved bytes; servers that need them (such as Cloudflare WARP) may refuse it. Use the mihomo, Stash or sing-box target",
                );
            }
            if wg.keepalive.take().is_some() {
                drop_field_info(
                    d,
                    &loc,
                    "persistent-keepalive",
                    "Clash Premium's WireGuard has no keepalive setting",
                );
            }
            if !wg.extra_peers.is_empty() {
                if wg.public_key.is_empty() || no_server {
                    return Err(
                        "Clash Premium's WireGuard proxy takes one peer, set with server/port/public-key"
                            .into(),
                    );
                }
                drop_field(
                    d,
                    &loc,
                    "peers",
                    "Clash Premium's WireGuard proxy takes one peer; only the first was kept",
                );
                wg.extra_peers.clear();
            }
        }
        Protocol::Ssh { .. } if stash => {}
        Protocol::Mieru { transport, .. } if stash => {
            if transport.is_none() {
                d.info(
                    Kind::Repaired,
                    &loc,
                    Some("transport"),
                    "missing; set to TCP",
                );
                *transport = Some("TCP".into());
            }
        }
        Protocol::Direct => {}
        Protocol::Other { kind } if stash && STASH_NATIVE.contains(&kind.as_str()) => {
            // a Stash-native type read from a Stash profile: keep verbatim
            return Ok(());
        }
        Protocol::Naive { .. } => {
            return Err(if stash {
                "Stash has NaiveProxy only in its TestFlight builds so far; use the sing-box target"
                    .into()
            } else {
                format!("{client} has no NaiveProxy proxy; use the sing-box target")
            });
        }
        Protocol::Other { kind } => {
            return Err(format!("{client} has no proxy type {kind:?}"));
        }
        other => {
            return Err(format!(
                "{client} has no {} proxy; use the {alt} target",
                other.clash_type()
            ));
        }
    }
    tls(p, f, d)?;
    transport(p, f)?;
    dial(p, f, d);
    proxy_extra(p, f, d);
    Ok(())
}

/// Reduces a bandwidth to whole Mbps (Stash `up-speed`/`down-speed`).
fn bandwidth(v: &mut Option<String>, field: &str, loc: &str, d: &mut Diagnostics) {
    let Some(s) = v.as_deref() else { return };
    match mbps(s) {
        Some(n) => *v = Some(n.to_string()),
        None => {
            drop_field(
                d,
                loc,
                field,
                format!("bandwidth {s:?} not understood; Stash takes whole Mbps"),
            );
            *v = None;
        }
    }
}

fn tls(p: &mut Proxy, f: Flavor, d: &mut Diagnostics) -> Result<(), String> {
    let loc = proxy_loc(&p.name);
    let ty = p.protocol.clash_type().to_string();
    let client = f.client();
    let stash = f == Flavor::Stash;
    let Some(t) = &mut p.tls else { return Ok(()) };
    if t.reality.is_some() && !(stash && matches!(ty.as_str(), "vless" | "vmess" | "trojan")) {
        return Err(if stash {
            format!("Stash supports Reality on VLESS, VMess and Trojan only, not {ty}")
        } else {
            "Clash has no Reality; use the mihomo, Stash or sing-box target".into()
        });
    }
    if t.utls.is_some() && !(stash && ty == "vless") {
        t.utls = None;
        drop_field(
            d,
            &loc,
            "client-fingerprint",
            if stash {
                "Stash applies a uTLS client fingerprint to VLESS only; the default TLS fingerprint is used"
            } else {
                "Clash has no uTLS client fingerprint; the Go TLS fingerprint is used"
            },
        );
    }
    if !stash && t.cert_fingerprint.take().is_some() {
        drop_field(
            d,
            &loc,
            "fingerprint",
            "Clash cannot pin a certificate fingerprint",
        );
    }
    if t.ech.is_some() {
        let ok = stash
            && match ty.as_str() {
                "trojan" | "vless" | "anytls" | "hysteria" | "hysteria2" | "tuic" => true,
                "vmess" => t.enabled,
                _ => false,
            };
        if !ok {
            t.ech = None;
            drop_field(
                d,
                &loc,
                "ech-opts",
                format!("{client} has no ECH for {ty}; the real SNI is sent in clear"),
            );
        }
    }
    if t.client_cert.take().is_some() | t.client_key.take().is_some() {
        drop_field(
            d,
            &loc,
            "certificate",
            format!("{client} has no TLS client certificates"),
        );
    }
    if !stash {
        if !t.alpn.is_empty() && ty != "trojan" {
            t.alpn.clear();
            drop_field(
                d,
                &loc,
                "alpn",
                format!("Clash sets ALPN on Trojan only, not {ty}"),
            );
        }
        if t.sni.is_some() && ty == "socks5" {
            t.sni = None;
            drop_field(d, &loc, "sni", "Clash's SOCKS5 proxy has no SNI setting");
        }
    }
    Ok(())
}

fn transport(p: &mut Proxy, f: Flavor) -> Result<(), String> {
    let Some(tr) = &p.transport else {
        return Ok(());
    };
    let ty = p.protocol.clash_type();
    let name = match tr {
        Transport::HttpUpgrade { .. } => "httpupgrade",
        other => other.name(),
    };
    let allowed: &[&str] = match (ty, f) {
        ("vmess", _) => &["ws", "h2", "http", "grpc"],
        ("trojan", _) => &["ws", "grpc"],
        ("vless", Flavor::Stash) => &["ws", "h2", "http", "grpc", "xhttp"],
        _ => &[],
    };
    if allowed.contains(&name) {
        Ok(())
    } else {
        Err(format!(
            "{} cannot carry {ty} over the {name} transport",
            f.client()
        ))
    }
}

fn dial(p: &mut Proxy, f: Flavor, d: &mut Diagnostics) {
    let loc = proxy_loc(&p.name);
    let dl = &mut p.dial;
    match f {
        Flavor::Stash => {
            if dl.detour.is_some() && dl.interface.take().is_some() {
                drop_field(
                    d,
                    &loc,
                    "interface-name",
                    "Stash does not allow interface-name together with dialer-proxy; the chain was kept",
                );
            }
            if dl.routing_mark.take().is_some() {
                drop_field(d, &loc, "routing-mark", "Stash has no routing marks");
            }
        }
        Flavor::Clash => {
            if dl.detour.take().is_some() {
                drop_field(
                    d,
                    &loc,
                    "dialer-proxy",
                    "Clash cannot chain a proxy through another one with dialer-proxy; put both in a relay group instead",
                );
            }
        }
    }
    let client = f.client();
    if dl.tfo.take().is_some() {
        drop_field_info(
            d,
            &loc,
            "tfo",
            format!("{client} has no TCP Fast Open setting"),
        );
    }
    if dl.mptcp.take().is_some() {
        drop_field_info(d, &loc, "mptcp", format!("{client} has no MPTCP setting"));
    }
    if dl.ip_version.take().is_some() {
        drop_field(
            d,
            &loc,
            "ip-version",
            format!("{client} has no per-proxy IP version preference"),
        );
    }
}

fn proxy_extra(p: &mut Proxy, f: Flavor, d: &mut Diagnostics) {
    let loc = proxy_loc(&p.name);
    let ty = p.protocol.clash_type().to_string();
    let mut allowed: Vec<&str> = Vec::new();
    if f == Flavor::Stash {
        allowed.extend([
            "benchmark-url",
            "benchmark-timeout",
            "benchmark-disabled",
            "block-quic",
            "udp-nameserver",
        ]);
        allowed.extend(match ty.as_str() {
            "snell" => &["reuse", "mode", "userkey"][..],
            "wireguard" => &["dns"][..],
            "mieru" => &["handshake-mode", "traffic-pattern"][..],
            "hysteria" => &["ecn", "auth"][..],
            "hysteria2" => &["ecn", "fast-open"][..],
            "tuic" => &["ecn", "version"][..],
            _ => &[][..],
        });
    } else if ty == "wireguard" {
        allowed.extend(["dns", "remote-dns-resolve"]);
    }
    let client = f.client();
    p.extra.retain(|(k, _)| {
        if allowed.contains(&k.as_str()) {
            return true;
        }
        drop_field(d, &loc, k, format!("{client} has no `{k}` option for {ty}"));
        false
    });
}

/// Clash has no `direct` proxy type; its docs bind DIRECT to an interface
/// with a select group instead.
fn direct_group(p: Proxy, d: &mut Diagnostics) -> Group {
    let mut extra: Map = Vec::new();
    if let Some(i) = &p.dial.interface {
        extra.push(("interface-name".into(), Value::str(i.clone())));
    }
    if let Some(r) = p.dial.routing_mark {
        extra.push(("routing-mark".into(), Value::int(r as i64)));
    }
    d.info(
        Kind::Approximated,
        proxy_loc(&p.name),
        None,
        "Clash has no direct proxy type; written as a select group holding DIRECT (with its interface/routing mark), as the Clash docs do",
    );
    Group {
        name: p.name,
        kind: GroupKind::Select,
        members: vec!["DIRECT".into()],
        use_providers: Vec::new(),
        url: None,
        interval: None,
        tolerance: None,
        timeout: None,
        lazy: None,
        filter: None,
        exclude_filter: None,
        exclude_type: None,
        include_all: false,
        include_all_proxies: false,
        include_all_providers: false,
        hidden: None,
        icon: None,
        extra,
    }
}

// ------------------------------------------------------------ providers

fn proxy_providers(cfg: &mut Config, f: Flavor, d: &mut Diagnostics) {
    let mut dropped = Vec::new();
    let client = f.client();
    let mut out = Vec::new();
    for (name, v) in std::mem::take(&mut cfg.proxy_providers) {
        let loc = format!("proxy-provider {name:?}");
        let mut m = v.as_map().cloned().unwrap_or_default();
        let ty = take(&mut m, "type")
            .and_then(|t| t.as_string())
            .unwrap_or_else(|| {
                if get(&m, "url").is_some() {
                    "http".into()
                } else {
                    "file".into()
                }
            })
            .to_ascii_lowercase();
        if !matches!(ty.as_str(), "http" | "file") {
            d.error(
                Kind::Unsupported,
                &loc,
                None,
                format!("dropped: {client} has no {ty:?} proxy providers; list its nodes under proxies instead"),
            );
            dropped.push(name);
            continue;
        }
        let mut n: Map = Vec::new();
        if f == Flavor::Clash {
            n.push(("type".into(), Value::str(ty.clone())));
        }
        for k in ["url", "interval", "path", "filter"] {
            if let Some(v) = take(&mut m, k) {
                n.push((k.into(), v));
            }
        }
        let hc = take(&mut m, "health-check");
        match f {
            Flavor::Stash => {
                if let Some(h) = take(&mut m, "headers").or_else(|| take(&mut m, "header")) {
                    n.push(("headers".into(), h));
                }
                for k in ["benchmark-url", "benchmark-timeout"] {
                    if let Some(v) = take(&mut m, k) {
                        n.push((k.into(), v));
                    }
                }
                if let Some(u) = hc.as_ref().and_then(|h| h.get("url")).cloned()
                    && get(&n, "benchmark-url").is_none()
                {
                    d.info(Kind::Approximated, &loc, Some("health-check"), "health-check url written as Stash benchmark-url; its other settings do not apply (Stash tests on its own schedule)");
                    n.push(("benchmark-url".into(), u));
                } else if hc.is_some() {
                    drop_field_info(
                        d,
                        &loc,
                        "health-check",
                        "Stash tests provider nodes on its own schedule",
                    );
                }
            }
            Flavor::Clash => {
                if ty == "http" && get(&n, "path").is_none() {
                    let p = format!("./proxy_providers/{name}.yaml");
                    d.info(
                        Kind::Repaired,
                        &loc,
                        Some("path"),
                        format!("Clash needs a cache path; set to {p}"),
                    );
                    n.push(("path".into(), Value::str(p)));
                }
                if let Some(Value::Map(mut h)) = hc {
                    h.retain(|(k, _)| {
                        let ok = matches!(k.as_str(), "enable" | "interval" | "lazy" | "url");
                        if !ok {
                            drop_field(
                                d,
                                &loc,
                                &format!("health-check.{k}"),
                                "not a Clash health-check setting",
                            );
                        }
                        ok
                    });
                    n.push(("health-check".into(), Value::Map(h)));
                }
            }
        }
        for (k, _) in &m {
            drop_field(
                d,
                &loc,
                k,
                format!("{client} has no `{k}` setting for proxy providers"),
            );
        }
        d.info(
            Kind::Approximated,
            &loc,
            None,
            format!("{client} reads this provider's nodes at run time; nodes of types {client} lacks are skipped by the client"),
        );
        out.push((name, Value::Map(n)));
    }
    cfg.proxy_providers = out;
    if !dropped.is_empty() {
        for g in &mut cfg.groups {
            g.use_providers.retain(|u| {
                let gone = dropped.contains(u);
                if gone {
                    drop_field(
                        d,
                        &group_loc(&g.name),
                        "use",
                        format!("provider {u:?} was dropped"),
                    );
                }
                !gone
            });
        }
    }
}

fn rule_providers(cfg: &mut Config, f: Flavor, d: &mut Diagnostics) {
    let client = f.client();
    cfg.rule_providers.retain_mut(|r| {
        let loc = format!("rule-provider {:?}", r.name);
        if r.proxy.take().is_some() {
            drop_field(d, &loc, "proxy", format!("{client} downloads rule sets directly"));
        }
        let is_mrs = r.format.as_deref() == Some("mrs");
        if !matches!(r.behavior.as_str(), "domain" | "ipcidr" | "classical") {
            d.error(Kind::Unsupported, &loc, None, format!("dropped with the rules that use it: {client} has no {:?} behavior (domain, ipcidr and classical only)", r.behavior));
            return false;
        }
        match f {
            Flavor::Stash => {
                if is_mrs && r.behavior == "classical" {
                    d.error(Kind::Unsupported, &loc, None, "dropped with the rules that use it: MRS rule sets must be domain or ipcidr");
                    return false;
                }
                r.extra.retain(|(k, _)| {
                    let ok = k == "headers";
                    if !ok {
                        drop_field(d, &loc, k, format!("Stash has no `{k}` setting for rule sets"));
                    }
                    ok
                });
            }
            Flavor::Clash => {
                if r.kind == "inline" {
                    d.error(Kind::Unsupported, &loc, None, "dropped with the rules that use it: Clash Premium has no inline rule sets; host the list and point a http provider at it");
                    return false;
                }
                if is_mrs {
                    let yaml = r
                        .url
                        .as_deref()
                        .filter(|u| u.contains("meta-rules-dat"))
                        .and_then(|u| u.strip_suffix(".mrs"))
                        .map(|s| format!("{s}.yaml"));
                    match yaml {
                        Some(u) => {
                            d.info(Kind::Approximated, &loc, Some("format"), format!("Clash cannot read MRS; used the YAML build of the same list: {u}"));
                            r.url = Some(u);
                            r.format = Some("yaml".into());
                            r.path = None;
                        }
                        None => {
                            d.error(Kind::Unsupported, &loc, None, "dropped with the rules that use it: Clash cannot read MRS rule sets and no YAML or text build of this list is known; supply a yaml/text URL");
                            return false;
                        }
                    }
                }
                if r.kind == "http" && r.path.is_none() {
                    let ext = if r.format.as_deref() == Some("text") { "txt" } else { "yaml" };
                    let p = format!("./ruleset/{}.{ext}", r.name);
                    d.info(Kind::Repaired, &loc, Some("path"), format!("Clash needs a cache path; set to {p}"));
                    r.path = Some(p);
                }
                for (k, _) in std::mem::take(&mut r.extra) {
                    drop_field(d, &loc, &k, format!("Clash has no `{k}` setting for rule providers"));
                }
                if r.behavior == "classical" {
                    d.info(Kind::Approximated, &loc, None, "Clash reads this list at run time; lines with rule types Clash lacks (GEOSITE, AND/OR, DOMAIN-REGEX...) make it fail to load the list");
                }
            }
        }
        true
    });
}

// ------------------------------------------------------------ groups

fn groups(cfg: &mut Config, f: Flavor, d: &mut Diagnostics) {
    let nodes: Vec<(String, String)> = cfg
        .proxies
        .iter()
        .map(|p| (p.name.clone(), p.protocol.clash_type().to_string()))
        .collect();
    let providers: Vec<String> = cfg.proxy_providers.iter().map(|(k, _)| k.clone()).collect();
    for g in &mut cfg.groups {
        adapt_group(g, &nodes, &providers, f, d);
    }
    // validate members until stable (a dropped relay group can orphan others)
    let proxy_names: HashSet<String> = nodes.iter().map(|(n, _)| n.clone()).collect();
    loop {
        let names: HashSet<String> = proxy_names
            .iter()
            .cloned()
            .chain(cfg.groups.iter().map(|g| g.name.clone()))
            .collect();
        let mut drop_groups = Vec::new();
        for g in &mut cfg.groups {
            let loc = group_loc(&g.name);
            let had = !g.members.is_empty();
            let mut lost = false;
            let mut out = Vec::new();
            for m in std::mem::take(&mut g.members) {
                if names.contains(&m) {
                    out.push(m);
                    continue;
                }
                match builtin(&m, f) {
                    Some(Ok((b, note))) => {
                        if let Some(n) = note {
                            d.warn(Kind::Approximated, &loc, Some("proxies"), n);
                        }
                        if !out.contains(&b) {
                            out.push(b);
                        }
                    }
                    Some(Err(why)) => {
                        drop_field(d, &loc, "proxies", format!("member {m} removed: {why}"));
                    }
                    None => {
                        lost = true;
                        drop_field(
                            d,
                            &loc,
                            "proxies",
                            format!("member {m:?} does not exist or was dropped"),
                        );
                    }
                }
            }
            g.members = out;
            if lost && g.kind == GroupKind::Relay {
                d.error(Kind::Unsupported, &loc, None, "relay group dropped: one of its hops was dropped, so the chain cannot be built");
                drop_groups.push(g.name.clone());
                continue;
            }
            if had
                && g.members.is_empty()
                && g.use_providers.is_empty()
                && !g.include_all
                && !g.include_all_proxies
                && !g.include_all_providers
            {
                d.warn(
                    Kind::Approximated,
                    &loc,
                    None,
                    "group has no usable members left; DIRECT added so it still loads",
                );
                g.members.push("DIRECT".into());
            }
        }
        if drop_groups.is_empty() {
            break;
        }
        cfg.groups.retain(|g| !drop_groups.contains(&g.name));
    }
}

fn adapt_group(
    g: &mut Group,
    nodes: &[(String, String)],
    providers: &[String],
    f: Flavor,
    d: &mut Diagnostics,
) {
    let loc = group_loc(&g.name);
    let client = f.client();
    match &mut g.kind {
        GroupKind::LoadBalance { strategy } => {
            if let Some(s) = strategy
                && !lc_in(s, &["consistent-hashing", "round-robin"])
            {
                d.warn(Kind::Approximated, &loc, Some("strategy"), format!("{client} has no {s:?} strategy; consistent-hashing used (keeps a site on one node)"));
                *strategy = Some("consistent-hashing".into());
            }
        }
        GroupKind::Other(t) if f == Flavor::Stash && t.eq_ignore_ascii_case("smart") => {}
        GroupKind::Other(t) => {
            d.warn(
                Kind::Approximated,
                &loc,
                Some("type"),
                format!("{client} has no {t:?} group; converted to select"),
            );
            g.kind = GroupKind::Select;
        }
        _ => {}
    }
    if g.timeout.take().is_some() {
        drop_field_info(
            d,
            &loc,
            "timeout",
            match f {
                Flavor::Stash => "Stash has no group timeout; set benchmark-timeout on the proxies",
                Flavor::Clash => "Clash has no group timeout",
            },
        );
    }
    let tested = matches!(
        g.kind,
        GroupKind::UrlTest | GroupKind::Fallback | GroupKind::LoadBalance { .. }
    );
    match f {
        Flavor::Stash => {
            if let Some(t) = &g.exclude_type {
                let mapped: Vec<String> = t
                    .split('|')
                    .map(|x| {
                        let x = x.trim();
                        match x.to_ascii_lowercase().as_str() {
                            "ss" => "Shadowsocks".to_string(),
                            "ssr" => "ShadowsocksR".to_string(),
                            other => {
                                let full = adapter_name(other);
                                if full.is_empty() {
                                    x.to_string()
                                } else {
                                    full.to_string()
                                }
                            }
                        }
                    })
                    .collect();
                let joined = mapped.join("|");
                if &joined != t {
                    d.info(
                        Kind::Repaired,
                        &loc,
                        Some("exclude-type"),
                        format!("Stash takes full protocol names; written as {joined:?}"),
                    );
                    g.exclude_type = Some(joined);
                }
            }
            let allowed = ["ssid-policy", "policy-priority", "use-url"];
            g.extra.retain(|(k, _)| {
                let ok = allowed.contains(&k.as_str());
                if !ok {
                    drop_field(d, &loc, k, format!("Stash has no `{k}` group setting"));
                }
                ok
            });
        }
        Flavor::Clash => {
            if tested {
                if g.url.is_none() {
                    d.info(Kind::Repaired, &loc, Some("url"), format!("Clash requires a test URL for this group; set to {HC_URL} (the mihomo default)"));
                    g.url = Some(HC_URL.into());
                }
                if g.interval.is_none() {
                    d.info(Kind::Repaired, &loc, Some("interval"), format!("Clash requires a test interval for this group; set to {HC_INTERVAL} (the mihomo default)"));
                    g.interval = Some(HC_INTERVAL);
                }
            }
            let filt = regexes(&g.filter);
            let excl = regexes(&g.exclude_filter);
            let excl_types: Vec<String> = g
                .exclude_type
                .as_deref()
                .map(|t| t.split('|').map(|x| x.trim().to_string()).collect())
                .unwrap_or_default();
            let all_nodes = g.include_all || g.include_all_proxies;
            let all_prov = g.include_all || g.include_all_providers;
            if all_nodes {
                let before = g.members.len();
                for (n, _) in nodes {
                    if !g.members.contains(n)
                        && (filt.is_empty() || filt.iter().any(|r| r.is_match(n)))
                    {
                        g.members.push(n.clone());
                    }
                }
                d.info(Kind::Approximated, &loc, Some("include-all"), format!("Clash has no include-all; the {} matching nodes were listed at conversion time", g.members.len() - before));
            }
            if all_prov {
                for p in providers {
                    if !g.use_providers.contains(p) {
                        g.use_providers.push(p.clone());
                    }
                }
                if !all_nodes {
                    d.info(
                        Kind::Approximated,
                        &loc,
                        Some("include-all-providers"),
                        "Clash has no include-all-providers; the providers were listed under `use`",
                    );
                }
            }
            g.include_all = false;
            g.include_all_proxies = false;
            g.include_all_providers = false;
            if !excl.is_empty() || !excl_types.is_empty() {
                g.members
                    .retain(|m| match nodes.iter().find(|(n, _)| n == m) {
                        Some((n, t)) => {
                            !excl.iter().any(|r| r.is_match(n)) && !type_excluded(t, &excl_types)
                        }
                        None => true,
                    });
                let msg = if g.use_providers.is_empty() {
                    "Clash has no exclusion filters; applied to the listed nodes at conversion time"
                        .to_string()
                } else {
                    "Clash has no exclusion filters; applied to the listed nodes only, nodes from providers are not excluded".to_string()
                };
                d.info(Kind::Approximated, &loc, Some("exclude-filter"), msg);
            }
            g.exclude_filter = None;
            g.exclude_type = None;
            let expanded = all_nodes || all_prov || !excl.is_empty() || !excl_types.is_empty();
            if expanded && g.members.is_empty() && g.use_providers.is_empty() {
                d.warn(
                    Kind::Approximated,
                    &loc,
                    Some("include-all"),
                    "include-all/filter matched no nodes at conversion time and there are no providers; DIRECT added so the group still loads. Check the filter, or add nodes or a proxy provider",
                );
                g.members.push("DIRECT".into());
            }
            if g.use_providers.is_empty() {
                g.filter = None;
            }
            if g.hidden.take().is_some() {
                drop_field_info(d, &loc, "hidden", "Clash has no hidden groups");
            }
            if g.icon.take().is_some() {
                drop_field_info(d, &loc, "icon", "Clash has no group icons");
            }
            let allowed = ["disable-udp", "interface-name", "routing-mark"];
            g.extra.retain(|(k, _)| {
                let ok = allowed.contains(&k.as_str());
                if !ok {
                    drop_field(d, &loc, k, format!("Clash has no `{k}` group setting"));
                }
                ok
            });
        }
    }
}

/// Stash fails to load a profile whose dialer-proxy names a missing policy.
fn detours(cfg: &mut Config, f: Flavor, d: &mut Diagnostics) {
    if f != Flavor::Stash {
        return;
    }
    let names: HashSet<String> = cfg
        .proxies
        .iter()
        .map(|p| p.name.clone())
        .chain(cfg.groups.iter().map(|g| g.name.clone()))
        .collect();
    for p in &mut cfg.proxies {
        if let Some(t) = &p.dial.detour
            && !names.contains(t)
        {
            drop_field(
                d,
                &proxy_loc(&p.name),
                "dialer-proxy",
                format!("{t:?} does not exist or was dropped; the proxy now connects directly"),
            );
            p.dial.detour = None;
        }
    }
}

// ------------------------------------------------------------ rules

struct RuleCtx<'a> {
    providers: Vec<String>,
    scripts: Vec<String>,
    /// GEOSITE lists added as rule providers for Clash: (geosite name, provider name).
    geosite: Vec<(String, String)>,
    taken: &'a mut Vec<RuleProvider>,
    notes: Vec<String>,
}

fn rules(cfg: &mut Config, f: Flavor, d: &mut Diagnostics) {
    let policies: HashSet<String> = cfg
        .proxies
        .iter()
        .map(|p| p.name.clone())
        .chain(cfg.groups.iter().map(|g| g.name.clone()))
        .collect();
    let scripts = script_shortcuts(cfg);
    let providers: Vec<String> = cfg.rule_providers.iter().map(|r| r.name.clone()).collect();
    let mut added = Vec::new();
    let mut ctx = RuleCtx {
        providers,
        scripts,
        geosite: Vec::new(),
        taken: &mut added,
        notes: Vec::new(),
    };
    let mut out = Vec::new();
    for (i, r) in std::mem::take(&mut cfg.rules).into_iter().enumerate() {
        let loc = rule_loc(i, &r.raw);
        let target = if matches!(r.matcher, Matcher::SubRule(..)) || policies.contains(&r.target) {
            r.target.clone()
        } else {
            match builtin(&r.target, f) {
                Some(Ok((b, note))) => {
                    if let Some(n) = note {
                        d.warn(Kind::Approximated, &loc, None, n);
                    }
                    b
                }
                Some(Err(why)) => {
                    d.error(
                        Kind::Unsupported,
                        &loc,
                        None,
                        format!("rule dropped: {why}"),
                    );
                    continue;
                }
                None => {
                    d.error(
                        Kind::Unsupported,
                        &loc,
                        None,
                        format!(
                            "rule dropped: its policy {:?} does not exist or was dropped",
                            r.target
                        ),
                    );
                    continue;
                }
            }
        };
        ctx.notes.clear();
        let res = match f {
            Flavor::Stash => stash_matcher(&r.matcher, r.src, &ctx).map(|m| vec![m]),
            Flavor::Clash => clash_matchers(&r.matcher, r.src, &mut ctx),
        };
        match res {
            Ok(ms) => {
                for n in ctx.notes.drain(..) {
                    d.warn(Kind::Approximated, &loc, None, n);
                }
                for m in ms {
                    out.push(Rule {
                        matcher: m,
                        target: target.clone(),
                        no_resolve: r.no_resolve,
                        src: false,
                        raw: r.raw.clone(),
                    });
                }
            }
            Err(why) => d.error(
                Kind::Unsupported,
                &loc,
                None,
                format!("rule dropped: {why}"),
            ),
        }
    }
    cfg.rules = out;
    cfg.rule_providers.extend(added);
}

fn rule_set_ok(n: &str, ctx: &RuleCtx) -> Result<(), String> {
    if ctx.providers.iter().any(|p| p == n) {
        Ok(())
    } else {
        Err(format!("its rule set {n:?} does not exist or was dropped"))
    }
}

fn script_ok(n: &str, ctx: &RuleCtx) -> Result<(), String> {
    if ctx.scripts.iter().any(|s| s == n) {
        Ok(())
    } else {
        Err(format!(
            "SCRIPT shortcut {n:?} is not defined under script.shortcuts"
        ))
    }
}

fn stash_matcher(m: &Matcher, src: bool, ctx: &RuleCtx) -> Result<Matcher, String> {
    use Matcher::*;
    Ok(match m {
        IpCidr(p) if src => Other("SRC-IP".into(), p.clone()),
        Geoip(_) | IpAsn(_) if src => {
            return Err("Stash has no source GEOIP/IP-ASN rules".into());
        }
        Domain(_) | DomainSuffix(_) | DomainKeyword(_) | DomainRegex(_) | DomainWildcard(_)
        | Geosite(_) | Geoip(_) | IpCidr(_) | IpAsn(_) | DstPort(_) | SrcPort(_)
        | ProcessName(_) | ProcessPath(_) | Match => m.clone(),
        // Stash documents the values in lower case
        Network(n) => Network(n.to_ascii_lowercase()),
        RuleSet(n) => {
            rule_set_ok(n, ctx)?;
            m.clone()
        }
        SrcIpCidr(p) => Other("SRC-IP".into(), p.clone()),
        And(v) => And(v
            .iter()
            .map(|x| stash_matcher(x, false, ctx))
            .collect::<Result<_, _>>()?),
        Or(v) => Or(v
            .iter()
            .map(|x| stash_matcher(x, false, ctx))
            .collect::<Result<_, _>>()?),
        Not(x) => Not(Box::new(stash_matcher(x, false, ctx)?)),
        Other(t, p) => match t.as_str() {
            "SCRIPT" => {
                script_ok(p, ctx)?;
                m.clone()
            }
            "PROTOCOL" | "USER-AGENT" | "URL-REGEX" | "SRC-IP" => m.clone(),
            _ => return Err(format!("Stash has no {t} rule")),
        },
        SubRule(..) => return Err("Stash has no SUB-RULE; rewrite it as AND rules".into()),
        ProcessNameRegex(_) | ProcessPathRegex(_) => {
            return Err(
                "Stash has no process regex rules; use PROCESS-NAME with * and ? wildcards".into(),
            );
        }
        other => {
            return Err(format!(
                "Stash has no {} rule",
                mihomo::matcher_text(other)
                    .and_then(|t| t.split(',').next().map(str::to_string))
                    .unwrap_or_default()
            ));
        }
    })
}

fn split_ports(p: &str, ty: &str) -> Result<Vec<String>, String> {
    let parts: Vec<&str> = p
        .split([',', '/'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() || !parts.iter().all(|s| s.parse::<u16>().is_ok()) {
        return Err(format!("Clash's {ty} takes single ports, not {p:?}"));
    }
    Ok(parts.into_iter().map(str::to_string).collect())
}

fn clash_matchers(m: &Matcher, src: bool, ctx: &mut RuleCtx) -> Result<Vec<Matcher>, String> {
    use Matcher::*;
    Ok(match m {
        IpCidr(p) if src => vec![SrcIpCidr(p.clone())],
        Geoip(_) if src => return Err("Clash has no source GEOIP rule".into()),
        Domain(_) | DomainSuffix(_) | DomainKeyword(_) | Geoip(_) | IpCidr(_) | SrcIpCidr(_)
        | ProcessName(_) | ProcessPath(_) | Match => vec![m.clone()],
        RuleSet(n) => {
            rule_set_ok(n, ctx)?;
            vec![m.clone()]
        }
        DstPort(p) => {
            let v = split_ports(p, "DST-PORT")?;
            if v.len() > 1 {
                ctx.notes.push(format!(
                    "split into {} DST-PORT rules (one port each)",
                    v.len()
                ));
            }
            v.into_iter().map(DstPort).collect()
        }
        InPort(p) => {
            // original Clash's name for mihomo IN-PORT
            let v = split_ports(p, "INBOUND-PORT")?;
            if v.len() > 1 {
                ctx.notes.push(format!(
                    "split into {} INBOUND-PORT rules (one port each)",
                    v.len()
                ));
            }
            v.into_iter()
                .map(|x| Other("INBOUND-PORT".into(), x))
                .collect()
        }
        SrcPort(p) => {
            let v = split_ports(p, "SRC-PORT")?;
            if v.len() > 1 {
                ctx.notes.push(format!(
                    "split into {} SRC-PORT rules (one port each)",
                    v.len()
                ));
            }
            v.into_iter().map(SrcPort).collect()
        }
        Geosite(name) => vec![RuleSet(geosite_provider(name, ctx))],
        Or(v) => {
            let mut out = Vec::new();
            for x in v {
                out.extend(clash_matchers(x, false, ctx)?);
            }
            ctx.notes.push(format!(
                "Clash has no OR; split into {} rules with the same policy (same result)",
                out.len()
            ));
            out
        }
        Other(t, p) => match t.as_str() {
            "SCRIPT" => {
                script_ok(p, ctx)?;
                vec![m.clone()]
            }
            "IPSET" => {
                // Clash looks the set up while loading and refuses the whole
                // config when it cannot (non-Linux, no ipset, missing set).
                ctx.notes.push(format!("kept, but Clash only loads it on Linux with an existing ipset named {p:?}; anywhere else the whole config fails to load (\"protocol not supported\"). Remove the rule if that is not the case"));
                vec![m.clone()]
            }
            _ => return Err(format!("Clash has no {t} rule")),
        },
        And(_) | Not(_) => {
            return Err("Clash has no AND/NOT logical rules; use the mihomo or Stash target, or a SCRIPT shortcut (Premium)".into());
        }
        DomainRegex(_) | DomainWildcard(_) => {
            return Err("Clash has no DOMAIN-REGEX/DOMAIN-WILDCARD; put the pattern in a domain rule provider (`*.example.com` wildcards) instead".into());
        }
        SubRule(..) => return Err("Clash has no SUB-RULE".into()),
        other => {
            return Err(format!(
                "Clash has no {} rule",
                mihomo::matcher_text(other)
                    .and_then(|t| t.split(',').next().map(str::to_string))
                    .unwrap_or_default()
            ));
        }
    })
}

/// Clash has no GEOSITE; the same list is loaded as a domain rule provider
/// from MetaCubeX/meta-rules-dat (built from v2fly domain-list-community).
fn geosite_provider(name: &str, ctx: &mut RuleCtx) -> String {
    let lname = name.to_ascii_lowercase();
    if let Some((_, p)) = ctx.geosite.iter().find(|(g, _)| *g == lname) {
        return p.clone();
    }
    let mut pname = format!("geosite-{lname}");
    while ctx.providers.contains(&pname) {
        pname.push('_');
    }
    let url = format!(
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/{lname}.yaml"
    );
    ctx.notes.push(format!(
        "Clash has no GEOSITE; uses rule provider {pname:?} with the same list ({url})"
    ));
    ctx.taken.push(RuleProvider {
        name: pname.clone(),
        kind: "http".into(),
        behavior: "domain".into(),
        format: Some("yaml".into()),
        url: Some(url),
        path: Some(format!("./ruleset/{pname}.yaml")),
        interval: Some(86400),
        proxy: None,
        payload: Vec::new(),
        extra: Vec::new(),
    });
    ctx.providers.push(pname.clone());
    ctx.geosite.push((lname, pname.clone()));
    pname
}

// ------------------------------------------------------------ dns

fn host_is_ip(server: &str) -> bool {
    if server == "system" {
        return false;
    }
    let s = server.split_once("://").map(|(_, r)| r).unwrap_or(server);
    let s = s.split(['/', '#']).next().unwrap_or(s);
    if let Some(rest) = s.strip_prefix('[') {
        return rest
            .split(']')
            .next()
            .is_some_and(|h| h.parse::<std::net::Ipv6Addr>().is_ok());
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    s.rsplit_once(':')
        .is_some_and(|(h, _)| h.parse::<std::net::Ipv4Addr>().is_ok())
}

/// Adapts one DNS server address. `Ok((addr, note))` or `Err(why)`.
fn server(s: &str, f: Flavor, names: &HashSet<String>) -> Result<(String, Option<String>), String> {
    let lower = s.to_ascii_lowercase();
    let scheme = lower.split_once("://").map(|(sc, _)| sc).unwrap_or("");
    let (base, frag) = match s.split_once('#') {
        Some((b, fr)) => (b.to_string(), Some(fr.to_string())),
        None => (s.to_string(), None),
    };
    match f {
        Flavor::Stash => {
            if !matches!(
                scheme,
                "" | "udp" | "tcp" | "tls" | "https" | "quic" | "doq" | "dhcp" | "rcode"
            ) {
                return Err(format!("Stash has no {scheme}:// DNS servers"));
            }
            match frag {
                Some(fr) if fr != "h3=true" => Ok((
                    base,
                    Some(format!(
                        "`#{fr}` removed: Stash only understands `#h3=true` (DNS servers are never routed through proxies)"
                    )),
                )),
                _ => Ok((s.to_string(), None)),
            }
        }
        Flavor::Clash => {
            if lower == "system" {
                return Err("Clash has no `system` DNS server".into());
            }
            if !matches!(scheme, "" | "udp" | "tcp" | "tls" | "https" | "dhcp") {
                return Err(format!(
                    "Clash has no {scheme}:// DNS servers (UDP, TCP, DoT, DoH and DHCP only)"
                ));
            }
            match frag {
                Some(fr) if fr == "h3=true" => Ok((
                    base,
                    Some("Clash has no DNS over HTTP/3; plain DoH used".into()),
                )),
                Some(fr)
                    if fr.contains('=') || names.contains(&fr) || builtin(&fr, f).is_some() =>
                {
                    Ok((
                        base,
                        Some(format!(
                            "`#{fr}` removed: in Clash the part after # names an interface"
                        )),
                    ))
                }
                _ => Ok((s.to_string(), None)),
            }
        }
    }
}

fn servers(
    list: &mut Vec<String>,
    field: &str,
    f: Flavor,
    names: &HashSet<String>,
    ip_only: bool,
    d: &mut Diagnostics,
) {
    let mut out = Vec::new();
    for s in std::mem::take(list) {
        match server(&s, f, names) {
            Ok((a, note)) => {
                let doh = a.to_ascii_lowercase().starts_with("https://");
                if ip_only && f == Flavor::Clash && doh && host_is_ip(&a) {
                    let host = a["https://".len()..]
                        .split(['/', '#'])
                        .next()
                        .unwrap_or_default()
                        .to_string();
                    d.warn(
                        Kind::Approximated,
                        "dns",
                        Some(field),
                        format!("{s:?}: Clash bootstraps with plain DNS only; written as {host:?} (plain DNS to the same server)"),
                    );
                    out.push(host);
                    continue;
                }
                if ip_only
                    && !(f == Flavor::Stash && a == "system")
                    && (!host_is_ip(&a) || (f == Flavor::Clash && doh))
                {
                    drop_field(
                        d,
                        "dns",
                        field,
                        format!(
                            "{s:?} removed: {} needs plain IP servers here (no host names{})",
                            f.client(),
                            if f == Flavor::Clash { ", no DoH" } else { "" }
                        ),
                    );
                    continue;
                }
                if let Some(n) = note {
                    d.warn(
                        Kind::Approximated,
                        "dns",
                        Some(field),
                        format!("{s:?}: {n}"),
                    );
                }
                out.push(a);
            }
            Err(why) => drop_field(d, "dns", field, format!("{s:?} removed: {why}")),
        }
    }
    *list = out;
}

fn dns(cfg: &mut Config, f: Flavor, d: &mut Diagnostics) {
    let names: HashSet<String> = cfg
        .proxies
        .iter()
        .map(|p| p.name.clone())
        .chain(cfg.groups.iter().map(|g| g.name.clone()))
        .collect();
    let providers: Vec<String> = cfg.rule_providers.iter().map(|r| r.name.clone()).collect();
    let Some(dns) = &mut cfg.dns else { return };
    let loc = "dns";
    let client = f.client();
    let stash = f == Flavor::Stash;

    servers(
        &mut dns.default_nameserver,
        "default-nameserver",
        f,
        &names,
        true,
        d,
    );
    servers(&mut dns.nameserver, "nameserver", f, &names, false, d);
    servers(&mut dns.fallback, "fallback", f, &names, false, d);
    if stash {
        servers(
            &mut dns.proxy_server_nameserver,
            "proxy-server-nameserver",
            f,
            &names,
            false,
            d,
        );
    } else if !dns.proxy_server_nameserver.is_empty() {
        dns.proxy_server_nameserver.clear();
        drop_field(
            d,
            loc,
            "proxy-server-nameserver",
            "Clash resolves proxy servers with `nameserver`",
        );
    }
    if !dns.direct_nameserver.is_empty() {
        dns.direct_nameserver.clear();
        drop_field(
            d,
            loc,
            "direct-nameserver",
            format!("{client} has no direct-nameserver; `nameserver` is used"),
        );
    }
    if dns.enable && dns.nameserver.is_empty() && !stash {
        let fill: Vec<String> = if dns.default_nameserver.is_empty() {
            vec!["114.114.114.114".into(), "8.8.8.8".into()]
        } else {
            dns.default_nameserver.clone()
        };
        d.warn(
            Kind::Repaired,
            loc,
            Some("nameserver"),
            format!("Clash needs a nameserver when DNS is on; set to {fill:?}"),
        );
        dns.nameserver = fill;
    }

    let rs_ok = |k: &str| -> bool {
        k.strip_prefix("rule-set:")
            .is_none_or(|x| x.split(',').all(|n| providers.iter().any(|p| p == n)))
    };
    let mut policy = Vec::new();
    for (k, mut v) in std::mem::take(&mut dns.nameserver_policy) {
        let ploc = format!("dns nameserver-policy {k:?}");
        let lk = k.to_ascii_lowercase();
        if !stash && (lk.starts_with("geosite:") || lk.starts_with("rule-set:") || k.contains(','))
        {
            d.warn(
                Kind::Unsupported,
                &ploc,
                None,
                "dropped: Clash's nameserver-policy matches domains only (no geosite:/rule-set:)",
            );
            continue;
        }
        if !rs_ok(&k) {
            d.warn(
                Kind::Unsupported,
                &ploc,
                None,
                "dropped: its rule set does not exist or was dropped",
            );
            continue;
        }
        servers(
            &mut v,
            &format!("nameserver-policy.{k}"),
            f,
            &names,
            false,
            d,
        );
        if v.is_empty() {
            d.warn(
                Kind::Unsupported,
                &ploc,
                None,
                "dropped: none of its servers are usable",
            );
            continue;
        }
        if !stash && v.len() > 1 {
            d.warn(
                Kind::Approximated,
                &ploc,
                None,
                "Clash takes one server per domain; only the first was kept",
            );
            v.truncate(1);
        }
        policy.push((k, v));
    }
    dns.nameserver_policy = policy;

    dns.fake_ip_filter.retain(|e| {
        let l = e.to_ascii_lowercase();
        let keep = if stash {
            rs_ok(e)
        } else {
            !(l.starts_with("geosite:") || l.starts_with("rule-set:"))
        };
        if !keep {
            drop_field(
                d,
                loc,
                "fake-ip-filter",
                format!(
                    "{e:?} removed: {}",
                    if stash {
                        "its rule set does not exist or was dropped"
                    } else {
                        "Clash's fake-ip-filter takes domains only"
                    }
                ),
            );
        }
        keep
    });

    if dns.fake_ip_range6.take().is_some() {
        drop_field(
            d,
            loc,
            "fake-ip-range6",
            format!("{client} has no IPv6 fake-ip range"),
        );
    }
    if let Some(m) = dns.fake_ip_filter_mode.take() {
        drop_field(
            d,
            loc,
            "fake-ip-filter-mode",
            format!(
                "{client} has no fake-ip-filter-mode; the filter always lists domains that get real IPs (mode was {m:?})"
            ),
        );
    }
    if dns.prefer_h3.take().is_some() {
        drop_field_info(d, loc, "prefer-h3", format!("{client} has no prefer-h3"));
    }
    if dns.use_system_hosts.take().is_some() {
        drop_field_info(
            d,
            loc,
            "use-system-hosts",
            format!("{client} has no use-system-hosts"),
        );
    }
    match f {
        Flavor::Stash => {
            if !dns.enable {
                d.warn(
                    Kind::Approximated,
                    loc,
                    Some("enable"),
                    "Stash's DNS cannot be turned off; the settings are kept and used",
                );
            }
            if dns.listen.take().is_some() {
                drop_field_info(
                    d,
                    loc,
                    "listen",
                    "Stash serves DNS inside its VPN; there is no listen address",
                );
            }
            if let Some(m) = dns.enhanced_mode.take()
                && !m.eq_ignore_ascii_case("fake-ip")
            {
                drop_field(
                    d,
                    loc,
                    "enhanced-mode",
                    format!("Stash always answers apps with fake IPs; {m:?} cannot be set"),
                );
            }
            if dns.use_hosts.take().is_some() {
                drop_field_info(d, loc, "use-hosts", "Stash always uses `hosts`");
            }
            if let Some(r) = dns.respect_rules.take()
                && r
            {
                d.warn(
                    Kind::Approximated,
                    loc,
                    Some("respect-rules"),
                    "written as Stash `follow-rule: true` (DNS queries follow the routing rules)",
                );
                set(&mut dns.extra, "follow-rule", Value::bool(true));
            }
        }
        Flavor::Clash => {
            // Both Clash 1.18 and Premium 2023.08.17 reject `redir-host`
            // ("invalid mode"); only fake-ip remains besides the default.
            if let Some(m) = &dns.enhanced_mode
                && !m.eq_ignore_ascii_case("fake-ip")
            {
                if m.eq_ignore_ascii_case("redir-host") {
                    drop_field(
                        d,
                        loc,
                        "enhanced-mode",
                        "Clash removed redir-host and refuses to load a config with it; left out, so DNS answers apps with real IPs (normal mode). Set fake-ip if you need it",
                    );
                } else if !m.eq_ignore_ascii_case("normal") {
                    drop_field(d, loc, "enhanced-mode", format!("Clash has no {m:?} mode"));
                }
                dns.enhanced_mode = None;
            }
            if dns.respect_rules.take().is_some() {
                drop_field(
                    d,
                    loc,
                    "respect-rules",
                    "Clash sends DNS queries directly; they cannot follow rules",
                );
            }
        }
    }
    let allowed: &[&str] = match f {
        Flavor::Stash => &[
            "fallback-filter",
            "skip-cert-verify",
            "user-agent",
            "follow-rule",
            "proxy-server-nameserver-policy",
        ],
        Flavor::Clash => &["fallback-filter", "search-domains"],
    };
    dns.extra.retain_mut(|(k, v)| {
        if !allowed.contains(&k.as_str()) {
            drop_field(d, loc, k, format!("{client} has no dns `{k}` setting"));
            return false;
        }
        if k == "fallback-filter"
            && let Value::Map(ff) = v
        {
            ff.retain(|(fk, _)| {
                let ok = matches!(fk.as_str(), "geoip" | "geoip-code" | "ipcidr" | "domain");
                if !ok {
                    drop_field(d, loc, &format!("fallback-filter.{fk}"), format!("{client}'s fallback-filter has geoip, geoip-code, ipcidr and domain only"));
                }
                ok
            });
        }
        true
    });
}

// ------------------------------------------------------------ finish (Stash key names)

fn finish_stash(cfg: &Config, m: &mut Map) {
    if let Some(Value::Seq(ps)) = m.iter_mut().find(|(k, _)| k == "proxies").map(|(_, v)| v) {
        for (pv, p) in ps.iter_mut().zip(&cfg.proxies) {
            let Value::Map(pm) = pv else { continue };
            stash_proxy_keys(p, pm);
        }
    }
    if let Some(Value::Map(dm)) = m.iter_mut().find(|(k, _)| k == "dns").map(|(_, v)| v) {
        take(dm, "enable");
    }
    if let Some(Value::Map(rp)) = m
        .iter_mut()
        .find(|(k, _)| k == "rule-providers")
        .map(|(_, v)| v)
    {
        for (_, v) in rp.iter_mut() {
            if let Value::Map(pm) = v
                && get(pm, "type").and_then(Value::as_text) != Some("inline")
            {
                // Stash infers remote/local from url and path
                take(pm, "type");
            }
        }
    }
}

fn finish_clash(cfg: &Config, m: &mut Map) {
    if let Some(Value::Seq(ps)) = m.iter_mut().find(|(k, _)| k == "proxies").map(|(_, v)| v) {
        for (pv, p) in ps.iter_mut().zip(&cfg.proxies) {
            if let (Value::Map(pm), Protocol::WireGuard(_)) = (pv, &p.protocol) {
                rename(pm, "pre-shared-key", "preshared-key");
            }
        }
    }
}

fn speed(pm: &mut Map, from: &str, to: &str) {
    if let Some(slot) = pm.iter_mut().find(|(k, _)| k == from) {
        slot.0 = to.to_string();
        if let Some(n) = slot.1.as_u64() {
            slot.1 = Value::int(n as i64);
        }
    }
}

/// Stash spells some mihomo keys differently.
fn stash_proxy_keys(p: &Proxy, pm: &mut Map) {
    rename(pm, "fingerprint", "server-cert-fingerprint");
    match &p.protocol {
        Protocol::Vless { .. } => rename(pm, "servername", "sni"),
        Protocol::Hysteria { .. } => {
            speed(pm, "up", "up-speed");
            speed(pm, "down", "down-speed");
        }
        Protocol::Hysteria2 { .. } => {
            rename(pm, "password", "auth");
            speed(pm, "up", "up-speed");
            speed(pm, "down", "down-speed");
        }
        Protocol::Tuic { uuid, .. } => {
            let v = if uuid.is_some() { 5 } else { 4 };
            insert_after(pm, "port", "version", Value::int(v));
        }
        Protocol::WireGuard(_) => {
            rename(pm, "pre-shared-key", "preshared-key");
            rename(pm, "persistent-keepalive", "keepalive");
        }
        Protocol::Ssh { .. } => rename(pm, "username", "user"),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bandwidth_units() {
        assert_eq!(mbps("50 Mbps"), Some(50));
        assert_eq!(mbps("100"), Some(100));
        assert_eq!(mbps("1 Gbps"), Some(1000));
        assert_eq!(mbps("10 MB/s"), Some(80));
        assert_eq!(mbps("500 Kbps"), Some(1));
        assert_eq!(mbps("fast"), None);
    }

    #[test]
    fn ip_hosts() {
        assert!(host_is_ip("223.5.5.5"));
        assert!(host_is_ip("tls://1.1.1.1:853"));
        assert!(host_is_ip("https://1.1.1.1/dns-query#h3=true"));
        assert!(host_is_ip("[2606:4700::1111]:53"));
        assert!(!host_is_ip("https://dns.alidns.com/dns-query"));
        assert!(!host_is_ip("system"));
    }
}

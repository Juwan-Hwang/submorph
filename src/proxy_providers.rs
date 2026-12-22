//! Proxy providers (mihomo `proxy-providers`) for clients that cannot read
//! them.
//!
//! mihomo, Stash and Clash download a provider's nodes themselves; Loon,
//! Quantumult X and Egern take remote (`http`) node lists. Every other
//! client, and those for the provider kinds they lack, only sees nodes that
//! are written into its config. When submorph has a provider's content (an
//! `inline` provider's `payload`, or a body the caller downloaded into
//! [`ConvertOptions::proxy_provider_contents`], as the CLI and `submorph
//! serve` do), the nodes are added to the config the way mihomo would load
//! them: the provider's `filter`, `exclude-filter`, `exclude-type` and
//! `override` are applied, and every group that uses the provider lists the
//! nodes that pass the group's own filters.
//!
//! A provider whose content submorph does not have stays in the config for
//! the target to report. A group that is then left with nothing but DIRECT
//! is reported here, so a config whose nodes all come from providers does
//! not quietly send everything direct.

use std::borrow::Cow;

use crate::ConvertOptions;
use crate::diag::{Diagnostics, Kind, group_loc};
use crate::model::*;
use crate::output::clash_family::type_excluded;
use crate::value::{Map, Value};

/// How to get a provider's nodes into a config for a client that cannot
/// read providers, for diagnostics.
pub const FETCH_HINT: &str =
    "the submorph CLI and `submorph serve` download proxy providers and write their nodes in";

/// [`FETCH_HINT`] for one provider: a `file` provider is on the disk of the
/// machine the client runs on, which only the CLI can read.
pub fn hint(v: &Value) -> &'static str {
    if kind(v) == "file" {
        "only the submorph CLI reads `file` providers, from the config file's directory or `--home-dir`; `submorph serve` and the web app never read local files"
    } else {
        FETCH_HINT
    }
}

/// A provider's kind: its `type` (`http`, `file` or `inline`), or the kind
/// mihomo infers from its keys when `type` is missing.
pub fn kind(v: &Value) -> String {
    if let Some(t) = v.get("type").and_then(Value::as_string) {
        return t.to_ascii_lowercase();
    }
    if v.get("url").is_some() {
        "http".into()
    } else if v.get("payload").is_some() {
        "inline".into()
    } else {
        "file".into()
    }
}

/// The providers whose content submorph can load for a target that reads
/// the given kinds: `http` and `file` ones it does not read, as `(name,
/// provider, kind)`.
#[cfg_attr(not(feature = "fetch"), allow(dead_code))]
pub fn to_load<'c>(
    cfg: &'c Config,
    reads: &dyn Fn(&str) -> bool,
) -> Vec<(&'c str, &'c Value, String)> {
    cfg.proxy_providers
        .iter()
        .map(|(name, v)| (name.as_str(), v, kind(v)))
        .filter(|(_, _, k)| matches!(k.as_str(), "http" | "file") && !reads(k))
        .collect()
}

fn loc(name: &str) -> String {
    format!("proxy-provider {name:?}")
}

/// mihomo's node filters (`filter`, `exclude-filter`, `exclude-type`), as
/// used on providers and on groups.
#[derive(Default)]
struct NodeFilter {
    keep: Vec<regex::Regex>,
    drop: Vec<regex::Regex>,
    types: Vec<String>,
}

impl NodeFilter {
    /// Reads the three filters; a pattern that does not compile is reported
    /// at `loc` and ignored.
    fn new(
        filter: Option<&str>,
        exclude_filter: Option<&str>,
        exclude_type: Option<&str>,
        loc: &str,
        d: &mut Diagnostics,
    ) -> NodeFilter {
        let mut compile = |pat: Option<&str>, field: &str| -> Vec<regex::Regex> {
            // mihomo splits filters on the backtick character
            pat.unwrap_or_default()
                .split('`')
                .filter(|s| !s.is_empty())
                .filter_map(|s| match regex::Regex::new(s) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        d.warn(
                            Kind::FieldDropped,
                            loc,
                            Some(field),
                            format!("regex not understood ({e}); ignored"),
                        );
                        None
                    }
                })
                .collect()
        };
        NodeFilter {
            keep: compile(filter, "filter"),
            drop: compile(exclude_filter, "exclude-filter"),
            types: exclude_type
                .unwrap_or_default()
                .split('|')
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect(),
        }
    }

    fn keeps(&self, p: &Proxy) -> bool {
        (self.keep.is_empty() || self.keep.iter().any(|r| r.is_match(&p.name)))
            && !self.drop.iter().any(|r| r.is_match(&p.name))
            && !type_excluded(p.protocol.clash_type(), &self.types)
    }
}

/// A provider's `override`, read once and applied to each of its nodes.
#[derive(Default)]
struct Override {
    udp: Option<bool>,
    udp_over_tcp: Option<bool>,
    tfo: Option<bool>,
    mptcp: Option<bool>,
    up: Option<String>,
    down: Option<String>,
    skip_cert_verify: Option<bool>,
    dialer_proxy: Option<String>,
    interface_name: Option<String>,
    routing_mark: Option<u32>,
    ip_version: Option<String>,
    prefix: String,
    suffix: String,
    /// `proxy-name`: regex replacements on the node name, in order.
    rename: Vec<(regex::Regex, String)>,
}

impl Override {
    fn read(m: &Map, loc: &str, d: &mut Diagnostics) -> Override {
        let mut o = Override::default();
        for (k, v) in m {
            let field = format!("override.{k}");
            match k.as_str() {
                "udp" => o.udp = v.as_bool(),
                "udp-over-tcp" => o.udp_over_tcp = v.as_bool(),
                "tfo" => o.tfo = v.as_bool(),
                "mptcp" => o.mptcp = v.as_bool(),
                "up" => o.up = v.as_string(),
                "down" => o.down = v.as_string(),
                "skip-cert-verify" => o.skip_cert_verify = v.as_bool(),
                "dialer-proxy" => o.dialer_proxy = v.as_string(),
                "interface-name" => o.interface_name = v.as_string(),
                "routing-mark" => o.routing_mark = v.as_u64().and_then(|n| u32::try_from(n).ok()),
                "ip-version" => o.ip_version = v.as_string(),
                "additional-prefix" => o.prefix = v.as_string().unwrap_or_default(),
                "additional-suffix" => o.suffix = v.as_string().unwrap_or_default(),
                "proxy-name" => {
                    for e in v.as_seq().into_iter().flatten() {
                        let pat = e.get("pattern").and_then(Value::as_string);
                        let to = e.get("target").and_then(Value::as_string);
                        match pat.as_deref().map(regex::Regex::new) {
                            Some(Ok(r)) => o.rename.push((r, to.unwrap_or_default())),
                            Some(Err(err)) => d.warn(
                                Kind::FieldDropped,
                                loc,
                                Some(&field),
                                format!("regex not understood ({err}); ignored"),
                            ),
                            None => d.warn(
                                Kind::FieldDropped,
                                loc,
                                Some(&field),
                                "entry without `pattern`; ignored",
                            ),
                        }
                    }
                }
                _ => d.warn(
                    Kind::FieldDropped,
                    loc,
                    Some(&field),
                    format!("mihomo has no provider override `{k}`; ignored"),
                ),
            }
        }
        o
    }

    fn apply(&self, p: &mut Proxy) {
        for (r, to) in &self.rename {
            p.name = r.replace_all(&p.name, to.as_str()).into_owned();
        }
        p.name = format!("{}{}{}", self.prefix, p.name, self.suffix);
        if self.udp.is_some() {
            p.udp = self.udp;
        }
        let dial = &mut p.dial;
        set(&mut dial.tfo, &self.tfo);
        set(&mut dial.mptcp, &self.mptcp);
        set(&mut dial.detour, &self.dialer_proxy);
        set(&mut dial.interface, &self.interface_name);
        set(&mut dial.routing_mark, &self.routing_mark);
        set(&mut dial.ip_version, &self.ip_version);
        if let Some(tls) = &mut p.tls {
            set(&mut tls.insecure, &self.skip_cert_verify);
        }
        match &mut p.protocol {
            Protocol::Shadowsocks { udp_over_tcp, .. } => set(udp_over_tcp, &self.udp_over_tcp),
            Protocol::Hysteria { up, down, .. } | Protocol::Hysteria2 { up, down, .. } => {
                set(up, &self.up);
                set(down, &self.down);
            }
            _ => {}
        }
    }
}

fn set<T: Clone>(slot: &mut Option<T>, v: &Option<T>) {
    if v.is_some() {
        slot.clone_from(v);
    }
}

/// A provider's nodes after its own filters and override, or `None` when
/// submorph does not have its content.
fn load(
    name: &str,
    v: &Value,
    kind: &str,
    opts: &ConvertOptions,
    d: &mut Diagnostics,
) -> Option<Vec<Proxy>> {
    let loc = loc(name);
    let (nodes, sub) = if kind == "inline" {
        let mut sub = Diagnostics::default();
        let mut c = Config {
            proxies: crate::input::clash::parse_proxies(
                v.get("payload").unwrap_or(&Value::Null),
                &mut sub,
            ),
            ..Config::default()
        };
        // nothing refers to these nodes yet, so there is nothing to repair
        let _ = crate::input::validate_proxies(&mut c, &mut sub);
        (c.proxies, sub)
    } else {
        let (_, body) = opts
            .proxy_provider_contents
            .iter()
            .find(|(n, _)| n == name)?;
        match crate::parse_bytes(body, &opts.parse) {
            Ok((c, sub)) => (c.proxies, sub),
            Err(e) => {
                d.warn(
                    Kind::Invalid,
                    &loc,
                    None,
                    format!(
                        "its content could not be read ({}); its nodes are not included",
                        e.message
                    ),
                );
                return None;
            }
        }
    };
    // problems inside the provider are reported under its name
    for mut x in sub.items {
        x.location = format!("{loc} {}", x.location);
        d.items.push(x);
    }
    let text = |k: &str| v.get(k).and_then(Value::as_string);
    let filter = NodeFilter::new(
        text("filter").as_deref(),
        text("exclude-filter").as_deref(),
        text("exclude-type").as_deref(),
        &loc,
        d,
    );
    let ov = match v.get("override") {
        Some(Value::Map(o)) => Override::read(o, &loc, d),
        _ => Override::default(),
    };
    Some(
        nodes
            .into_iter()
            .filter(|p| filter.keeps(p))
            .map(|mut p| {
                ov.apply(&mut p);
                p
            })
            .collect(),
    )
}

/// Built-in policies, which do not make a group usable on their own.
fn is_builtin(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "DIRECT"
            | "REJECT"
            | "REJECT-DROP"
            | "REJECT-TINYGIF"
            | "REJECT-NO-DROP"
            | "PASS"
            | "COMPATIBLE"
    )
}

/// Writes into the config the nodes of every provider whose kind `reads`
/// does not accept and whose content submorph has, and reports groups left
/// with only DIRECT by the rest. Borrows `cfg` when nothing changes.
pub fn inline<'c>(
    cfg: &'c Config,
    reads: &dyn Fn(&str) -> bool,
    opts: &ConvertOptions,
    d: &mut Diagnostics,
) -> Cow<'c, Config> {
    let mut loaded: Vec<(String, Vec<Proxy>)> = Vec::new();
    for (name, v) in &cfg.proxy_providers {
        let k = kind(v);
        if reads(&k) {
            continue;
        }
        if let Some(nodes) = load(name, v, &k, opts, d) {
            loaded.push((name.clone(), nodes));
        }
    }
    let cfg = if loaded.is_empty() {
        Cow::Borrowed(cfg)
    } else {
        Cow::Owned(add_nodes(cfg.clone(), loaded, d))
    };
    report_direct_only(&cfg, reads, d);
    cfg
}

fn add_nodes(mut cfg: Config, loaded: Vec<(String, Vec<Proxy>)>, d: &mut Diagnostics) -> Config {
    let own = cfg.proxies.len();
    let mut proxies = std::mem::take(&mut cfg.proxies);
    let mut by_provider: Vec<(String, std::ops::Range<usize>)> = Vec::new();
    for (name, nodes) in loaded {
        let start = proxies.len();
        let n = nodes.len();
        proxies.extend(nodes);
        d.info(
            Kind::Approximated,
            loc(&name),
            None,
            format!("the client cannot read this provider, so its {n} node(s) as of this conversion were written into the config; convert again to pick up changes"),
        );
        cfg.proxy_providers.retain(|(k, _)| *k != name);
        by_provider.push((name, start..proxies.len()));
    }
    crate::names::rename_duplicates(&mut proxies, d);
    let (own_nodes, inlined) = proxies.split_at(own);
    for g in &mut cfg.groups {
        // Targets expand `include-all` over `proxies`, which now hold the
        // provider nodes too: right for `include-all`, which takes both.
        if g.include_all || (g.include_all_proxies && g.include_all_providers) {
            continue;
        }
        let f = group_filter(g);
        let mut touched = false;
        // `include-all-proxies` takes only the config's own nodes: list them
        // when a provider node would otherwise slip in
        if g.include_all_proxies && inlined.iter().any(|p| f.keeps(p)) {
            add_members(g, own_nodes, &f);
            g.include_all_proxies = false;
            touched = true;
        }
        for (name, r) in &by_provider {
            if g.include_all_providers || g.use_providers.contains(name) {
                add_members(g, &proxies[r.clone()], &f);
                touched = true;
            }
        }
        if !touched {
            continue;
        }
        g.use_providers
            .retain(|u| cfg.proxy_providers.iter().any(|(k, _)| k == u));
        if cfg.proxy_providers.is_empty() {
            g.include_all_providers = false;
        }
        // the filters are applied; with no provider and no include-all left
        // they have nothing more to do (and must not touch the members listed
        // by hand)
        if g.use_providers.is_empty() && !g.include_all_providers && !g.include_all_proxies {
            g.filter = None;
            g.exclude_filter = None;
            g.exclude_type = None;
        }
    }
    cfg.proxies = proxies;
    cfg
}

/// Adds the nodes that pass the group's filters to its members.
fn add_members(g: &mut Group, nodes: &[Proxy], f: &NodeFilter) {
    for p in nodes {
        if f.keeps(p) && !g.members.contains(&p.name) {
            g.members.push(p.name.clone());
        }
    }
}

fn group_filter(g: &Group) -> NodeFilter {
    NodeFilter::new(
        g.filter.as_deref(),
        g.exclude_filter.as_deref(),
        g.exclude_type.as_deref(),
        &group_loc(&g.name),
        // a pattern that does not compile is reported by the target, which
        // reads the group's filters too
        &mut Diagnostics::default(),
    )
}

/// Reports each group whose nodes would all come from providers the client
/// cannot read and submorph could not list.
fn report_direct_only(cfg: &Config, reads: &dyn Fn(&str) -> bool, d: &mut Diagnostics) {
    let unread: Vec<(&str, &Value)> = cfg
        .proxy_providers
        .iter()
        .filter(|(_, v)| !reads(&kind(v)))
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    if unread.is_empty() {
        return;
    }
    for g in &cfg.groups {
        let all = g.include_all || g.include_all_providers;
        let missing: Vec<(&str, &Value)> = unread
            .iter()
            .copied()
            .filter(|(p, _)| all || g.use_providers.iter().any(|u| u == p))
            .collect();
        if missing.is_empty() {
            continue;
        }
        let own_nodes = (g.include_all || g.include_all_proxies) && !cfg.proxies.is_empty();
        if own_nodes || g.members.iter().any(|m| !is_builtin(m)) {
            continue;
        }
        let list = missing
            .iter()
            .map(|(p, _)| format!("{p:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        let hint = hint(missing[0].1);
        d.warn(
            Kind::Unsupported,
            group_loc(&g.name),
            Some("use"),
            format!("all its nodes come from proxy provider(s) {list}, which the client cannot read and submorph could not list, so the group is left with only DIRECT and its traffic is not proxied ({hint})"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, kind: &str) -> Value {
        let mut m: Map = vec![
            ("name".into(), Value::str(name)),
            ("type".into(), Value::str(kind)),
            ("server".into(), Value::str("a.example.com")),
            ("port".into(), Value::int(443)),
            ("password".into(), Value::str("pw")),
        ];
        if kind == "ss" {
            m.push(("cipher".into(), Value::str("aes-128-gcm")));
        }
        Value::Map(m)
    }

    #[test]
    fn kinds_are_inferred_like_mihomo() {
        let v = |pairs: Vec<(&str, Value)>| {
            Value::Map(pairs.into_iter().map(|(k, v)| (k.into(), v)).collect())
        };
        assert_eq!(kind(&v(vec![("type", Value::str("HTTP"))])), "http");
        assert_eq!(kind(&v(vec![("url", Value::str("https://x"))])), "http");
        assert_eq!(kind(&v(vec![("payload", Value::Seq(vec![]))])), "inline");
        assert_eq!(kind(&v(vec![("path", Value::str("./p.yaml"))])), "file");
    }

    #[test]
    fn filters_then_override_like_mihomo() {
        let v = crate::yaml::parse(
            r#"
type: inline
filter: "HK|JP"
exclude-filter: "JP 2"
exclude-type: ss
override:
  udp: true
  skip-cert-verify: true
  dialer-proxy: Chain
  additional-prefix: "[P] "
  proxy-name:
    - {pattern: "HK", target: "Hong Kong"}
  bogus: 1
"#,
            crate::yaml::Limits::default(),
        )
        .unwrap()
        .0;
        let mut v = v;
        if let Value::Map(m) = &mut v {
            m.push((
                "payload".into(),
                Value::Seq(vec![
                    node("HK 1", "trojan"),
                    node("JP 1", "trojan"),
                    node("JP 2", "trojan"),
                    node("HK ss", "ss"),
                    node("US 1", "trojan"),
                ]),
            ));
        }
        let mut d = Diagnostics::default();
        let nodes = load("p", &v, "inline", &ConvertOptions::default(), &mut d).unwrap();
        let names: Vec<&str> = nodes.iter().map(|p| p.name.as_str()).collect();
        // the filters see the names the provider gave; the override renames
        assert_eq!(names, ["[P] Hong Kong 1", "[P] JP 1"]);
        assert!(nodes.iter().all(|p| p.udp == Some(true)
            && p.dial.detour.as_deref() == Some("Chain")
            && p.tls.as_ref().unwrap().insecure == Some(true)));
        assert!(
            d.items
                .iter()
                .any(|x| x.field.as_deref() == Some("override.bogus"))
        );
    }

    #[test]
    fn content_is_only_used_for_kinds_the_target_cannot_read() {
        let (cfg, _) = crate::parse(
            "proxy-providers:\n  p: {type: http, url: 'https://example.com/p'}\nproxy-groups:\n  - {name: G, type: select, use: [p]}\nrules:\n  - MATCH,G\n",
            &Default::default(),
        )
        .unwrap();
        let opts = ConvertOptions {
            proxy_provider_contents: vec![(
                "p".into(),
                b"trojan://pw@a.example.com:443#A".to_vec(),
            )],
            ..ConvertOptions::default()
        };
        let mut d = Diagnostics::default();
        assert!(matches!(
            inline(&cfg, &|_| true, &opts, &mut d),
            Cow::Borrowed(_)
        ));
        assert!(d.is_empty());
        assert!(to_load(&cfg, &|k| k == "http").is_empty());
        let wanted = to_load(&cfg, &|_| false);
        assert_eq!(wanted.len(), 1);
        assert_eq!((wanted[0].0, wanted[0].2.as_str()), ("p", "http"));
        let out = inline(&cfg, &|_| false, &opts, &mut d);
        assert_eq!(out.proxies[0].name, "A");
        assert_eq!(out.groups[0].members, ["A"]);
        assert!(out.groups[0].use_providers.is_empty());
        assert!(out.proxy_providers.is_empty());
    }
}

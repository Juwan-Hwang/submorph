//! Helpers shared by the Shadowrocket, Egern and Xray targets: offline group
//! expansion, sub-rule flattening, rule-provider planning and pattern
//! conversion. Shadowrocket and Egern take remote rule lists in the Surge
//! text format only, so the provider planning is the same for both.

use crate::diag::{Diagnostics, Kind, group_loc, rule_loc};
use crate::model::*;

/// Private and special-use ranges that mihomo's `GEOIP,LAN` matches.
pub const LAN_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

/// True for `GEOIP,LAN` / `GEOIP,private`.
pub fn is_lan(code: &str) -> bool {
    code.eq_ignore_ascii_case("lan") || code.eq_ignore_ascii_case("private")
}

/// Group members after mihomo's runtime expansion (`include-all`,
/// `include-all-proxies`, `filter`, `exclude-filter`, `exclude-type`), done
/// offline because neither client can evaluate them on a static node list.
/// As in mihomo, the filters apply to the nodes pulled in by `include-all`
/// (and to providers), never to the members listed under `proxies`.
pub fn expand_members(g: &Group, cfg: &Config, d: &mut Diagnostics) -> Vec<String> {
    let mut members: Vec<String> = g.members.clone();
    let mut added: Vec<String> = Vec::new();
    if g.include_all || g.include_all_proxies {
        for p in &cfg.proxies {
            if !members.contains(&p.name) && !added.contains(&p.name) {
                added.push(p.name.clone());
            }
        }
    }
    let compile = |pat: &Option<String>, field: &str, d: &mut Diagnostics| -> Vec<regex::Regex> {
        let Some(pat) = pat else { return Vec::new() };
        // mihomo splits filters on the backtick character
        pat.split('`')
            .filter(|s| !s.is_empty())
            .filter_map(|s| match regex::Regex::new(s) {
                Ok(r) => Some(r),
                Err(e) => {
                    d.warn(
                        Kind::FieldDropped,
                        group_loc(&g.name),
                        Some(field),
                        format!("regex not understood ({e}); ignored"),
                    );
                    None
                }
            })
            .collect()
    };
    let filt = compile(&g.filter, "filter", d);
    let excl = compile(&g.exclude_filter, "exclude-filter", d);
    let excl_types: Vec<String> = g
        .exclude_type
        .as_deref()
        .map(|t| {
            t.split('|')
                .map(|x| x.trim().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    added.retain(|m| {
        let Some(p) = cfg.proxies.iter().find(|p| &p.name == m) else {
            return true;
        };
        (filt.is_empty() || filt.iter().any(|r| r.is_match(&p.name)))
            && !excl.iter().any(|r| r.is_match(&p.name))
            && !excl_types.iter().any(|t| t == p.protocol.clash_type())
    });
    members.extend(added);
    members
}

/// One rule ready for rendering: the original index (for diagnostics), the
/// matcher and the target. `SUB-RULE` entries are flattened into `AND` rules.
pub struct FlatRule {
    pub index: usize,
    pub raw: String,
    pub matcher: Matcher,
    pub target: String,
    pub no_resolve: bool,
}

/// Flattens sub-rules and stops at the first `MATCH` (later rules are
/// unreachable in mihomo too and are reported).
pub fn flatten_rules(rules: &[Rule], cfg: &Config, d: &mut Diagnostics) -> Vec<FlatRule> {
    let mut out = Vec::new();
    for (i, r) in rules.iter().enumerate() {
        match &r.matcher {
            Matcher::SubRule(cond, name) => {
                let Some((_, list)) = cfg.sub_rules.iter().find(|(n, _)| n == name) else {
                    d.error(
                        Kind::Invalid,
                        rule_loc(i, &r.raw),
                        None,
                        format!("sub-rule {name:?} does not exist; rule dropped"),
                    );
                    continue;
                };
                d.info(
                    Kind::Approximated,
                    rule_loc(i, &r.raw),
                    None,
                    format!(
                        "SUB-RULE expanded into {} AND rules (the client has no sub-rules)",
                        list.len()
                    ),
                );
                for sr in list {
                    let m = if sr.matcher == Matcher::Match {
                        (**cond).clone()
                    } else {
                        Matcher::And(vec![(**cond).clone(), sr.matcher.clone()])
                    };
                    out.push(FlatRule {
                        index: i,
                        raw: r.raw.clone(),
                        matcher: m,
                        target: sr.target.clone(),
                        no_resolve: sr.no_resolve || r.no_resolve,
                    });
                }
            }
            Matcher::Match => {
                out.push(FlatRule {
                    index: i,
                    raw: r.raw.clone(),
                    matcher: Matcher::Match,
                    target: r.target.clone(),
                    no_resolve: false,
                });
                if i + 1 < rules.len() {
                    d.warn(
                        Kind::Unsupported,
                        rule_loc(i + 1, &rules[i + 1].raw),
                        None,
                        format!(
                            "{} rule(s) after MATCH are unreachable (mihomo never evaluates them); dropped",
                            rules.len() - i - 1
                        ),
                    );
                }
                break;
            }
            m => out.push(FlatRule {
                index: i,
                raw: r.raw.clone(),
                matcher: m.clone(),
                target: r.target.clone(),
                no_resolve: r.no_resolve,
            }),
        }
    }
    out
}

/// What a rule provider becomes in a Surge-style client.
#[derive(Debug, Clone, PartialEq)]
pub enum ProviderPlan {
    /// A remote list in the Surge rule-set format (`TYPE,value` lines).
    RemoteRuleSet(String),
    /// A remote list of bare IP CIDRs (one per line).
    RemoteIpList(String),
    /// The provider's lines, to be expanded into individual rules.
    Inline(Vec<String>),
    /// Cannot be carried over; the reason.
    Unusable(String),
}

/// Decides how a rule provider is carried over and reports approximations.
///
/// Clash classical text lists use the same `TYPE,value` line format as Surge
/// rule sets, so their URL is kept. Clash `domain` text lists use `+.` for
/// suffixes, which Surge-style domain sets do not understand, and YAML / MRS
/// lists are not readable at all; those need the content (inline providers or
/// `--provider NAME=FILE`), which is then expanded into rules. A
/// MetaCubeX/meta-rules-dat `geoip` list is mapped to the `.list` build of the
/// same file, which is a plain CIDR list.
pub fn plan_provider(p: &RuleProvider, client: &str, d: &mut Diagnostics) -> ProviderPlan {
    let loc = format!("rule-provider {:?}", p.name);
    if !p.payload.is_empty() {
        d.info(
            Kind::Approximated,
            &loc,
            None,
            format!(
                "{} entries expanded into rules ({client} cannot read Clash rule providers)",
                p.payload.len()
            ),
        );
        return ProviderPlan::Inline(p.payload.clone());
    }
    let Some(url) = p.url.clone() else {
        return ProviderPlan::Unusable(format!(
            "it is a local {} provider with no URL; pass its content with --provider {}=FILE",
            p.kind, p.name
        ));
    };
    let lower = url.to_ascii_lowercase();
    let path = lower.split(['?', '#']).next().unwrap_or("");
    let format = match p.format.as_deref() {
        Some(f) => f.to_ascii_lowercase(),
        None if path.ends_with(".list") || path.ends_with(".txt") || path.ends_with(".conf") => {
            d.info(
                Kind::Approximated,
                &loc,
                Some("format"),
                "no format given; the .list/.txt URL is read as a text list",
            );
            "text".into()
        }
        None => "yaml".into(),
    };
    let behavior = p.behavior.to_ascii_lowercase();
    if behavior == "ipcidr" && url.contains("meta-rules-dat") && path.contains("/geo/geoip/") {
        if let Some((stem, _)) = url.rsplit_once('.') {
            let list = format!("{stem}.list");
            if list != url {
                d.info(
                    Kind::Approximated,
                    &loc,
                    Some("url"),
                    "uses the plain-text (.list) build of the same meta-rules-dat IP list",
                );
            }
            return ProviderPlan::RemoteIpList(list);
        }
    }
    match (behavior.as_str(), format.as_str()) {
        ("classical", "text") => {
            d.info(
                Kind::Approximated,
                &loc,
                None,
                format!("the Clash classical text list is used as a Surge-format rule set; lines whose type {client} does not know (GEOSITE, PROCESS-NAME, DOMAIN-REGEX...) are ignored by the client"),
            );
            ProviderPlan::RemoteRuleSet(url)
        }
        ("ipcidr", "text") => ProviderPlan::RemoteIpList(url),
        ("domain", "text") => ProviderPlan::Unusable(format!(
            "it is a Clash domain list (`+.` suffix syntax) that {client} cannot read; pass its content with --provider {}=FILE to expand it into rules",
            p.name
        )),
        (_, "srs") => ProviderPlan::Unusable(format!(
            "it is a sing-box binary (.srs) rule set with no known {client} build; pass a text copy with --provider {}=FILE",
            p.name
        )),
        (_, "mrs") => ProviderPlan::Unusable(format!(
            "it is a mihomo binary (.mrs) list with no known {client} build; pass a text copy with --provider {}=FILE",
            p.name
        )),
        _ => ProviderPlan::Unusable(format!(
            "{client} cannot read Clash {format} lists; pass the list content with --provider {}=FILE to expand it into rules",
            p.name
        )),
    }
}

/// A mihomo domain pattern (fake-ip-filter, hosts, nameserver-policy and
/// `domain` provider entries) in the forms the clients understand.
#[derive(Debug, Clone, PartialEq)]
pub enum DomainPat {
    /// `example.com`
    Exact(String),
    /// `+.example.com`: the domain and every subdomain.
    Suffix(String),
    /// `.example.com`: subdomains only, any depth.
    Subdomains(String),
    /// A pattern with `*` matching exactly one label (mihomo semantics).
    OneLabel(String),
    /// `geosite:` / `rule-set:` or another reference.
    Reference(String),
}

pub fn domain_pat(e: &str) -> DomainPat {
    let e = e.trim().trim_matches('\'').trim_matches('"');
    if e.starts_with("geosite:") || e.starts_with("rule-set:") || e.starts_with("geoip:") {
        return DomainPat::Reference(e.to_string());
    }
    if let Some(x) = e.strip_prefix("+.") {
        DomainPat::Suffix(x.to_string())
    } else if let Some(x) = e.strip_prefix('.') {
        DomainPat::Subdomains(x.to_string())
    } else if e.contains('*') {
        DomainPat::OneLabel(e.to_string())
    } else {
        DomainPat::Exact(e.to_string())
    }
}

/// Glob patterns (`*` any run) covering a mihomo domain pattern. `*` in a
/// mihomo pattern matches one label; a glob `*` may match more, which the
/// caller reports.
pub fn domain_globs(p: &DomainPat) -> Vec<String> {
    match p {
        DomainPat::Exact(x) => vec![x.clone()],
        DomainPat::Suffix(x) => vec![x.clone(), format!("*.{x}")],
        DomainPat::Subdomains(x) => vec![format!("*.{x}")],
        DomainPat::OneLabel(x) => vec![x.clone()],
        DomainPat::Reference(_) => Vec::new(),
    }
}

/// Regex for a mihomo pattern where `*` matches exactly one label.
pub fn one_label_regex(p: &str) -> String {
    let mut r = String::from("^");
    for (i, label) in p.split('.').enumerate() {
        if i > 0 {
            r.push_str("\\.");
        }
        if label == "*" {
            r.push_str("[^.]+");
        } else {
            for c in label.chars() {
                if ".+*?()[]{}|^$\\".contains(c) {
                    r.push('\\');
                }
                r.push(c);
            }
        }
    }
    r.push('$');
    r
}

/// mihomo group timeout (milliseconds) to whole seconds, capped at 60.
pub fn timeout_secs(ms: u64) -> u64 {
    ms.div_ceil(1000).clamp(1, 60)
}

/// "100 Mbps" / "100" / "1 Gbps" to whole Mbps.
pub fn mbps(s: &Option<String>) -> Option<u64> {
    let l = s.as_ref()?.trim().to_ascii_lowercase();
    let i = l
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(l.len());
    let n: f64 = l[..i].parse().ok()?;
    let unit = l[i..].trim();
    let v = if unit.starts_with('g') {
        n * 1000.0
    } else if unit.starts_with('k') {
        n / 1000.0
    } else {
        n
    };
    Some(v.max(1.0).round() as u64)
}

/// The ports of a mihomo `DST-PORT` payload (`80`, `80/443`, `8000-9000`).
pub fn port_items(p: &str) -> Vec<String> {
    p.split(['/', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Reports unmodelled proxy keys once, so nothing disappears silently.
pub fn report_extra(p: &Proxy, client: &str, d: &mut Diagnostics) {
    if p.extra.is_empty() {
        return;
    }
    let keys: Vec<&str> = p.extra.iter().map(|(k, _)| k.as_str()).collect();
    d.info(
        Kind::FieldDropped,
        crate::diag::proxy_loc(&p.name),
        None,
        format!(
            "{client} has no equivalent for: {}; dropped",
            keys.join(", ")
        ),
    );
}

/// Reports dial options a client cannot express.
pub fn report_dial(p: &Proxy, client: &str, keep_ip_version: bool, d: &mut Diagnostics) {
    let loc = crate::diag::proxy_loc(&p.name);
    let mut dropped = Vec::new();
    if p.dial.interface.is_some() {
        dropped.push("interface-name");
    }
    if p.dial.routing_mark.is_some() {
        dropped.push("routing-mark");
    }
    if p.dial.mptcp == Some(true) {
        dropped.push("mptcp");
    }
    if !keep_ip_version && p.dial.ip_version.is_some() {
        dropped.push("ip-version");
    }
    if !dropped.is_empty() {
        d.info(
            Kind::FieldDropped,
            loc,
            None,
            format!("{client} has no per-node {}; dropped", dropped.join(" / ")),
        );
    }
}

/// Parses one line of a classical rule-set payload (`TYPE,value[,no-resolve]`,
/// no policy) into a matcher. Trailing `no-resolve` / `src` flags are dropped:
/// the referencing rule decides about resolution.
pub fn payload_matcher(line: &str) -> Option<Matcher> {
    let mut s = line.trim();
    while let Some((head, tail)) = s.rsplit_once(',') {
        let t = tail.trim();
        if t.eq_ignore_ascii_case("no-resolve") || t.eq_ignore_ascii_case("src") {
            s = head.trim_end();
        } else {
            break;
        }
    }
    crate::input::clash::parse_rule(&format!("{s},X"))
        .ok()
        .map(|r| r.matcher)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_patterns() {
        assert_eq!(domain_pat("+.a.com"), DomainPat::Suffix("a.com".into()));
        assert_eq!(domain_pat(".a.com"), DomainPat::Subdomains("a.com".into()));
        assert_eq!(domain_pat("*.lan"), DomainPat::OneLabel("*.lan".into()));
        assert_eq!(
            domain_pat("geosite:cn"),
            DomainPat::Reference("geosite:cn".into())
        );
        assert_eq!(domain_pat("a.com"), DomainPat::Exact("a.com".into()));
        assert_eq!(one_label_regex("time.*.com"), "^time\\.[^.]+\\.com$");
        assert_eq!(mbps(&Some("1 Gbps".into())), Some(1000));
        assert_eq!(timeout_secs(5000), 5);
        assert_eq!(timeout_secs(100_000), 60);
    }
}

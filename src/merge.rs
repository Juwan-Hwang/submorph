//! Combining several subscriptions into one config.
//!
//! The first source is the base: its groups, rules, DNS and settings are
//! kept as they are. Later sources contribute their nodes and proxy
//! providers; their groups, rules and DNS are not merged, and a diagnostic
//! says so.
//!
//! - A node that is already in the config (the same server, credentials and
//!   settings, under any name) is not added again; whatever pointed at it
//!   points at the node already there.
//! - A node or provider whose name is taken is renamed to `"<name> <n>"`,
//!   with `n` chosen so the new name is free in the config and is not one
//!   that a later item of the same source keeps (`[A, "A 2"]` added to a
//!   config with `A` gives `"A 3"` and `"A 2"`). References inside that
//!   source follow the rename: a node's
//!   `dialer-proxy`, and a provider's `proxy` and `override.dialer-proxy`. A
//!   reference to one of the source's groups, which are not merged, is
//!   removed and reported.
//! - Added nodes and providers join every base group that already lists all
//!   base nodes (the usual "select everything" group), so they are
//!   reachable.

use std::collections::{HashMap, HashSet};

#[cfg(test)]
use crate::diag::Severity;
use crate::diag::{Diagnostics, Kind, group_loc, proxy_loc};
use crate::model::{Config, Proxy};
use crate::value::{Map, Value};

/// Policies every client knows; never a node name.
const BUILTINS: [&str; 6] = [
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "PASS",
    "COMPATIBLE",
    "GLOBAL",
];

/// Merges `sources` into one config. Each source comes with its 1-based
/// position among the inputs, which diagnostics name (`source #3`). Panics on
/// an empty list.
pub fn merge(sources: Vec<(usize, Config)>, d: &mut Diagnostics) -> Config {
    let mut sources = sources.into_iter();
    let (_, mut base) = sources.next().expect("merge needs at least one config");
    let rest: Vec<(usize, Config)> = sources.collect();
    if rest.is_empty() {
        return base;
    }
    let base_nodes: HashSet<String> = base.proxies.iter().map(|p| p.name.clone()).collect();
    let all_node_groups: Vec<usize> = base
        .groups
        .iter()
        .enumerate()
        .filter(|(_, g)| !base_nodes.is_empty() && base_nodes.iter().all(|n| g.members.contains(n)))
        .map(|(i, _)| i)
        .collect();
    let mut nodes = Names::new(
        base.proxies
            .iter()
            .map(|p| p.name.as_str())
            .chain(base.groups.iter().map(|g| g.name.as_str()))
            .chain(BUILTINS),
    );
    let mut providers = Names::new(base.proxy_providers.iter().map(|(n, _)| n.as_str()));
    let mut known = Known::default();
    for i in 0..base.proxies.len() {
        known.insert(&base.proxies, i);
    }
    let mut added = Vec::new();
    let mut added_providers = Vec::new();
    for (number, src) in rest {
        let label = format!("source #{number}");
        if !src.groups.is_empty() || !src.rules.is_empty() || src.dns.is_some() {
            d.warn(
                Kind::Unsupported,
                label.clone(),
                None,
                format!(
                    "only nodes and proxy providers are merged from later sources: {} group(s), {} rule(s){} of this source were not used; put the subscription whose groups and rules you want first",
                    src.groups.len(),
                    src.rules.len(),
                    if src.dns.is_some() { " and its DNS" } else { "" }
                ),
            );
        }
        let first_new = base.proxies.len();
        let refs = place_nodes(&src, &base.proxies, &known, &mut nodes, &label, d);
        for (mut p, place) in src.proxies.into_iter().zip(&refs.place) {
            let Place::Added(name) = place else { continue };
            if let Some(t) = p.dial.detour.take() {
                p.dial.detour = refs.retarget(&t, &label, &proxy_loc(name), "dialer-proxy", d);
            }
            p.name = name.clone();
            added.push(p.name.clone());
            base.proxies.push(p);
        }
        for i in first_new..base.proxies.len() {
            known.insert(&base.proxies, i);
        }
        let mut fresh = Vec::new();
        for (name, mut v) in src.proxy_providers {
            let loc = format!("proxy-provider {name:?}");
            retarget_provider(&mut v, &mut |field, t| {
                refs.retarget(t, &label, &loc, field, d)
            });
            if base
                .proxy_providers
                .iter()
                .any(|(n, x)| *n == name && *x == v)
            {
                d.info(
                    Kind::Repaired,
                    &loc,
                    None,
                    format!("{label}: the same provider is already in the config; not added again"),
                );
            } else {
                fresh.push((name, v));
            }
        }
        let new_names = providers.assign(fresh.iter().map(|(n, _)| n.as_str()));
        for ((name, v), new) in fresh.into_iter().zip(new_names) {
            if new != name {
                d.warn(
                    Kind::Renamed,
                    format!("proxy-provider {name:?}"),
                    Some("name"),
                    format!("{label}: a different provider has this name; renamed to {new:?}"),
                );
            }
            added_providers.push(new.clone());
            base.proxy_providers.push((new, v));
        }
    }
    if added.is_empty() && added_providers.is_empty() {
        return base;
    }
    let what = match added_providers.len() {
        0 => format!("{} node(s)", added.len()),
        n => format!("{} node(s) and {n} provider(s)", added.len()),
    };
    if all_node_groups.is_empty() && !base.groups.is_empty() {
        d.warn(
            Kind::Approximated,
            "proxy-groups",
            None,
            format!(
                "{what} from later sources are not in any group of the first source (none of its groups lists every node); add them to a group in your client"
            ),
        );
    }
    for &gi in &all_node_groups {
        let g = &mut base.groups[gi];
        // keep DIRECT/REJECT and other non-node members after the nodes
        let pos = g
            .members
            .iter()
            .rposition(|m| base_nodes.contains(m))
            .map_or(g.members.len(), |i| i + 1);
        g.members.splice(pos..pos, added.iter().cloned());
        g.use_providers.extend(added_providers.iter().cloned());
        d.info(
            Kind::Repaired,
            group_loc(&g.name),
            Some("proxies"),
            format!(
                "added {what} from later sources (this group lists every node of the first source)"
            ),
        );
    }
    base
}

/// Names in use, handing out `"<name> <n>"` (smallest free `n >= 2`) for a
/// name that is taken.
struct Names {
    taken: HashSet<String>,
    /// Per base name, the suffix below which every candidate is taken.
    next: HashMap<String, usize>,
}

impl Names {
    fn new<'a>(names: impl IntoIterator<Item = &'a str>) -> Names {
        Names {
            taken: names.into_iter().map(str::to_string).collect(),
            next: HashMap::new(),
        }
    }

    /// Takes `name`, or a free variant of it when it is taken.
    fn claim(&mut self, name: &str) -> String {
        let mut new = name.to_string();
        if self.taken.contains(name) {
            let n = self.next.entry(name.to_string()).or_insert(2);
            while self.taken.contains(&format!("{name} {n}")) {
                *n += 1;
            }
            new = format!("{name} {n}");
            *n += 1;
        }
        self.taken.insert(new.clone());
        new
    }

    /// Claims a name for each of `wanted`, in order. Every name that is free
    /// is reserved (its first use keeps it) before any variant is handed
    /// out, so a variant never takes a name that appears literally later in
    /// the list: `[A, A, "A 2"]` gives `[A, "A 3", "A 2"]`.
    fn assign<'a>(&mut self, wanted: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        let wanted: Vec<&str> = wanted.into_iter().collect();
        let kept: Vec<Option<String>> = wanted
            .iter()
            .map(|&w| (!self.taken.contains(w)).then(|| self.claim(w)))
            .collect();
        wanted
            .iter()
            .zip(kept)
            .map(|(&w, k)| k.unwrap_or_else(|| self.claim(w)))
            .collect()
    }
}

/// The nodes already in the config, by endpoint, to find a node that is
/// added again under another name.
#[derive(Default)]
struct Known(HashMap<(String, u16), Vec<usize>>);

impl Known {
    fn insert(&mut self, proxies: &[Proxy], i: usize) {
        let p = &proxies[i];
        self.0
            .entry((p.server.clone(), p.port))
            .or_default()
            .push(i);
    }

    /// The first node of `proxies` that is `p` but for its name.
    fn find<'a>(&self, proxies: &'a [Proxy], p: &Proxy) -> Option<&'a Proxy> {
        self.0
            .get(&(p.server.clone(), p.port))?
            .iter()
            .map(|&i| &proxies[i])
            .find(|q| same_but_name(q, p))
    }
}

/// Every field equal except the name. Destructuring is exhaustive, so a new
/// field cannot be left out of the comparison.
fn same_but_name(a: &Proxy, b: &Proxy) -> bool {
    let Proxy {
        name: _,
        server,
        port,
        protocol,
        transport,
        tls,
        udp,
        dial,
        extra,
    } = a;
    *server == b.server
        && *port == b.port
        && *protocol == b.protocol
        && *transport == b.transport
        && *tls == b.tls
        && *udp == b.udp
        && *dial == b.dial
        && *extra == b.extra
}

/// Where a node of a later source ends up.
#[derive(Clone, Debug, PartialEq)]
enum Place {
    /// Added under this name.
    Added(String),
    /// Not added: the config already has it under this name.
    Same(String),
}

/// How the names a later source uses map into the merged config.
struct SourceRefs {
    /// Per node of the source, in order.
    place: Vec<Place>,
    /// Old node name to its index.
    index: HashMap<String, usize>,
    /// The source's groups, which are not merged.
    groups: HashSet<String>,
}

impl SourceRefs {
    /// The merged name for a reference to `target` made by the item at
    /// `loc`; `None` (reported) when it names one of the source's groups.
    fn retarget(
        &self,
        target: &str,
        label: &str,
        loc: &str,
        field: &str,
        d: &mut Diagnostics,
    ) -> Option<String> {
        if let Some(&i) = self.index.get(target) {
            let (Place::Added(n) | Place::Same(n)) = &self.place[i];
            return Some(n.clone());
        }
        if self.groups.contains(target) {
            d.warn(
                Kind::FieldDropped,
                loc,
                Some(field),
                format!(
                    "{label}: {target:?} is a group of this source, and groups of later sources are not merged; removed"
                ),
            );
            return None;
        }
        Some(target.to_string())
    }
}

/// Decides for every node of `src` whether it is new or already in
/// `proxies`, and the name each new one gets.
fn place_nodes(
    src: &Config,
    proxies: &[Proxy],
    known: &Known,
    names: &mut Names,
    label: &str,
    d: &mut Diagnostics,
) -> SourceRefs {
    let index: HashMap<String, usize> = src
        .proxies
        .iter()
        .enumerate()
        .rev() // the first of two equal names wins
        .map(|(i, p)| (p.name.clone(), i))
        .collect();
    let groups: HashSet<String> = src.groups.iter().map(|g| g.name.clone()).collect();
    let mut dedup = Dedup {
        src: &src.proxies,
        index: &index,
        groups: &groups,
        proxies,
        known,
        state: vec![None; src.proxies.len()],
    };
    let same: Vec<Option<String>> = (0..src.proxies.len()).map(|i| dedup.same_as(i)).collect();
    let mut new_names = names
        .assign(
            src.proxies
                .iter()
                .zip(&same)
                .filter(|(_, s)| s.is_none())
                .map(|(p, _)| p.name.as_str()),
        )
        .into_iter();
    let place = src
        .proxies
        .iter()
        .zip(same)
        .map(|(p, same)| {
            let loc = proxy_loc(&p.name);
            if let Some(kept) = same {
                d.info(
                    Kind::Repaired,
                    &loc,
                    None,
                    format!(
                        "{label}: the same node as {kept:?} (only the name differs); not added again"
                    ),
                );
                return Place::Same(kept);
            }
            let new = new_names.next().expect("a name per added node");
            if new != p.name {
                d.warn(
                    Kind::Renamed,
                    &loc,
                    Some("name"),
                    format!("{label}: the name is already used, renamed to {new:?}"),
                );
            }
            Place::Added(new)
        })
        .collect();
    SourceRefs {
        place,
        index,
        groups,
    }
}

/// Finds the nodes of a later source that the config already has. A node
/// chained through another (`dialer-proxy`) is the same only when its chain
/// target is, so targets are settled first.
struct Dedup<'a> {
    src: &'a [Proxy],
    index: &'a HashMap<String, usize>,
    groups: &'a HashSet<String>,
    proxies: &'a [Proxy],
    known: &'a Known,
    /// Per source node: `None` not settled yet, `Some(None)` in progress or
    /// new, `Some(Some(name))` already in the config as `name`.
    state: Vec<Option<Option<String>>>,
}

impl Dedup<'_> {
    fn same_as(&mut self, i: usize) -> Option<String> {
        if let Some(s) = &self.state[i] {
            return s.clone();
        }
        self.state[i] = Some(None); // a chain that loops back is new
        let p = &self.src[i];
        let detour = match p.dial.detour.as_deref() {
            None => None,
            Some(t) => match self.index.get(t) {
                // chained through a node that is new: new as well
                Some(&j) => Some(self.same_as(j)?),
                // the chain through an unmerged group is removed
                None if self.groups.contains(t) => None,
                None => Some(t.to_string()),
            },
        };
        let mut probe = p.clone();
        probe.dial.detour = detour;
        let found = self
            .known
            .find(self.proxies, &probe)
            .map(|q| q.name.clone());
        self.state[i] = Some(found.clone());
        found
    }
}

/// Rewrites the proxy names a provider refers to: `proxy` (it is
/// downloaded through it), `override.dialer-proxy` (its nodes are chained
/// through it) and the `dialer-proxy` of each node of an inline `payload`.
/// `f` gets the field and the name, and returns the new name or `None` to
/// remove the reference.
fn retarget_provider(v: &mut Value, f: &mut impl FnMut(&str, &str) -> Option<String>) {
    fn fix(m: &mut Map, key: &str, field: &str, f: &mut impl FnMut(&str, &str) -> Option<String>) {
        let Some(i) = m.iter().position(|(k, _)| k == key) else {
            return;
        };
        let Some(t) = m[i].1.as_string() else { return };
        match f(field, &t) {
            Some(n) if n == t => {}
            Some(n) => m[i].1 = Value::str(n),
            None => {
                m.remove(i);
            }
        }
    }
    let Value::Map(m) = v else { return };
    fix(m, "proxy", "proxy", f);
    for (k, x) in m.iter_mut() {
        match (k.as_str(), x) {
            ("override", Value::Map(o)) => fix(o, "dialer-proxy", "override.dialer-proxy", f),
            ("payload", Value::Seq(nodes)) => {
                for n in nodes {
                    if let Value::Map(n) = n {
                        fix(n, "dialer-proxy", "payload.dialer-proxy", f);
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::{ParseOptions, parse};

    fn cfg(s: &str) -> Config {
        parse(s, &ParseOptions::default()).unwrap().0
    }

    fn numbered(cfgs: Vec<Config>) -> Vec<(usize, Config)> {
        cfgs.into_iter()
            .enumerate()
            .map(|(i, c)| (i + 1, c))
            .collect()
    }

    fn names(c: &Config) -> Vec<&str> {
        c.proxies.iter().map(|p| p.name.as_str()).collect()
    }

    fn detour<'a>(c: &'a Config, name: &str) -> Option<&'a str> {
        c.proxies
            .iter()
            .find(|p| p.name == name)
            .unwrap()
            .dial
            .detour
            .as_deref()
    }

    #[test]
    fn later_nodes_are_renamed_and_join_all_node_groups_only() {
        let a = cfg(
            "proxies:\n  - {name: A, type: trojan, server: a.example.com, port: 443, password: p}\n  - {name: B, type: trojan, server: b.example.com, port: 443, password: p}\nproxy-groups:\n  - {name: All, type: select, proxies: [A, B, DIRECT]}\n  - {name: OnlyA, type: select, proxies: [A]}\nrules:\n  - MATCH,All\n",
        );
        let b = cfg(
            "proxies:\n  - {name: A, type: trojan, server: c.example.com, port: 443, password: p}\nproxy-groups:\n  - {name: G, type: select, proxies: [A]}\nrules:\n  - MATCH,G\n",
        );
        let mut d = Diagnostics::default();
        let m = merge(numbered(vec![a, b]), &mut d);
        assert_eq!(names(&m), ["A", "B", "A 2"]);
        assert_eq!(m.groups[0].members, ["A", "B", "A 2", "DIRECT"]);
        assert_eq!(m.groups[1].members, ["A"]);
        assert_eq!(m.groups.len(), 2);
        assert_eq!(m.rules.len(), 1);
        assert!(d.items.iter().any(|x| x.kind == Kind::Renamed));
        assert!(
            d.items
                .iter()
                .any(|x| x.location == "source #2" && x.message.contains("1 group(s), 1 rule(s)"))
        );
    }

    #[test]
    fn a_base_without_an_all_node_group_gets_a_warning() {
        let a = cfg(
            "proxies:\n  - {name: A, type: trojan, server: a.example.com, port: 443, password: p}\n  - {name: B, type: trojan, server: b.example.com, port: 443, password: p}\nproxy-groups:\n  - {name: OnlyA, type: select, proxies: [A]}\n",
        );
        let b = cfg("trojan://p@c.example.com:443#C");
        let mut d = Diagnostics::default();
        let m = merge(numbered(vec![a, b]), &mut d);
        assert_eq!(m.proxies.len(), 3);
        assert!(
            d.items
                .iter()
                .any(|x| x.location == "proxy-groups" && x.severity == Severity::Warning)
        );
    }

    #[test]
    fn chains_follow_a_renamed_node_of_their_own_source() {
        let a = cfg(
            "proxies:\n  - {name: Relay, type: trojan, server: base-relay.example.com, port: 443, password: p}\nproxy-groups:\n  - {name: All, type: select, proxies: [Relay]}\n",
        );
        let b = cfg(
            "proxies:\n  - {name: Relay, type: trojan, server: relay.example.com, port: 443, password: q}\n  - {name: Exit, type: trojan, server: exit.example.com, port: 443, password: q, dialer-proxy: Relay}\n",
        );
        let mut d = Diagnostics::default();
        let m = merge(numbered(vec![a, b]), &mut d);
        assert_eq!(names(&m), ["Relay", "Relay 2", "Exit"]);
        // the chain stays on the later source's own relay, not the base's
        assert_eq!(detour(&m, "Exit"), Some("Relay 2"));
    }

    #[test]
    fn a_rename_never_takes_the_name_of_a_later_node_of_the_same_source() {
        let a = cfg("trojan://p@a.example.com:443#A");
        let b = cfg(
            "proxies:\n  - {name: A, type: trojan, server: b.example.com, port: 443, password: p}\n  - {name: A 2, type: trojan, server: c.example.com, port: 443, password: p}\n  - {name: X, type: trojan, server: d.example.com, port: 443, password: p, dialer-proxy: A 2}\n",
        );
        let mut d = Diagnostics::default();
        let m = merge(numbered(vec![a, b]), &mut d);
        assert_eq!(names(&m), ["A", "A 3", "A 2", "X"]);
        assert_eq!(detour(&m, "X"), Some("A 2"));
        assert_eq!(
            d.items.iter().filter(|x| x.kind == Kind::Renamed).count(),
            1
        );
    }

    #[test]
    fn exact_duplicates_are_added_once_and_references_follow_the_kept_node() {
        let a = cfg(
            "proxies:\n  - {name: HK, type: trojan, server: hk.example.com, port: 443, password: p, sni: hk.example.com}\nproxy-groups:\n  - {name: All, type: select, proxies: [HK]}\n",
        );
        let b = cfg(
            "proxies:\n  - {name: HK-copy, type: trojan, server: hk.example.com, port: 443, password: p, sni: hk.example.com}\n  - {name: HK-other-sni, type: trojan, server: hk.example.com, port: 443, password: p, sni: other.example.com}\n  - {name: HK, type: trojan, server: hk.example.com, port: 443, password: other}\n  - {name: Exit, type: trojan, server: exit.example.com, port: 443, password: p, dialer-proxy: HK-copy}\n",
        );
        // a third source repeats the chained node: same chain target, so the same node
        let c = cfg(
            "proxies:\n  - {name: Hop, type: trojan, server: hk.example.com, port: 443, password: p, sni: hk.example.com}\n  - {name: Exit again, type: trojan, server: exit.example.com, port: 443, password: p, dialer-proxy: Hop}\n",
        );
        let mut d = Diagnostics::default();
        let m = merge(numbered(vec![a, b, c]), &mut d);
        assert_eq!(names(&m), ["HK", "HK-other-sni", "HK 2", "Exit"]);
        assert_eq!(detour(&m, "Exit"), Some("HK"));
        assert_eq!(m.groups[0].members, ["HK", "HK-other-sni", "HK 2", "Exit"]);
        let same: Vec<&str> = d
            .items
            .iter()
            .filter(|x| x.message.contains("not added again"))
            .map(|x| x.location.as_str())
            .collect();
        assert_eq!(
            same,
            ["proxy \"HK-copy\"", "proxy \"Hop\"", "proxy \"Exit again\""]
        );
        assert!(
            d.items
                .iter()
                .filter(|x| x.message.contains("not added again"))
                .all(|x| x.severity == Severity::Info)
        );
    }

    #[test]
    fn a_node_chained_through_a_new_node_is_new() {
        let a = cfg(
            "proxies:\n  - {name: Hop, type: trojan, server: hop.example.com, port: 443, password: p}\n  - {name: Exit, type: trojan, server: exit.example.com, port: 443, password: p, dialer-proxy: Hop}\n",
        );
        // same Exit settings, but chained through a different hop
        let b = cfg(
            "proxies:\n  - {name: Exit, type: trojan, server: exit.example.com, port: 443, password: p, dialer-proxy: Hop}\n  - {name: Hop, type: trojan, server: other-hop.example.com, port: 443, password: p}\n",
        );
        let mut d = Diagnostics::default();
        let m = merge(numbered(vec![a, b]), &mut d);
        assert_eq!(names(&m), ["Hop", "Exit", "Exit 2", "Hop 2"]);
        assert_eq!(detour(&m, "Exit 2"), Some("Hop 2"));
    }

    #[test]
    fn chains_through_an_unmerged_group_are_removed() {
        let a = cfg(
            "proxies:\n  - {name: A, type: trojan, server: a.example.com, port: 443, password: p}\nproxy-groups:\n  - {name: Hops, type: select, proxies: [A]}\n",
        );
        let b = cfg(
            "proxies:\n  - {name: H, type: trojan, server: h.example.com, port: 443, password: p}\n  - {name: X, type: trojan, server: x.example.com, port: 443, password: p, dialer-proxy: Hops}\nproxy-groups:\n  - {name: Hops, type: select, proxies: [H]}\n",
        );
        let mut d = Diagnostics::default();
        let m = merge(numbered(vec![a, b]), &mut d);
        // not the base's group of the same name
        assert_eq!(detour(&m, "X"), None);
        assert!(d.items.iter().any(|x| x.location == "proxy \"X\""
            && x.field.as_deref() == Some("dialer-proxy")
            && x.kind == Kind::FieldDropped));
    }

    #[test]
    fn providers_are_renamed_deduplicated_and_retargeted() {
        let a = cfg(
            "proxies:\n  - {name: A, type: trojan, server: a.example.com, port: 443, password: p}\nproxy-providers:\n  sub: {type: http, url: \"https://a.example.com/sub\"}\nproxy-groups:\n  - {name: All, type: select, proxies: [A]}\n",
        );
        let b = cfg(
            "proxies:\n  - {name: A, type: trojan, server: b.example.com, port: 443, password: p}\nproxy-providers:\n  sub: {type: http, url: \"https://b.example.com/sub\", proxy: A, override: {dialer-proxy: Sel}}\n  same: {type: http, url: \"https://a.example.com/same\"}\n  own:\n    type: inline\n    payload:\n      - {name: P, type: trojan, server: p.example.com, port: 443, password: p, dialer-proxy: A}\nproxy-groups:\n  - {name: Sel, type: select, proxies: [A]}\n",
        );
        let c = cfg(
            "proxies:\n  - {name: C, type: trojan, server: c.example.com, port: 443, password: p}\nproxy-providers:\n  same: {type: http, url: \"https://a.example.com/same\"}\n",
        );
        let mut d = Diagnostics::default();
        let m = merge(numbered(vec![a, b, c]), &mut d);
        let provs: Vec<&str> = m.proxy_providers.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(provs, ["sub", "sub 2", "same", "own"]);
        let sub2 = &m.proxy_providers[1].1;
        assert_eq!(
            sub2.get("proxy").and_then(Value::as_string).as_deref(),
            Some("A 2")
        );
        assert!(sub2.get("override").unwrap().get("dialer-proxy").is_none());
        let own = &m.proxy_providers[3].1;
        let hop = own.get("payload").unwrap().as_seq().unwrap()[0].get("dialer-proxy");
        assert_eq!(hop.and_then(Value::as_string).as_deref(), Some("A 2"));
        assert_eq!(m.groups[0].use_providers, ["sub 2", "same", "own"]);
        assert!(
            d.items
                .iter()
                .any(|x| x.location == "proxy-provider \"same\""
                    && x.message.starts_with("source #3: the same provider"))
        );
    }

    #[test]
    fn a_provider_rename_never_takes_a_name_the_source_keeps() {
        let a = cfg(
            "proxies:\n  - {name: A, type: trojan, server: a.example.com, port: 443, password: p}\nproxy-providers:\n  sub: {type: http, url: \"https://a.example.com/sub\"}\n",
        );
        let b = cfg(
            "proxy-providers:\n  sub: {type: http, url: \"https://b.example.com/sub\"}\n  sub 2: {type: http, url: \"https://b.example.com/sub2\"}\n",
        );
        let mut d = Diagnostics::default();
        let m = merge(numbered(vec![a, b]), &mut d);
        let provs: Vec<&str> = m.proxy_providers.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(provs, ["sub", "sub 3", "sub 2"]);
    }

    #[test]
    fn diagnostics_name_sources_by_their_input_position() {
        let a = cfg("trojan://p@a.example.com:443#A");
        let b = cfg("trojan://p@b.example.com:443#A");
        let mut d = Diagnostics::default();
        // the second input failed to parse; this is the third
        merge(vec![(1, a), (3, b)], &mut d);
        assert!(d.items.iter().any(|x| x.message.starts_with("source #3:")));
    }
}

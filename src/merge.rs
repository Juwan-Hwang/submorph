//! Combining several subscriptions into one config.
//!
//! The first source is the base: its groups, rules, DNS and settings are
//! kept as they are. Later sources contribute their nodes (and proxy
//! providers); a node whose name is already taken is renamed. Nodes from
//! later sources join every base group that already lists all base nodes
//! (the usual "select everything" group), so they are reachable. Groups,
//! rules and DNS of later sources are not merged, and a diagnostic says so.

use std::collections::HashSet;

#[cfg(test)]
use crate::diag::Severity;
use crate::diag::{Diagnostics, Kind, group_loc, proxy_loc};
use crate::model::Config;

/// Merges `sources` (each a parsed config) into one. Panics on an empty list.
pub fn merge(mut sources: Vec<Config>, d: &mut Diagnostics) -> Config {
    assert!(!sources.is_empty(), "merge needs at least one config");
    let rest = sources.split_off(1);
    let mut base = sources.pop().expect("one config");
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
    let mut taken: HashSet<String> = base_nodes.clone();
    taken.extend(base.groups.iter().map(|g| g.name.clone()));
    for builtin in [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "COMPATIBLE",
        "GLOBAL",
    ] {
        taken.insert(builtin.to_string());
    }
    let mut added = Vec::new();
    for (k, src) in rest.into_iter().enumerate() {
        let label = format!("source #{}", k + 2);
        if !src.groups.is_empty() || !src.rules.is_empty() || src.dns.is_some() {
            d.warn(
                Kind::Unsupported,
                label.clone(),
                None,
                format!(
                    "only nodes are merged from later sources: {} group(s), {} rule(s){} of this source were not used; put the subscription whose groups and rules you want first",
                    src.groups.len(),
                    src.rules.len(),
                    if src.dns.is_some() { " and its DNS" } else { "" }
                ),
            );
        }
        for mut p in src.proxies {
            if taken.contains(&p.name) {
                let original = p.name.clone();
                let mut n = 2;
                while taken.contains(&format!("{original} {n}")) {
                    n += 1;
                }
                p.name = format!("{original} {n}");
                d.warn(
                    Kind::Renamed,
                    proxy_loc(&original),
                    Some("name"),
                    format!("{label}: the name is already used, renamed to {:?}", p.name),
                );
            }
            taken.insert(p.name.clone());
            added.push(p.name.clone());
            base.proxies.push(p);
        }
        for (name, v) in src.proxy_providers {
            if base.proxy_providers.iter().any(|(n, _)| *n == name) {
                d.warn(
                    Kind::Unsupported,
                    format!("proxy-provider {name:?}"),
                    None,
                    format!(
                        "{label}: a provider with this name already exists; this one was not merged"
                    ),
                );
            } else {
                base.proxy_providers.push((name, v));
            }
        }
    }
    if !added.is_empty() {
        if all_node_groups.is_empty() && !base.groups.is_empty() {
            d.warn(
                Kind::Approximated,
                "proxy-groups",
                None,
                format!(
                    "{} node(s) from later sources are not in any group of the first source (none of its groups lists every node); add them to a group in your client",
                    added.len()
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
            for (j, n) in added.iter().enumerate() {
                g.members.insert(pos + j, n.clone());
            }
            d.info(
                Kind::Repaired,
                group_loc(&g.name),
                Some("proxies"),
                format!(
                    "added {} node(s) from later sources (this group lists every node of the first source)",
                    added.len()
                ),
            );
        }
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::{ParseOptions, parse};

    fn cfg(s: &str) -> Config {
        parse(s, &ParseOptions::default()).unwrap().0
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
        let m = merge(vec![a, b], &mut d);
        let names: Vec<&str> = m.proxies.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["A", "B", "A 2"]);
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
        let m = merge(vec![a, b], &mut d);
        assert_eq!(m.proxies.len(), 3);
        assert!(
            d.items
                .iter()
                .any(|x| x.location == "proxy-groups" && x.severity == Severity::Warning)
        );
    }
}

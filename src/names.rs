//! Unique names for nodes and providers.
//!
//! A name that is taken becomes `"<name> <n>"` with the smallest free
//! `n >= 2`. Names that appear literally are reserved before any number is
//! handed out, so a renamed item never takes the name of another one: in
//! `[A, A, "A 2"]` the second `A` becomes `"A 3"`, and a group or chain that
//! lists `"A 2"` still reaches the node that was written with that name.

use std::collections::{HashMap, HashSet};

use crate::diag::{Diagnostics, Kind, proxy_loc};
use crate::model::Proxy;

/// Names in use, handing out `"<name> <n>"` for a name that is taken.
#[derive(Default)]
pub(crate) struct Names {
    taken: HashSet<String>,
    /// Per base name, the suffix below which every candidate is taken.
    next: HashMap<String, usize>,
}

impl Names {
    /// The names in `taken` are in use.
    pub(crate) fn new<'a>(taken: impl IntoIterator<Item = &'a str>) -> Names {
        Names {
            taken: taken.into_iter().map(str::to_string).collect(),
            next: HashMap::new(),
        }
    }

    /// Takes `name`, or a free variant of it when it is taken.
    pub(crate) fn claim(&mut self, name: &str) -> String {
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
    pub(crate) fn assign<'a>(&mut self, wanted: impl IntoIterator<Item = &'a str>) -> Vec<String> {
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

/// Renames every node whose name an earlier node already has, reporting
/// each rename. The first node with a name keeps it, so a reference by name
/// means the first one, as clients read it.
pub(crate) fn rename_duplicates(proxies: &mut [Proxy], d: &mut Diagnostics) {
    let mut seen = HashSet::new();
    if proxies.iter().all(|p| seen.insert(p.name.as_str())) {
        return;
    }
    let names = Names::default().assign(proxies.iter().map(|p| p.name.as_str()));
    for (p, new) in proxies.iter_mut().zip(names) {
        if new != p.name {
            d.warn(
                Kind::Renamed,
                proxy_loc(&p.name),
                Some("name"),
                format!("duplicate name, renamed to {new:?}"),
            );
            p.name = new;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str) -> Proxy {
        crate::input::links::parse_link(
            &format!("trojan://p@example.com:443#{name}"),
            &mut Diagnostics::default(),
        )
        .unwrap()
    }

    fn renamed(names: &[&str]) -> Vec<String> {
        let mut ps: Vec<Proxy> = names.iter().map(|n| node(n)).collect();
        rename_duplicates(&mut ps, &mut Diagnostics::default());
        ps.into_iter().map(|p| p.name).collect()
    }

    #[test]
    fn a_rename_never_takes_a_name_that_appears_literally() {
        assert_eq!(renamed(&["A", "A", "A 2"]), ["A", "A 3", "A 2"]);
        assert_eq!(renamed(&["A 2", "A", "A"]), ["A 2", "A", "A 3"]);
        assert_eq!(renamed(&["A", "A", "A", "A 3"]), ["A", "A 2", "A 4", "A 3"]);
        // a literal repeat of a name a rename would produce is itself renamed
        assert_eq!(
            renamed(&["A", "A", "A 2", "A 2"]),
            ["A", "A 3", "A 2", "A 2 2"]
        );
    }

    #[test]
    fn unique_names_are_left_alone_and_unreported() {
        let mut ps = vec![node("A"), node("A 2"), node("B")];
        let mut d = Diagnostics::default();
        rename_duplicates(&mut ps, &mut d);
        assert!(d.items.is_empty());
        let mut ps = vec![node("A"), node("A")];
        rename_duplicates(&mut ps, &mut d);
        assert_eq!(d.items.len(), 1);
        assert_eq!(d.items[0].kind, Kind::Renamed);
        assert_eq!(d.items[0].location, "proxy \"A\"");
    }
}

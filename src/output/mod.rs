//! Output targets.
//!
//! Each target implements [`Target`]. Adding a client (Surge, Stash, Loon,
//! Quantumult X, Shadowrocket, Surfboard, Egern, Xray...) means adding one
//! module that renders a [`Config`] and reports what it cannot express.

#[doc(hidden)]
pub mod clash_family;
#[doc(hidden)]
pub mod egern;
#[doc(hidden)]
pub mod iosutil;
#[doc(hidden)]
pub mod links;
#[doc(hidden)]
pub mod loon;
#[doc(hidden)]
pub mod mihomo;
#[doc(hidden)]
pub mod quanx;
#[doc(hidden)]
pub mod rulesets;
#[doc(hidden)]
pub mod shadowrocket;
#[doc(hidden)]
pub mod singbox;
#[doc(hidden)]
pub mod surge;
#[doc(hidden)]
pub mod xray;

use crate::ConvertOptions;
use crate::diag::{Diagnostics, Kind};
use crate::model::*;

/// What mihomo's `PASS-RULE` does, for diagnostics where a client lacks it.
const PASS_RULE_ONLY: &str =
    "PASS-RULE exists only in mihomo (it skips to the next rule inside a SUB-RULE)";

fn is_pass_rule(name: &str) -> bool {
    name.eq_ignore_ascii_case("PASS-RULE")
}

/// Why a rule's policy `name` cannot be written: `PASS-RULE` on a client
/// without it, otherwise a name that does not exist or was dropped.
pub(crate) fn missing_policy(name: &str) -> String {
    if is_pass_rule(name) {
        PASS_RULE_ONLY.into()
    } else {
        format!("{name:?} does not exist or was dropped")
    }
}

/// Whether a group member or a dialer chain names `PASS-RULE`.
fn names_pass_rule(cfg: &Config) -> bool {
    cfg.groups
        .iter()
        .any(|g| g.members.iter().any(|m| is_pass_rule(m)))
        || cfg
            .proxies
            .iter()
            .any(|p| p.dial.detour.as_deref().is_some_and(is_pass_rule))
}

/// Removes `PASS-RULE` from group members and dialer chains, for clients
/// without it. Rules naming it are left to each target, which drops them
/// with [`missing_policy`] so rule numbers stay those of the input.
fn strip_pass_rule(cfg: &mut Config, d: &mut Diagnostics) {
    for g in &mut cfg.groups {
        if g.members.iter().any(|m| is_pass_rule(m)) {
            g.members.retain(|m| !is_pass_rule(m));
            d.warn(
                Kind::FieldDropped,
                crate::diag::group_loc(&g.name),
                Some("proxies"),
                format!("member removed: {PASS_RULE_ONLY}"),
            );
        }
    }
    for p in &mut cfg.proxies {
        if p.dial.detour.as_deref().is_some_and(is_pass_rule) {
            p.dial.detour = None;
            d.warn(
                Kind::FieldDropped,
                crate::diag::proxy_loc(&p.name),
                Some("dialer-proxy"),
                format!("removed: {PASS_RULE_ONLY}; the node connects directly"),
            );
        }
    }
}

/// The numbers of a release version written `1.19.36`, `v26.12.22` or
/// `1.19.37-rc1` (a pre-release suffix after `-` is ignored), when it has
/// exactly `N` of them.
fn release_numbers<const N: usize>(s: &str) -> Option<[u32; N]> {
    let t = s.trim();
    let t = t.strip_prefix(['v', 'V']).unwrap_or(t);
    let t = t.split_once('-').map_or(t, |(v, _)| v);
    let mut out = [0; N];
    let mut parts = t.split('.');
    for n in &mut out {
        let p = parts.next()?;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *n = p.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// A configuration format that can be produced from the IR.
pub trait Target {
    /// Short identifier used on the command line (`mihomo`, `sing-box`).
    fn id(&self) -> &'static str;
    /// File extension of the rendered output.
    fn extension(&self) -> &'static str;
    /// Whether the client loads proxy providers of this kind (`http`,
    /// `file` or `inline`) itself. Nodes of the other providers are written
    /// into the config when submorph has them (see
    /// [`ConvertOptions::proxy_provider_contents`]).
    fn reads_proxy_providers(&self, kind: &str) -> bool {
        let _ = kind;
        false
    }
    /// The input formats written for this client, most fitting first. A node
    /// that sources of different formats wrote differently is written in the
    /// form read from the first of these it has (see [`Variants`]).
    fn native_formats(&self) -> &'static [SourceFormat] {
        &[]
    }
    /// Whether the output keeps a node's other forms (`x-variants`).
    fn keeps_variants(&self) -> bool {
        false
    }
    /// Whether the client has mihomo's `PASS-RULE` policy. Where it does not,
    /// group members and dialer chains naming it are removed before
    /// [`Target::emit`], and rules naming it are dropped there.
    fn has_pass_rule(&self) -> bool {
        false
    }
    /// Writes the config in this target's format, pushing a diagnostic for
    /// anything not carried over. Called by [`Target::render`], which first
    /// writes in the nodes of proxy providers the client cannot read and
    /// picks the form of each node written for this target.
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String;
    /// Renders the config, pushing a diagnostic for anything not carried over.
    fn render(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        let cfg =
            crate::proxy_providers::inline(cfg, &|kind| self.reads_proxy_providers(kind), opts, d);
        let cfg = crate::variants::resolve(&cfg, self.native_formats(), self.keeps_variants(), d);
        if !self.has_pass_rule() && names_pass_rule(&cfg) {
            let mut cfg = cfg.into_owned();
            strip_pass_rule(&mut cfg, d);
            return self.emit(&cfg, opts, d);
        }
        self.emit(&cfg, opts, d)
    }
}

/// Clash YAML and JSON: what mihomo, Clash and Stash read.
const CLASH: &[SourceFormat] = &[SourceFormat::ClashYaml];
/// Share links: what v2rayN, v2rayNG and other Xray clients read.
const LINKS: &[SourceFormat] = &[SourceFormat::Links];

/// mihomo / Clash.Meta YAML.
pub struct Mihomo;
/// sing-box JSON for the release in [`ConvertOptions::sing_box_version`].
pub struct SingBox;

impl Target for Mihomo {
    fn native_formats(&self) -> &'static [SourceFormat] {
        CLASH
    }
    fn keeps_variants(&self) -> bool {
        true
    }
    fn has_pass_rule(&self) -> bool {
        true
    }
    fn reads_proxy_providers(&self, kind: &str) -> bool {
        matches!(kind, "http" | "file" | "inline")
    }
    fn id(&self) -> &'static str {
        "mihomo"
    }
    fn extension(&self) -> &'static str {
        "yaml"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        mihomo::render(cfg, opts, d)
    }
}

impl Target for SingBox {
    fn native_formats(&self) -> &'static [SourceFormat] {
        &[SourceFormat::SingBox]
    }
    fn id(&self) -> &'static str {
        "sing-box"
    }
    fn extension(&self) -> &'static str {
        "json"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        singbox::render(cfg, opts, d)
    }
}

/// Xray-core JSON configuration.
pub struct Xray;

impl Target for Xray {
    fn native_formats(&self) -> &'static [SourceFormat] {
        LINKS
    }
    fn id(&self) -> &'static str {
        "xray"
    }
    fn extension(&self) -> &'static str {
        "json"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        xray::render(cfg, opts, d)
    }
}

/// Base64 share-link subscription (v2rayN, Xray clients, Shadowrocket...).
pub struct V2ray;
/// Plain share links, one per line.
pub struct Uri;

impl Target for V2ray {
    fn native_formats(&self) -> &'static [SourceFormat] {
        LINKS
    }
    fn id(&self) -> &'static str {
        "v2ray"
    }
    fn extension(&self) -> &'static str {
        "txt"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        links::render_base64(cfg, opts, d)
    }
}

impl Target for Uri {
    fn native_formats(&self) -> &'static [SourceFormat] {
        LINKS
    }
    fn id(&self) -> &'static str {
        "uri"
    }
    fn extension(&self) -> &'static str {
        "txt"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        links::render_uri(cfg, opts, d)
    }
}

/// Quantumult X configuration.
pub struct QuantumultX;

impl Target for QuantumultX {
    fn native_formats(&self) -> &'static [SourceFormat] {
        &[SourceFormat::QuantumultX]
    }
    fn reads_proxy_providers(&self, kind: &str) -> bool {
        kind == "http"
    }
    fn id(&self) -> &'static str {
        "quantumultx"
    }
    fn extension(&self) -> &'static str {
        "conf"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        quanx::render(cfg, opts, d)
    }
}

/// Shadowrocket `.conf`.
pub struct Shadowrocket;
/// Egern YAML profile.
pub struct Egern;

impl Target for Shadowrocket {
    fn id(&self) -> &'static str {
        "shadowrocket"
    }
    fn extension(&self) -> &'static str {
        "conf"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        shadowrocket::render(cfg, opts, d)
    }
}

impl Target for Egern {
    fn reads_proxy_providers(&self, kind: &str) -> bool {
        kind == "http"
    }
    fn id(&self) -> &'static str {
        "egern"
    }
    fn extension(&self) -> &'static str {
        "yaml"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        egern::render(cfg, opts, d)
    }
}

/// Loon (iOS/tvOS/macOS) configuration.
pub struct Loon;

impl Target for Loon {
    fn native_formats(&self) -> &'static [SourceFormat] {
        &[SourceFormat::Loon]
    }
    fn reads_proxy_providers(&self, kind: &str) -> bool {
        kind == "http"
    }
    fn id(&self) -> &'static str {
        "loon"
    }
    fn extension(&self) -> &'static str {
        "conf"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        loon::render(cfg, opts, d)
    }
}

/// Stash YAML.
pub struct Stash;

impl Target for Stash {
    fn native_formats(&self) -> &'static [SourceFormat] {
        CLASH
    }
    fn reads_proxy_providers(&self, kind: &str) -> bool {
        matches!(kind, "http" | "file")
    }
    fn id(&self) -> &'static str {
        "stash"
    }
    fn extension(&self) -> &'static str {
        "yaml"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        clash_family::render_stash(cfg, opts, d)
    }
}

/// Original Clash / Clash Premium YAML.
pub struct Clash;

impl Target for Clash {
    fn native_formats(&self) -> &'static [SourceFormat] {
        CLASH
    }
    fn reads_proxy_providers(&self, kind: &str) -> bool {
        matches!(kind, "http" | "file")
    }
    fn id(&self) -> &'static str {
        "clash"
    }
    fn extension(&self) -> &'static str {
        "yaml"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        clash_family::render_clash(cfg, opts, d)
    }
}

/// Surge (iOS and macOS) profile.
pub struct Surge;

impl Target for Surge {
    fn native_formats(&self) -> &'static [SourceFormat] {
        &[SourceFormat::Surge]
    }
    fn id(&self) -> &'static str {
        "surge"
    }
    fn extension(&self) -> &'static str {
        "conf"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        surge::render(cfg, opts, d, surge::Flavor::Surge)
    }
}

/// Surfboard (Android) profile, a subset of the Surge format.
pub struct Surfboard;

impl Target for Surfboard {
    fn native_formats(&self) -> &'static [SourceFormat] {
        &[SourceFormat::Surge]
    }
    fn id(&self) -> &'static str {
        "surfboard"
    }
    fn extension(&self) -> &'static str {
        "conf"
    }
    fn emit(&self, cfg: &Config, opts: &ConvertOptions, d: &mut Diagnostics) -> String {
        surge::render(cfg, opts, d, surge::Flavor::Surfboard)
    }
}

/// All built-in targets.
pub fn targets() -> Vec<Box<dyn Target>> {
    vec![
        Box::new(Mihomo),
        Box::new(SingBox),
        Box::new(Xray),
        Box::new(V2ray),
        Box::new(Uri),
        Box::new(QuantumultX),
        Box::new(Shadowrocket),
        Box::new(Egern),
        Box::new(Loon),
        Box::new(Stash),
        Box::new(Clash),
        Box::new(Surge),
        Box::new(Surfboard),
    ]
}

/// Looks a target up by id (accepts common aliases).
pub fn target_by_id(id: &str) -> Option<Box<dyn Target>> {
    match id.to_ascii_lowercase().as_str() {
        "mihomo" | "clash-meta" | "clashmeta" | "meta" => Some(Box::new(Mihomo)),
        "sing-box" | "singbox" | "sb" => Some(Box::new(SingBox)),
        "xray" | "xray-core" => Some(Box::new(Xray)),
        "v2ray" | "v2rayn" | "base64" => Some(Box::new(V2ray)),
        "uri" | "links" => Some(Box::new(Uri)),
        "quantumultx" | "quanx" | "qx" => Some(Box::new(QuantumultX)),
        "shadowrocket" | "sr" => Some(Box::new(Shadowrocket)),
        "egern" => Some(Box::new(Egern)),
        "loon" => Some(Box::new(Loon)),
        "clash" | "clash-premium" | "clashpremium" => Some(Box::new(Clash)),
        "stash" => Some(Box::new(Stash)),
        "surge" | "surge5" | "surge-mac" => Some(Box::new(Surge)),
        "surfboard" => Some(Box::new(Surfboard)),
        _ => None,
    }
}

/// Name of the group added when the input has no groups.
#[doc(hidden)]
pub const DEFAULT_GROUP: &str = "PROXY";

/// The groups and rules to render. A bare node list gets one selector with
/// every node and a final rule, so the output is usable on its own.
#[doc(hidden)]
pub fn default_groups(
    cfg: &Config,
    opts: &ConvertOptions,
    d: &mut Diagnostics,
) -> (Vec<Group>, Vec<Rule>) {
    if !cfg.groups.is_empty() || !cfg.rules.is_empty() || !opts.add_defaults {
        return (cfg.groups.clone(), cfg.rules.clone());
    }
    let mut name = DEFAULT_GROUP.to_string();
    while cfg.proxies.iter().any(|p| p.name == name) {
        name.push('_');
    }
    d.info(
        Kind::Repaired,
        "proxy-groups",
        None,
        format!("the input has no groups or rules; added a {name:?} selector with every node and `MATCH,{name}`"),
    );
    let mut members: Vec<String> = cfg.proxies.iter().map(|p| p.name.clone()).collect();
    members.push("DIRECT".into());
    let g = Group {
        name: name.clone(),
        kind: GroupKind::Select,
        members,
        use_providers: cfg.proxy_providers.iter().map(|(k, _)| k.clone()).collect(),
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
        extra: Vec::new(),
    };
    let r = Rule {
        matcher: Matcher::Match,
        target: name.clone(),
        no_resolve: false,
        src: false,
        raw: format!("MATCH,{name}"),
    };
    (vec![g], vec![r])
}

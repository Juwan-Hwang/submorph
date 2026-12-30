//! Local, lossless proxy subscription converter.
//!
//! submorph reads a subscription in any common format and writes it for
//! another client, reporting everything it cannot carry over as a
//! [`Diagnostic`] instead of dropping it silently.
//!
//! - **Inputs**: Clash/Mihomo YAML or JSON, sing-box JSON, Surge, Loon and
//!   Quantumult X configs, share links (`ss`, `ssr`, `vmess`, `vless`,
//!   `trojan`, `hysteria`, `hysteria2`/`hy2`, `tuic`, `anytls`,
//!   `naive+https`/`naive+quic`, `wireguard`, `socks`, `http`) and Base64
//!   subscriptions. The format is detected; see [`parse`].
//! - **Outputs** ([`targets`]): mihomo YAML, sing-box JSON (1.12 to 1.14),
//!   Xray-core JSON, Stash, Clash, Surge, Surfboard, Quantumult X, Loon,
//!   Shadowrocket, Egern, and share links (plain or Base64).
//!
//! Conversion is pure and offline: nothing is fetched unless you call the
//! `fetch` module (behind the `fetch` feature).
//!
//! # Converting
//!
//! [`convert`] parses any supported input and renders it for a target,
//! named by its id (`mihomo`, `sing-box`, `xray`, `surge`, ...; see
//! [`target_by_id`] for the aliases):
//!
//! ```
//! use submorph::{ConvertOptions, Severity, convert};
//!
//! let clash = r#"
//! proxies:
//!   - name: HK
//!     type: trojan
//!     server: hk.example.com
//!     port: 443
//!     password: secret
//!     sni: hk.example.com
//! proxy-groups:
//!   - name: Proxy
//!     type: select
//!     proxies: [HK, DIRECT]
//! rules:
//!   - MATCH,Proxy
//! "#;
//!
//! let out = convert(clash, "sing-box", &ConvertOptions::default())?;
//! assert_eq!(out.nodes_in, 1);
//!
//! let json: serde_json::Value = serde_json::from_str(&out.output).unwrap();
//! assert!(json["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == "HK"));
//!
//! // Everything that was approximated or dropped is reported.
//! for d in out.diagnostics.iter().filter(|d| d.severity >= Severity::Warning) {
//!     eprintln!("{d}");
//! }
//! # Ok::<(), submorph::ConvertError>(())
//! ```
//!
//! # Working with the parsed config
//!
//! [`parse`] gives the intermediate representation, a [`Config`], which
//! can be inspected or changed before it is rendered with
//! [`convert_config`]:
//!
//! ```
//! use submorph::{ConvertOptions, ParseOptions, convert_config, parse, target_by_id};
//!
//! let links = "trojan://secret@a.example.com:443#A\nss://YWVzLTEyOC1nY206cGFzcw@b.example.com:8388#B";
//! let (mut cfg, diagnostics) = parse(links, &ParseOptions::default())?;
//! assert_eq!(cfg.proxies.len(), 2);
//!
//! cfg.proxies.retain(|p| p.name != "B");
//!
//! let target = target_by_id("mihomo").unwrap();
//! let out = convert_config(&cfg, diagnostics, target.as_ref(), &ConvertOptions::default());
//! assert!(out.output.contains("name: A"));
//! assert!(!out.output.contains("name: B"));
//! # Ok::<(), submorph::ParseError>(())
//! ```
//!
//! # Several subscriptions
//!
//! [`convert_sources`] merges several inputs into one config (see
//! [`merge`]): the first is the base, later ones add their nodes, and a node
//! that appears in more than one source is written once.
//!
//! # Features
//!
//! - `fetch`: the `fetch` module, downloading subscriptions and proxy providers
//!   over HTTP(S) (pulls in `ureq` and `url`).
//! - `fast-regex` (default): faster group filters at the cost of a larger
//!   binary; matching is identical without it.
//! - `cli` (default): the `submorph` binary. `server`: its `serve`
//!   subcommand. Neither is needed by a library; depend with
//!   `default-features = false` (and `features = ["fetch"]` when you want
//!   downloads):
//!
//! ```toml
//! [dependencies]
//! submorph = { version = "0.1", default-features = false }
//! ```
//!
//! # Stability
//!
//! The documented API follows semantic versioning (in 0.x, a breaking
//! change bumps the minor version). Items hidden from these docs exist for
//! the submorph CLI, its server and its WebAssembly build and may change in
//! any release. Exact output text is not part of the API: conversions get
//! better between releases.

#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[doc(hidden)]
pub mod api;
pub mod diag;
#[cfg(feature = "fetch")]
#[cfg_attr(docsrs, doc(cfg(feature = "fetch")))]
pub mod fetch;
pub mod input;
pub mod merge;
pub mod model;
mod names;
pub mod output;
mod proxy_providers;
#[doc(hidden)]
#[cfg(feature = "server")]
pub mod server;
pub mod user_agents;
pub mod value;
mod variants;
pub mod yaml;

pub use diag::{Diagnostic, Diagnostics, Kind, Severity};
pub use input::{ParseError, ParseOptions, parse, parse_bytes};
pub use model::Config;
pub use output::mihomo::MihomoVersion;
pub use output::singbox::SingBoxVersion;
pub use output::xray::XrayVersion;
pub use output::{Target, target_by_id, targets};

/// Options for a conversion.
///
/// Start from [`ConvertOptions::default`] and change the fields you need:
///
/// ```
/// let mut opts = submorph::ConvertOptions::default();
/// opts.add_defaults = false;
/// opts.sing_box_version = submorph::SingBoxVersion::V1_13;
/// opts.mihomo_version = submorph::MihomoVersion::V1_19_36;
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConvertOptions {
    /// Add a selector group, a final rule and a listening port when the input
    /// has none (a bare node list), so the output loads and works on its own.
    /// On by default.
    pub add_defaults: bool,
    /// Rule-provider contents supplied by the caller, by provider name. The
    /// lines are inlined (sing-box cannot read Clash rule lists remotely).
    /// Either form [`provider_lines`] reads is accepted.
    pub provider_contents: Vec<(String, String)>,
    /// Proxy-provider contents supplied by the caller (downloaded node
    /// lists in any input format), by provider name.
    ///
    /// mihomo, Stash and Clash download a provider's nodes themselves; Loon,
    /// Quantumult X and Egern take remote (`http`) node lists. Every other
    /// client only sees nodes written into its config. When the content of
    /// a provider is here (or the provider is `inline`), its nodes are
    /// written in the way mihomo would load them: the provider's `filter`,
    /// `exclude-filter`, `exclude-type` and `override` apply, and each group
    /// that uses the provider lists the nodes that pass the group's own
    /// filters. A provider without content is reported, and so is a group
    /// left with nothing but `DIRECT`. `fetch::convert_sources` (feature
    /// `fetch`) fills this in by downloading the providers.
    pub proxy_provider_contents: Vec<(String, Vec<u8>)>,
    /// The sing-box release the `sing-box` target writes for; node types
    /// added after it are dropped with a diagnostic (see [`SingBoxVersion`]).
    pub sing_box_version: SingBoxVersion,
    /// The mihomo release the `mihomo` target writes for; proxy and listener
    /// types added after it are dropped with a diagnostic (see
    /// [`MihomoVersion`]).
    pub mihomo_version: MihomoVersion,
    /// The Xray-core release the `xray` target writes for; settings it
    /// deprecated are written the old way for older releases (see
    /// [`XrayVersion`]).
    pub xray_version: XrayVersion,
    /// How the input is parsed.
    pub parse: ParseOptions,
}

impl Default for ConvertOptions {
    fn default() -> Self {
        ConvertOptions {
            add_defaults: true,
            provider_contents: Vec::new(),
            proxy_provider_contents: Vec::new(),
            sing_box_version: SingBoxVersion::default(),
            mihomo_version: MihomoVersion::default(),
            xray_version: XrayVersion::default(),
            parse: ParseOptions::default(),
        }
    }
}

/// The result of a conversion.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Converted {
    /// The rendered config, in the target's format.
    pub output: String,
    /// Everything repaired, approximated or dropped on the way, from parsing
    /// and from rendering.
    pub diagnostics: Diagnostics,
    /// Number of nodes read from the input.
    pub nodes_in: usize,
}

/// A conversion that produced nothing.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ConvertError {
    /// No target has this id (see [`target_by_id`]).
    UnknownTarget(String),
    /// The input held nothing usable.
    Parse(ParseError),
}

impl std::fmt::Display for ConvertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConvertError::UnknownTarget(t) => {
                let ids: Vec<&str> = output::targets().iter().map(|t| t.id()).collect();
                write!(
                    f,
                    "unknown target `{t}` (expected one of: {})",
                    ids.join(", ")
                )
            }
            ConvertError::Parse(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for ConvertError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConvertError::Parse(e) => Some(e),
            ConvertError::UnknownTarget(_) => None,
        }
    }
}

impl From<ParseError> for ConvertError {
    fn from(e: ParseError) -> Self {
        ConvertError::Parse(e)
    }
}

/// Parses `input` (any supported format) and renders it for `target`, a
/// target id or alias (see [`target_by_id`]).
///
/// ```
/// let out = submorph::convert(
///     "trojan://secret@example.com:443?sni=example.com#HK",
///     "mihomo",
///     &submorph::ConvertOptions::default(),
/// )?;
/// assert!(out.output.contains("type: trojan"));
/// # Ok::<(), submorph::ConvertError>(())
/// ```
pub fn convert(
    input: &str,
    target: &str,
    opts: &ConvertOptions,
) -> Result<Converted, ConvertError> {
    convert_bytes(input.as_bytes(), target, opts)
}

/// Like [`convert`], for raw bytes (UTF-16 and invalid UTF-8 are handled).
pub fn convert_bytes(
    input: &[u8],
    target: &str,
    opts: &ConvertOptions,
) -> Result<Converted, ConvertError> {
    convert_sources(&[input], target, opts)
}

/// Converts several subscriptions merged into one (see [`merge::merge`]):
/// the first is the base, later ones add their nodes. A source that cannot
/// be parsed is skipped with a warning, unless every source fails.
pub fn convert_sources(
    inputs: &[&[u8]],
    target: &str,
    opts: &ConvertOptions,
) -> Result<Converted, ConvertError> {
    let t = target_by_id(target).ok_or_else(|| ConvertError::UnknownTarget(target.to_string()))?;
    let (cfg, d) = parse_sources(inputs, opts)?;
    Ok(convert_config(&cfg, d, t.as_ref(), opts))
}

/// The parsing half of [`convert_sources`]: one config from one or more
/// subscriptions, with the caller's rule-provider contents applied.
pub fn parse_sources(
    inputs: &[&[u8]],
    opts: &ConvertOptions,
) -> Result<(Config, Diagnostics), ConvertError> {
    if let [input] = inputs {
        let (mut cfg, mut d) = parse_bytes(input, &opts.parse).map_err(ConvertError::Parse)?;
        apply_provider_contents(&mut cfg, opts, &mut d);
        return Ok((cfg, d));
    }
    let mut d = Diagnostics::default();
    let mut cfgs = Vec::new();
    let mut first_err = None;
    for (i, input) in inputs.iter().enumerate() {
        match parse_bytes(input, &opts.parse) {
            Ok((c, sd)) => {
                d.extend(sd);
                cfgs.push((i + 1, c));
            }
            Err(e) => {
                d.error(
                    Kind::Invalid,
                    format!("source #{}", i + 1),
                    None,
                    format!("skipped: {}", e.message),
                );
                first_err.get_or_insert(e);
            }
        }
    }
    if cfgs.is_empty() {
        return Err(ConvertError::Parse(first_err.unwrap_or_else(|| {
            ParseError {
                message: "no input".into(),
                details: Vec::new(),
            }
        })));
    }
    let mut cfg = merge::merge(cfgs, &mut d);
    apply_provider_contents(&mut cfg, opts, &mut d);
    Ok((cfg, d))
}

/// The rendering half of [`convert_sources`]: `cfg` (with the diagnostics
/// from parsing it) rendered for `target`.
pub fn convert_config(
    cfg: &Config,
    mut d: Diagnostics,
    target: &dyn Target,
    opts: &ConvertOptions,
) -> Converted {
    let output = target.render(cfg, opts, &mut d);
    Converted {
        output,
        diagnostics: d,
        nodes_in: cfg.proxies.len(),
    }
}

/// Fills rule-provider payloads from
/// [`ConvertOptions::provider_contents`]; a name no provider has is reported.
/// [`parse_sources`] and the `convert` functions call this.
pub fn apply_provider_contents(cfg: &mut Config, opts: &ConvertOptions, d: &mut Diagnostics) {
    for (name, text) in &opts.provider_contents {
        let Some(p) = cfg.rule_providers.iter_mut().find(|p| &p.name == name) else {
            d.warn(
                Kind::Invalid,
                format!("rule-provider {name:?}"),
                None,
                "content was supplied but the config has no provider by that name",
            );
            continue;
        };
        p.payload = provider_lines(text);
    }
}

/// Reads a Clash rule list in YAML (`payload:`) or text form into lines.
///
/// ```
/// let lines = submorph::provider_lines("payload:\n  - DOMAIN-SUFFIX,example.com\n");
/// assert_eq!(lines, ["DOMAIN-SUFFIX,example.com"]);
/// assert_eq!(submorph::provider_lines("# comment\n+.example.org\n"), ["+.example.org"]);
/// ```
pub fn provider_lines(text: &str) -> Vec<String> {
    let text = text.trim_start_matches('\u{feff}');
    if text.lines().any(|l| l.trim_start().starts_with("payload:"))
        && let Ok((v, _)) = yaml::parse(text, yaml::Limits::default())
        && let Some(list) = v.get("payload")
    {
        return list.as_str_list();
    }
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("//"))
        .map(|l| {
            l.trim_start_matches("- ")
                .trim_matches('\'')
                .trim_matches('"')
                .to_string()
        })
        .collect()
}

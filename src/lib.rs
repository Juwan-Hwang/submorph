//! submorph: a local subscription converter.
//!
//! Inputs: Clash/Mihomo YAML or JSON, sing-box JSON, share links
//! (ss, ssr, vmess, vless, trojan, hysteria, hysteria2/hy2, tuic, anytls,
//! naive+https/naive+quic, wireguard, socks, http) and Base64 subscriptions.
//! Outputs: mihomo YAML, sing-box JSON (1.12 to 1.14), Xray-core JSON,
//! Stash, Clash, Surge, Surfboard, Quantumult X, Loon, Shadowrocket, Egern
//! and share links.
//!
//! Everything that cannot be carried over is reported as a [`diag::Diagnostic`]
//! instead of being dropped silently.
//!
//! ```
//! let input = "trojan://secret@example.com:443?sni=example.com#HK";
//! let out = submorph::convert(input, "sing-box", &submorph::ConvertOptions::default()).unwrap();
//! assert!(out.output.contains("\"type\": \"trojan\""));
//! ```

pub mod api;
pub mod diag;
#[cfg(feature = "fetch")]
pub mod fetch;
pub mod input;
pub mod merge;
pub mod model;
mod names;
pub mod output;
pub mod proxy_providers;
#[cfg(feature = "server")]
pub mod server;
pub mod user_agents;
pub mod value;
pub mod variants;
pub mod yaml;

pub use diag::{Diagnostic, Diagnostics, Kind, Severity};
pub use input::{ParseError, ParseOptions, parse, parse_bytes};
pub use model::Config;
pub use output::singbox::SingBoxVersion;
pub use output::{Target, target_by_id, targets};

/// Options for rendering.
#[derive(Debug, Clone)]
pub struct ConvertOptions {
    /// Add a selector group, a final rule and a listening port when the input
    /// has none (a bare node list), so the output loads and works on its own.
    pub add_defaults: bool,
    /// Rule-provider contents supplied by the caller, by provider name. The
    /// lines are inlined (sing-box cannot read Clash rule lists remotely).
    pub provider_contents: Vec<(String, String)>,
    /// Proxy-provider contents supplied by the caller (downloaded node
    /// lists in any input format), by provider name. Targets that cannot read
    /// a provider get its nodes written into the config; see
    /// [`proxy_providers`].
    pub proxy_provider_contents: Vec<(String, Vec<u8>)>,
    /// The sing-box release the `sing-box` target writes for; node types
    /// added after it are dropped with a diagnostic (see [`SingBoxVersion`]).
    pub sing_box_version: SingBoxVersion,
    pub parse: ParseOptions,
}

impl Default for ConvertOptions {
    fn default() -> Self {
        ConvertOptions {
            add_defaults: true,
            provider_contents: Vec::new(),
            proxy_provider_contents: Vec::new(),
            sing_box_version: SingBoxVersion::default(),
            parse: ParseOptions::default(),
        }
    }
}

/// The result of a conversion.
#[derive(Debug, Clone)]
pub struct Converted {
    pub output: String,
    pub diagnostics: Diagnostics,
    /// Number of nodes read from the input.
    pub nodes_in: usize,
}

/// A conversion that produced nothing.
#[derive(Debug, Clone, PartialEq)]
pub enum ConvertError {
    UnknownTarget(String),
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

impl std::error::Error for ConvertError {}

/// Parses `input` (any supported format) and renders it for `target`.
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

/// Fills rule-provider payloads from caller-supplied contents.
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

/// Reads a Clash rule list in yaml (`payload:`) or text form into lines.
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

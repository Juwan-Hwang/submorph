//! The JSON contract of the web UI (`web/src/engine.ts`), shared by the
//! WebAssembly build (`crates/submorph-wasm`) and `submorph serve`.
//!
//! Results are JSON strings: `{"ok":true,"result":...}` or
//! `{"ok":false,"code":...,"message":...}`, where `code` is one of the UI's
//! `EngineErrorCode`s. Outputs are exactly what [`crate::convert`] renders.

use std::collections::{HashMap, HashSet};

use crate::diag::{Diagnostic, Kind, Severity, proxy_loc};
use crate::model::{Config, Protocol, SourceFormat};
use crate::{ConvertOptions, Diagnostics, MihomoVersion, SingBoxVersion, Target, XrayVersion};
use serde_json::{Map, Value, json};

/// Crate version, shown in the UI.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Target ids in the order the web UI shows them.
pub const UI_ORDER: [&str; 13] = [
    "mihomo",
    "sing-box",
    "xray",
    "stash",
    "clash",
    "surge",
    "surfboard",
    "quantumultx",
    "loon",
    "shadowrocket",
    "egern",
    "v2ray",
    "uri",
];

/// Options as the UI sends them.
#[derive(Debug, Default)]
pub struct UiOptions {
    pub convert: ConvertOptions,
    pub strict: bool,
}

/// Parses the UI's options object. Unknown keys are ignored; a value of the
/// wrong type is an error so a UI bug does not silently change the output.
pub fn parse_options(json: &str) -> Result<UiOptions, String> {
    let mut o = UiOptions::default();
    if json.trim().is_empty() {
        return Ok(o);
    }
    let v: Value = serde_json::from_str(json).map_err(|e| format!("options: {e}"))?;
    let Some(m) = v.as_object() else {
        return Err("options must be a JSON object".into());
    };
    for (k, v) in m {
        match k.as_str() {
            "add_defaults" => {
                o.convert.add_defaults = v
                    .as_bool()
                    .ok_or("options.add_defaults must be a boolean")?
            }
            "strict" => o.strict = v.as_bool().ok_or("options.strict must be a boolean")?,
            "sing_box_version" => {
                o.convert.sing_box_version = v
                    .as_str()
                    .ok_or("options.sing_box_version must be a string")?
                    .parse()
                    .map_err(|e| format!("options.sing_box_version: {e}"))?
            }
            "mihomo_version" => {
                o.convert.mihomo_version = v
                    .as_str()
                    .ok_or("options.mihomo_version must be a string")?
                    .parse()
                    .map_err(|e| format!("options.mihomo_version: {e}"))?
            }
            "xray_version" => {
                o.convert.xray_version = v
                    .as_str()
                    .ok_or("options.xray_version must be a string")?
                    .parse()
                    .map_err(|e| format!("options.xray_version: {e}"))?
            }
            "providers" => {
                let p = v.as_object().ok_or("options.providers must be an object")?;
                for (name, text) in p {
                    let text = text
                        .as_str()
                        .ok_or_else(|| format!("options.providers.{name} must be a string"))?;
                    o.convert
                        .provider_contents
                        .push((name.clone(), text.to_string()));
                }
            }
            "proxy_providers" => {
                let p = v
                    .as_object()
                    .ok_or("options.proxy_providers must be an object")?;
                for (name, text) in p {
                    let text = text.as_str().ok_or_else(|| {
                        format!("options.proxy_providers.{name} must be a string")
                    })?;
                    o.convert
                        .proxy_provider_contents
                        .push((name.clone(), text.as_bytes().to_vec()));
                }
            }
            _ => {}
        }
    }
    Ok(o)
}

fn fail(code: &str, message: impl Into<String>) -> String {
    json!({"ok": false, "code": code, "message": message.into()}).to_string()
}

fn ok(result: Value) -> String {
    json!({"ok": true, "result": result}).to_string()
}

/// The UI's lower-case protocol id.
pub fn protocol_id(p: &Protocol) -> String {
    match p {
        Protocol::Socks5 { .. } => "socks".into(),
        other => other.clash_type().to_ascii_lowercase(),
    }
}

fn source_format(cfg: &Config, input: &str) -> &'static str {
    match cfg.source {
        SourceFormat::ClashYaml | SourceFormat::ClashJson => "clash",
        SourceFormat::SingBox => "sing-box",
        SourceFormat::Surge => "surge",
        SourceFormat::QuantumultX => "quantumultx",
        SourceFormat::Loon => "loon",
        SourceFormat::Links => {
            if input.contains("://") {
                "uri"
            } else {
                "base64"
            }
        }
    }
}

fn kind_id(k: Kind) -> &'static str {
    match k {
        Kind::Repaired => "repaired",
        Kind::Invalid => "invalid",
        Kind::Unsupported => "unsupported",
        Kind::Approximated => "approximated",
        Kind::FieldDropped => "field-dropped",
        Kind::Renamed => "renamed",
    }
}

fn level_id(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Warning => "warning",
        Severity::Error => "error",
    }
}

/// `proxy "name"` location → node name, for every node in the config.
fn node_locations(cfg: &Config) -> HashMap<String, usize> {
    cfg.proxies
        .iter()
        .enumerate()
        .map(|(i, p)| (proxy_loc(&p.name), i))
        .collect()
}

/// Indexes of nodes the diagnostics say were dropped: an error located at
/// the node itself (`proxy "name"`, as every target reports a dropped node).
fn dropped_nodes(d: &[Diagnostic], locs: &HashMap<String, usize>) -> HashMap<usize, usize> {
    let mut out = HashMap::new();
    for (di, x) in d.iter().enumerate() {
        if x.severity == Severity::Error
            && let Some(&i) = locs.get(&x.location)
        {
            out.entry(i).or_insert(di);
        }
    }
    out
}

fn diag_json(x: &Diagnostic, cfg: &Config, locs: &HashMap<String, usize>) -> Value {
    let mut m = Map::new();
    m.insert("level".into(), level_id(x.severity).into());
    m.insert("kind".into(), kind_id(x.kind).into());
    if let Some(&i) = locs.get(&x.location) {
        m.insert("node".into(), cfg.proxies[i].name.clone().into());
    }
    if !x.location.is_empty() {
        m.insert("location".into(), x.location.clone().into());
    }
    if let Some(f) = &x.field {
        m.insert("field".into(), f.clone().into());
    }
    m.insert("message".into(), x.message.clone().into());
    Value::Object(m)
}

/// A parsed input, ready to render for any target.
struct Parsed {
    cfg: Config,
    diags: Diagnostics,
    source: &'static str,
}

fn parse_input(input: &str, opts: &ConvertOptions) -> Result<Parsed, String> {
    if input.trim().is_empty() {
        return Err(fail("empty", "the input is empty"));
    }
    if input.len() > opts.parse.max_bytes {
        return Err(fail(
            "too-large",
            format!(
                "input is {} bytes, over the {} byte limit",
                input.len(),
                opts.parse.max_bytes
            ),
        ));
    }
    let (mut cfg, mut diags) = crate::parse_bytes(input.as_bytes(), &opts.parse)
        .map_err(|e| fail("parse", e.to_string()))?;
    crate::apply_provider_contents(&mut cfg, opts, &mut diags);
    let source = source_format(&cfg, input);
    Ok(Parsed { cfg, diags, source })
}

fn render(p: &Parsed, t: &dyn Target, opts: &ConvertOptions) -> (String, Diagnostics) {
    let mut d = p.diags.clone();
    let out = t.render(&p.cfg, opts, &mut d);
    (out, d)
}

/// Converts `input` for `target`. `ms` is filled in by the caller's clock.
/// The output is exactly what `submorph -t <target>` prints for the same
/// input and options.
pub fn convert_json(
    input: &str,
    target: &str,
    options_json: &str,
    clock: &dyn Fn() -> f64,
) -> String {
    let t0 = clock();
    let opts = match parse_options(options_json) {
        Ok(o) => o,
        Err(e) => return fail("internal", e),
    };
    let Some(t) = crate::target_by_id(target.trim()) else {
        return fail("unknown-target", format!("unknown target `{target}`"));
    };
    let p = match parse_input(input, &opts.convert) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let (output, d) = render(&p, t.as_ref(), &opts.convert);
    let locs = node_locations(&p.cfg);
    let dropped = dropped_nodes(&d.items, &locs);
    if opts.strict {
        let errors = d
            .items
            .iter()
            .filter(|x| x.severity == Severity::Error)
            .count();
        if errors > 0 {
            return fail(
                "strict",
                format!("strict mode: {errors} item(s) dropped for {}", t.id()),
            );
        }
    }
    let nodes: Vec<Value> = p
        .cfg
        .proxies
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let mut m = Map::new();
            m.insert("name".into(), n.name.clone().into());
            m.insert("protocol".into(), protocol_id(&n.protocol).into());
            if !n.server.is_empty() {
                m.insert("server".into(), n.server.clone().into());
            }
            if n.port != 0 {
                m.insert("port".into(), n.port.into());
            }
            m.insert("keptByTarget".into(), (!dropped.contains_key(&i)).into());
            Value::Object(m)
        })
        .collect();
    let diagnostics: Vec<Value> = d
        .items
        .iter()
        .map(|x| diag_json(x, &p.cfg, &locs))
        .collect();
    let ms = (clock() - t0).max(0.0);
    ok(json!({
        "output": output,
        "fileExt": t.extension(),
        "sourceFormat": p.source,
        "nodes": nodes,
        "diagnostics": diagnostics,
        "ms": ms,
    }))
}

/// Which node survives into which target, for every target at once: the
/// input is parsed once and rendered per target. Shape matches the UI's
/// `MatrixResult`. Strict mode is ignored (the matrix never fails).
pub fn matrix_json(input: &str, options_json: &str) -> String {
    let opts = match parse_options(options_json) {
        Ok(o) => o,
        Err(e) => return fail("internal", e),
    };
    let p = match parse_input(input, &opts.convert) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let locs = node_locations(&p.cfg);
    let n = p.cfg.proxies.len();
    let mut cells: Vec<Vec<Value>> = vec![Vec::with_capacity(UI_ORDER.len()); n];
    let mut totals = Vec::with_capacity(UI_ORDER.len());
    for id in UI_ORDER {
        let t = crate::target_by_id(id).expect("UI target ids are valid");
        let (_, d) = render(&p, t.as_ref(), &opts.convert);
        let dropped = dropped_nodes(&d.items, &locs);
        totals.push(n - dropped.len());
        for (i, row) in cells.iter_mut().enumerate() {
            row.push(match dropped.get(&i) {
                Some(&di) => d.items[di].message.clone().into(),
                None => Value::Null,
            });
        }
    }
    // Rows are keyed by name like the UI's fallback matrix: duplicate names
    // were already made unique by the parser, so this is one row per node.
    let mut seen = HashSet::new();
    let rows: Vec<Value> = p
        .cfg
        .proxies
        .iter()
        .zip(cells)
        .filter(|(x, _)| seen.insert(x.name.clone()))
        .map(|(x, c)| json!({"name": x.name, "protocol": protocol_id(&x.protocol), "cells": c}))
        .collect();
    ok(json!({"targets": UI_ORDER, "totals": totals, "rows": rows}))
}

/// Target ids and file extensions, in UI order.
pub fn targets_json() -> String {
    let list: Vec<Value> = UI_ORDER
        .iter()
        .map(|id| {
            let t = crate::target_by_id(id).expect("UI target ids are valid");
            json!({"id": t.id(), "fileExt": t.extension()})
        })
        .collect();
    Value::Array(list).to_string()
}

/// The options [`parse_options`] understands, as the UI's `OptionSpec[]`.
pub fn options_json() -> String {
    json!([
        {
            "key": "add_defaults",
            "type": "bool",
            "default": true,
            "label": {"en": "Complete bare node lists", "zh": "补全纯节点列表"},
            "help": {
                "en": "Add a selector group, a final rule and a listening port when the input has none, so the output works on its own.",
                "zh": "输入只有节点时，补上选择组、兜底规则和监听端口，使输出可直接使用。"
            }
        },
        {
            "key": "strict",
            "type": "bool",
            "default": false,
            "label": {"en": "Strict: fail if anything is dropped", "zh": "严格模式：有内容被丢弃即失败"},
            "help": {"en": "Same as the CLI --strict flag.", "zh": "与命令行 --strict 相同。"}
        },
        {
            "key": "sing_box_version",
            "type": "enum",
            "default": SingBoxVersion::default().as_str(),
            "choices": SingBoxVersion::ALL.map(SingBoxVersion::as_str),
            "targets": ["sing-box"],
            "label": {"en": "sing-box version", "zh": "sing-box 版本"},
            "help": {
                "en": "The sing-box release your client runs. Node types it does not have are left out, since one unknown type makes sing-box reject the whole config: NaiveProxy needs 1.13, Snell 1.14.",
                "zh": "客户端所用的 sing-box 版本。它不支持的节点类型会被略去，因为 sing-box 遇到一个不认识的类型就会拒绝整份配置：NaiveProxy 需要 1.13，Snell 需要 1.14。"
            }
        },
        {
            "key": "mihomo_version",
            "type": "enum",
            "default": MihomoVersion::default().as_str(),
            "choices": MihomoVersion::ALL.map(MihomoVersion::as_str),
            "targets": ["mihomo"],
            "label": {"en": "mihomo version", "zh": "mihomo 版本"},
            "help": {
                "en": "The mihomo release your client runs (1.19.34 also covers 1.19.35). Proxy and listener types it does not have are left out, since one unknown type makes mihomo reject the whole config: NaiveProxy and Sudoku v2 need 1.19.36.",
                "zh": "客户端所用的 mihomo 版本（1.19.34 也适用于 1.19.35）。它不支持的代理和监听类型会被略去，因为 mihomo 遇到一个不认识的类型就会拒绝整份配置：NaiveProxy 和 Sudoku v2 需要 1.19.36。"
            }
        },
        {
            "key": "xray_version",
            "type": "enum",
            "default": XrayVersion::default().as_str(),
            "choices": XrayVersion::ALL.map(XrayVersion::as_str),
            "targets": ["xray"],
            "label": {"en": "Xray version", "zh": "Xray 版本"},
            "help": {
                "en": "The Xray-core release your client runs. From 26.12.22, REJECT is written as freedom with a blocking firewall rule instead of the deprecated blackhole outbound.",
                "zh": "客户端所用的 Xray-core 版本。26.12.22 起，REJECT 写成带拦截 firewall 规则的 freedom，而不是已弃用的 blackhole 出站。"
            }
        },
        {
            "key": "providers",
            "type": "map",
            "default": {},
            "label": {"en": "Inline rule providers", "zh": "内联规则集"},
            "help": {
                "en": "Provider name → rule list contents, inlined into the output (sing-box cannot read Clash lists remotely).",
                "zh": "规则集名称 → 规则内容，直接写入输出（sing-box 无法远程读取 Clash 规则列表）。"
            }
        }
    ])
    .to_string()
}

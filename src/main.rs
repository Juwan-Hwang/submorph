//! Command-line front end.

use std::io::{Read, Write};
use std::process::ExitCode;

const USAGE: &str = "\
usage: submorph -t <TARGET> [options] [INPUT...]
       submorph serve [serve options]     (see `submorph serve --help`)

Reads a subscription (Clash/Mihomo YAML or JSON, sing-box JSON, Surge,
Surfboard, Quantumult X, Loon, share links or Base64) from INPUT or stdin and
writes the converted config to stdout. An INPUT may be a file, `-` (stdin)
or an http(s) subscription URL, fetched directly from this computer. With
several INPUTs the first one's groups and rules are kept and the others add
their nodes. A node that several inputs share (same server, port and
credentials) is kept once; where inputs of different formats write it
differently, each target gets the form written in its own format.

options:
  -t, --target ID          mihomo (clash-meta), sing-box, xray (Xray-core JSON),
                           stash, clash (original Clash / Premium), surge,
                           surfboard, quantumultx (quanx, qx), loon,
                           shadowrocket (sr), egern, v2ray (base64 links),
                           uri (plain links)
  -o, --output FILE        write the config to FILE instead of stdout
      --provider NAME=FILE inline a rule provider's list (repeatable)
      --sing-box-version V sing-box release the sing-box target writes for:
                           1.12 (default), 1.13 or 1.14 (a full version such
                           as 1.14.10 also works). Node types added after it
                           are dropped and reported: NaiveProxy needs 1.13,
                           Snell 1.14
      --mihomo-version V   mihomo release the mihomo target writes for:
                           1.19.34 (default, and releases up to 1.19.35) or
                           1.19.36 (and later 1.19.x). Proxy and listener
                           types added after it are dropped and reported:
                           NaiveProxy and Sudoku v2 need 1.19.36
      --xray-version V     Xray-core release the xray target writes for:
                           26.11.9 (default) or 26.12.22 (and later); 26.12.22
                           gets freedom with a firewall rule for REJECT
                           instead of the deprecated blackhole
      --no-defaults        do not add a group, final rule or port to bare node lists
      --no-fetch-providers do not load proxy providers; by default those the
                           target cannot read are downloaded (with their
                           `header`) or read (`file`), and their nodes
                           written into the output
      --home-dir DIR       where `file` proxy providers are read from, like
                           mihomo's -d (default: the first input file's
                           directory; none for stdin and URLs). A path outside
                           it is refused, as mihomo refuses it
      --diagnostics FMT    text (default, to stderr), json (to stderr) or none
      --strict             exit with status 2 when any item was dropped
      --user-agent UA      User-Agent for URL inputs (default: mihomo's, see
                           --list-clients). Repeat it, or mix it with --client,
                           to fetch each URL once per User-Agent and merge the
                           answers: a provider that answers each client in its
                           own format then gives every target its own form of
                           each node. Proxy providers use the first one
      --client ID          fetch URL inputs as this client: its exact User-Agent
                           (repeatable, like --user-agent)
      --list-clients       list the clients --client knows, with the source each
                           User-Agent was read from
      --timeout SECS       timeout per URL request (default 20)
      --max-size SIZE      largest URL response accepted, e.g. 16M (default 16M)
  -h, --help               show this help
  -V, --version            show the version";

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("submorph: {e}");
            ExitCode::from(1)
        }
    }
}

/// Parses `16M`, `512K`, `1G` or a plain byte count.
fn parse_size(s: &str) -> Result<usize, String> {
    let s = s.trim();
    let (num, mult) = match s.chars().last().map(|c| c.to_ascii_uppercase()) {
        Some('K') => (&s[..s.len() - 1], 1usize << 10),
        Some('M') => (&s[..s.len() - 1], 1 << 20),
        Some('G') => (&s[..s.len() - 1], 1 << 30),
        _ => (s, 1),
    };
    num.trim()
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("invalid size {s:?} (expected e.g. 16M)"))
}

fn is_url(s: &str) -> bool {
    let l = s.get(..8).unwrap_or(s).to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

fn run() -> Result<ExitCode, String> {
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("serve") {
        args.next();
        return serve(args.collect());
    }
    let mut target = None;
    let mut inputs: Vec<String> = Vec::new();
    let mut output = None;
    let mut diag_fmt = "text".to_string();
    let mut strict = false;
    let mut fetch_providers = true;
    let mut opts = submorph::ConvertOptions::default();
    let mut fetch = submorph::fetch::FetchOptions::default();
    let mut agents: Vec<String> = Vec::new();
    let mut home_dir = None;
    while let Some(a) = args.next() {
        let mut val = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(ExitCode::SUCCESS);
            }
            "-V" | "--version" => {
                println!("submorph {}", env!("CARGO_PKG_VERSION"));
                return Ok(ExitCode::SUCCESS);
            }
            "-t" | "--target" => target = Some(val(&a)?),
            "-o" | "--output" => output = Some(val(&a)?),
            "--diagnostics" => diag_fmt = val(&a)?,
            "--sing-box-version" => {
                opts.sing_box_version = val(&a)?
                    .parse()
                    .map_err(|e| format!("--sing-box-version: {e}"))?
            }
            "--mihomo-version" => {
                opts.mihomo_version = val(&a)?
                    .parse()
                    .map_err(|e| format!("--mihomo-version: {e}"))?
            }
            "--xray-version" => {
                opts.xray_version = val(&a)?
                    .parse()
                    .map_err(|e| format!("--xray-version: {e}"))?
            }
            "--no-defaults" => opts.add_defaults = false,
            "--no-fetch-providers" => fetch_providers = false,
            "--home-dir" => home_dir = Some(std::path::PathBuf::from(val(&a)?)),
            "--strict" => strict = true,
            "--user-agent" => agents.push(val(&a)?),
            "--client" => {
                let id = val(&a)?;
                let c = submorph::user_agents::client(&id).ok_or_else(|| {
                    format!(
                        "unknown client {id:?} (expected one of: {})",
                        submorph::user_agents::ids()
                    )
                })?;
                agents.push(c.user_agent.to_string());
            }
            "--list-clients" => {
                for c in submorph::user_agents::CLIENTS {
                    println!("{:<16} {}\n{:<16} {}\n", c.id, c.user_agent, "", c.source);
                }
                return Ok(ExitCode::SUCCESS);
            }
            "--timeout" => {
                let v = val(&a)?;
                let secs: f64 = v
                    .parse()
                    .ok()
                    .filter(|s: &f64| *s > 0.0 && s.is_finite())
                    .ok_or_else(|| format!("invalid --timeout {v:?}"))?;
                fetch.timeout = std::time::Duration::from_secs_f64(secs);
            }
            "--max-size" => fetch.max_bytes = parse_size(&val(&a)?)?,
            "--provider" => {
                let v = val(&a)?;
                let (name, file) = v.split_once('=').ok_or("--provider expects NAME=FILE")?;
                let text = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
                opts.provider_contents.push((
                    name.to_string(),
                    String::from_utf8_lossy(&text).into_owned(),
                ));
            }
            s if s.starts_with('-') && s != "-" => {
                return Err(format!("unknown option {s}\n\n{USAGE}"));
            }
            _ => inputs.push(a),
        }
    }
    let target = target.ok_or_else(|| format!("missing --target\n\n{USAGE}"))?;
    if submorph::target_by_id(&target).is_none() {
        return Err(submorph::ConvertError::UnknownTarget(target).to_string());
    }
    if inputs.is_empty() {
        inputs.push("-".into());
    }
    if inputs.iter().filter(|i| *i == "-").count() > 1 {
        return Err("stdin (`-`) can only be read once".into());
    }
    // mihomo reads `file` providers from its home directory; a config is
    // usually kept there, so its own directory stands in for it
    fetch.provider_dir = home_dir
        .or_else(|| {
            let first = inputs.iter().find(|i| *i != "-" && !is_url(i))?;
            let dir = std::path::Path::new(first).parent()?;
            Some(if dir.as_os_str().is_empty() {
                ".".into()
            } else {
                dir.to_path_buf()
            })
        })
        .and_then(|d| std::path::absolute(d).ok());
    if let Some(first) = agents.first() {
        // proxy providers are downloaded as the first client
        fetch.user_agent.clone_from(first);
    } else {
        agents.push(fetch.user_agent.clone());
    }
    let mut bodies = Vec::with_capacity(inputs.len());
    // a later User-Agent's fetch that failed: its answer is left out
    let mut fetch_diags = submorph::Diagnostics::default();
    for input in &inputs {
        let bytes = if input == "-" {
            let mut b = Vec::new();
            std::io::stdin()
                .read_to_end(&mut b)
                .map_err(|e| e.to_string())?;
            b
        } else if is_url(input) {
            let who = |agent: usize| match agents.len() {
                1 => String::new(),
                _ => format!(" (as {:?})", agents[agent]),
            };
            let got = submorph::fetch::fetch_each_lenient(&[input.as_str()], &agents, &fetch)
                .map_err(|f| format!("{}{}: {}", redact(input), who(f.agent), f.error))?;
            for f in &got.skipped {
                fetch_diags.warn(
                    submorph::Kind::Unsupported,
                    format!("{}{}", redact(input), who(f.agent)),
                    None,
                    format!(
                        "could not be fetched ({}); this client's answer is left out",
                        f.error
                    ),
                );
            }
            bodies.extend(got.answers.into_iter().flatten().map(|f| f.body));
            continue;
        } else {
            std::fs::read(input).map_err(|e| format!("{input}: {e}"))?
        };
        bodies.push(bytes);
    }
    let slices: Vec<&[u8]> = bodies.iter().map(Vec::as_slice).collect();
    let mut res = if fetch_providers {
        submorph::fetch::convert_sources(&slices, &target, &opts, &fetch)
    } else {
        submorph::convert_sources(&slices, &target, &opts)
    }
    .map_err(|e| e.to_string())?;
    // the fetches came first, so their warnings do too
    fetch_diags.extend(std::mem::take(&mut res.diagnostics));
    res.diagnostics = fetch_diags;
    match output {
        Some(path) => std::fs::write(&path, &res.output).map_err(|e| format!("{path}: {e}"))?,
        None => std::io::stdout()
            .write_all(res.output.as_bytes())
            .map_err(|e| e.to_string())?,
    }
    match diag_fmt.as_str() {
        "none" => {}
        "json" => {
            let list: Vec<_> = res.diagnostics.items.iter().map(|d| d.to_json()).collect();
            eprintln!("{}", serde_json::Value::Array(list));
        }
        _ => {
            for d in &res.diagnostics.items {
                eprintln!("{d}");
            }
        }
    }
    let dropped = res
        .diagnostics
        .items
        .iter()
        .any(|d| d.severity == submorph::Severity::Error);
    Ok(if strict && dropped {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

/// A URL with its query and fragment hidden (subscription tokens live there).
fn redact(url: &str) -> String {
    let cut = url.find(['?', '#']).unwrap_or(url.len());
    if cut < url.len() {
        format!("{}?…", &url[..cut])
    } else {
        url.to_string()
    }
}

#[cfg(feature = "server")]
fn serve(args: Vec<String>) -> Result<ExitCode, String> {
    submorph::server::main(args).map(|()| ExitCode::SUCCESS)
}

#[cfg(not(feature = "server"))]
fn serve(_args: Vec<String>) -> Result<ExitCode, String> {
    Err("this build has no server; rebuild with `cargo build --release --features server`".into())
}

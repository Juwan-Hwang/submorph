//! Parses a subscription and lists its nodes, groups and rules, then writes
//! the nodes as share links: working with the [`submorph::Config`] IR
//! directly.
//!
//! ```sh
//! cargo run --example inspect -- subscription.txt
//! ```

use submorph::model::{Config, Protocol};
use submorph::{ConvertOptions, ParseOptions, convert_config, parse_bytes, target_by_id};

const SAMPLE: &str = "trojan://secret@a.example.com:443?sni=a.example.com#A\n\
ss://YWVzLTEyOC1nY206cGFzcw@b.example.com:8388#B\n";

fn describe(cfg: &Config) {
    for p in &cfg.proxies {
        let kind = match &p.protocol {
            Protocol::Shadowsocks { cipher, .. } => format!("shadowsocks ({cipher})"),
            other => other.clash_type().to_string(),
        };
        println!("node  {:<20} {kind} {}:{}", p.name, p.server, p.port);
    }
    for g in &cfg.groups {
        println!(
            "group {:<20} {} {:?}",
            g.name,
            g.kind.clash_type(),
            g.members
        );
    }
    println!("{} rules", cfg.rules.len());
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = match std::env::args_os().nth(1) {
        Some(path) => std::fs::read(path)?,
        None => SAMPLE.as_bytes().to_vec(),
    };
    let (cfg, diagnostics) = parse_bytes(&input, &ParseOptions::default())?;
    describe(&cfg);

    let links = target_by_id("uri").expect("built-in target");
    let out = convert_config(
        &cfg,
        diagnostics,
        links.as_ref(),
        &ConvertOptions::default(),
    );
    print!("{}", out.output);
    for d in &out.diagnostics {
        eprintln!("{d}");
    }
    Ok(())
}

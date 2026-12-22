//! Converts a Clash/Mihomo YAML file to a sing-box config.
//!
//! ```sh
//! cargo run --example clash_to_singbox -- config.yaml > sing-box.json
//! ```
//!
//! Without an argument it converts a small built-in sample. Diagnostics go
//! to stderr.

use submorph::{ConvertOptions, Severity, SingBoxVersion, convert_bytes};

const SAMPLE: &str = r#"
proxies:
  - name: HK 01
    type: vless
    server: hk.example.com
    port: 443
    uuid: 8f1c3f2e-3b8f-4f7c-9c51-2a3c9f5e7d10
    network: ws
    tls: true
    servername: hk.example.com
    ws-opts:
      path: /ws
  - name: JP 01
    type: hysteria2
    server: jp.example.com
    port: 443
    password: secret
    ip-version: ipv4
proxy-groups:
  - name: Proxy
    type: select
    proxies: [Auto, HK 01, JP 01]
  - name: Auto
    type: url-test
    proxies: [HK 01, JP 01]
    url: https://www.gstatic.com/generate_204
    interval: 300
rules:
  - DOMAIN-SUFFIX,cn,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
"#;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = match std::env::args_os().nth(1) {
        Some(path) => std::fs::read(path)?,
        None => SAMPLE.as_bytes().to_vec(),
    };

    let mut opts = ConvertOptions::default();
    // Write for the newest sing-box submorph knows; the default (1.12)
    // loads everywhere but leaves out node types added later.
    opts.sing_box_version = SingBoxVersion::LATEST;

    let out = convert_bytes(&input, "sing-box", &opts)?;
    for d in &out.diagnostics {
        if d.severity >= Severity::Warning {
            eprintln!("{d}");
        }
    }
    eprintln!("{} nodes read", out.nodes_in);
    println!("{}", out.output);
    Ok(())
}

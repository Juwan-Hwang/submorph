# Changelog

All notable changes to submorph are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (while submorph is 0.x, a breaking
change bumps the minor version).

## [Unreleased]

## [0.1.0] - 2026-12-22

The first release, published as the `submorph` crate on crates.io and the
`submorph` package on npm.

### Conversion

- Reads Clash/Mihomo YAML and JSON, sing-box JSON, Surge, Loon and
  Quantumult X configs, share links (`ss`, `ssr`, `vmess`, `vless`,
  `trojan`, `hysteria`, `hysteria2`/`hy2`, `tuic`, `anytls`,
  `naive+https`/`naive+quic`, `wireguard`, `socks`, `http`) and Base64
  subscriptions, detecting the format.
- Writes mihomo, sing-box (1.12, 1.13 and 1.14), Xray-core JSON, Stash,
  Clash, Surge, Surfboard, Quantumult X, Loon, Shadowrocket, Egern, and
  share links (plain or Base64).
- Groups, rules, rule providers, DNS, TUN, listeners and tunnels are carried
  over as written; every dropped, approximated or repaired item is reported
  as a diagnostic.
- Several subscriptions merge into one config. A node that several sources
  write is added once, and the forms written by sources of different
  formats are kept as variants (`x-variants` in mihomo output), so each
  target gets the form written for it.
- Proxy providers are written into the config for clients that cannot
  download them, with the provider's filters and overrides applied.

### Rust library

- `convert`, `convert_bytes`, `convert_sources`, `parse`, `parse_sources`
  and `convert_config`, with `ConvertOptions` and structured `Diagnostics`.
- The intermediate representation in `submorph::model`, and the `Target`
  trait with `targets()` and `target_by_id()`.
- The `fetch` feature downloads subscriptions and proxy providers, with an
  optional guard against private and loopback addresses, and can fetch one
  URL as several clients by User-Agent (`submorph::user_agents`).
- Builds without the CLI and HTTP dependencies through
  `default-features = false`.

### JavaScript (npm)

- The engine compiled to WebAssembly with TypeScript types: `init`,
  `convert`, `matrix`, `targets` and `version`, for Node.js, Bun, Deno,
  browsers, bundlers and Cloudflare Workers.

### Command line and server

- `submorph -t <target> [inputs...]` with `--strict`, `--client` and
  `--user-agent`, `--sing-box-version`, and URL fetching.
- `submorph serve` (feature `server`): refreshable subscription links,
  optional short links, a conversion API and the web app.

[Unreleased]: https://github.com/Juwan-Hwang/submorph/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Juwan-Hwang/submorph/releases/tag/v0.1.0

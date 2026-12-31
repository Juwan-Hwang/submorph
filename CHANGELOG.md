# Changelog

All notable changes to submorph are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (while submorph is 0.x, a breaking
change bumps the minor version).

## [Unreleased]

## [0.1.4] - 2027-01-01

### Fixed

- Keep mihomo `PASS-RULE` references in groups, rules and dialer chains.
  Merging a later subscription no longer lets its nodes shadow `PASS-RULE`,
  `REJECT-NO-DROP` or `REJECT-TINYGIF`.
  Every other target, which has no `PASS-RULE`, removes it from groups and
  dialer chains and drops rules naming it, saying it exists only in mihomo
  rather than that it does not exist.

## [0.1.3] - 2026-12-31

### Added

- `--mihomo-version` (`1.19.34`, the default and also for 1.19.35, or
  `1.19.36`) and `--xray-version` (`26.11.9`, the default, or `26.12.22`),
  like `--sing-box-version`: `mihomo_version=` / `xray_version=` on `/sub`,
  `/convert` and short links, `mihomoVersion` / `xrayVersion` in the npm
  package, and *mihomo version* / *Xray version* choices in the web app. A
  full version takes the newest line at or below it; an unsupported one is
  refused (400 on the server).
- mihomo 1.19.36: NaiveProxy proxies are written for the `mihomo` target
  (its `naive` takes `sni`, `ech-opts` and `ca`; the rest is reported), as
  are Sudoku v2 proxies (`server-key`) and the NaiveProxy and Sudoku v2
  (`users`) listeners. For 1.19.34 they are dropped, each with the version
  to choose.
- A mihomo NaiveProxy listener becomes a sing-box `naive` inbound.
- The Kernels workflow reads the latest stable source of mihomo, sing-box
  and Xray-core for the proxy and listener types each defines
  (`scripts/kernel-types.py`, reviewed lists in `.github/kernel-types/`); a
  new type fails the run and, when scheduled, opens one issue per kernel.
  Every kernel is now checked at its oldest supported release, its latest
  stable and its latest prerelease, each with output for its own release.

### Changed

- Xray-core 26.12.22: `REJECT` is written as `freedom` with one blocking
  `firewall` rule, as 26.12.22 builds its deprecated `blackhole`; 26.11.9
  still gets `blackhole`.
- The default User-Agent for fetching is mihomo v1.19.36's,
  `clash.meta/v1.19.36` (the `mihomo` client too).

### Fixed

- sing-box target: ML-DSA SSH host keys and host key algorithms
  (`ssh-mldsa44-ed25519`, which mihomo 1.19.36 reads) are left out, an
  ML-DSA private key is left out when the node has a password, and a node
  left with nothing usable is dropped, since sing-box rejects the whole
  config over a key it cannot parse.

## [0.1.2] - 2026-12-23

### Added

- `/sub` and `/api/fetch` list each left-out fetch in a new
  `X-Submorph-Fetch-Warnings` header (exposed to browsers) and count it in
  `X-Submorph-Diagnostics`; the CLI prints them as warnings, and the web app
  says which of the chosen clients were left out.

### Fixed

- Fetching as several clients no longer sends one subscription's requests
  all at once, which providers that limit how often a token is fetched
  refused: each URL's User-Agents are fetched one after another (the URLs
  still at the same time). The first User-Agent's answer is the
  subscription and its failure still fails; a later User-Agent's failure
  now only leaves that client's answer out, with a warning.

## [0.1.1] - 2026-12-22

### Added

- Proxy providers are downloaded with their `header`, sent as mihomo
  v1.19.35 sends it: a `User-Agent` there replaces the default, `Host`,
  `Accept-Encoding` and connection headers are not sent (reported), and
  `Authorization` and cookies are not passed on when a redirect leaves the
  provider's host.
- The CLI reads `file` proxy providers for targets that cannot read them,
  from mihomo's home directory: the new `--home-dir`, or by default the first
  input file's directory. A `path` that leads outside it is refused, as
  mihomo refuses it. `submorph serve` never reads local files and says so in
  the diagnostics.
- `GET /api/fetch` takes `client=`, `ua=` and repeated `url=` like `/sub`,
  with the same limits; several answers come back merged as mihomo YAML that
  keeps each format's form of every node. `GET /api/health` lists the
  clients `client=` takes.
- Web app: with a server, "Fetch as" picks up to four clients to fetch a
  subscription as, and auto-update links carry the same choice.

### Fixed

- sing-box: a TUN listener bound to a `proxy` or `rule` answers its own DNS
  first, as mihomo does, instead of sending it to the listener's proxy: its
  `dns-hijack` addresses become `hijack-dns` rules for that inbound, placed
  before the listener's route rule.
- Surge and Loon Snell nodes keep `reuse`, and Surge v6 nodes their `mode`,
  in sing-box, mihomo and Surge output (Surfboard has no `reuse`, reported).

### Changed

- The web app's preview image lists every client a config is written for.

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

[Unreleased]: https://github.com/Juwan-Hwang/submorph/compare/v0.1.4...HEAD
[0.1.4]: https://github.com/Juwan-Hwang/submorph/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/Juwan-Hwang/submorph/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/Juwan-Hwang/submorph/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Juwan-Hwang/submorph/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Juwan-Hwang/submorph/releases/tag/v0.1.0

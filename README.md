# submorph

[![CI](https://github.com/Juwan-Hwang/submorph/actions/workflows/ci.yml/badge.svg)](https://github.com/Juwan-Hwang/submorph/actions/workflows/ci.yml)
[![Kernels](https://github.com/Juwan-Hwang/submorph/actions/workflows/kernels.yml/badge.svg)](https://github.com/Juwan-Hwang/submorph/actions/workflows/kernels.yml)

A fast, lossless subscription converter for proxy clients, written in Rust.

submorph reads a proxy subscription and writes it out for another client,
keeping your own proxy groups, rules and DNS instead of swapping them for a
template. Anything it cannot carry over is reported item by item, never
dropped silently. It runs entirely offline: no subscription is ever sent to a
remote service.

> Status: early development (phase one, not released). See
> [docs/progress.md](docs/progress.md) for what works today and what is next.

## Formats

Input (detected automatically):

- Clash / Mihomo YAML and JSON
- sing-box JSON
- Surge and Surfboard profiles
- Quantumult X configs and `[server_local]` node lists
- Loon configs and node lists
- share links: `ss`, `ssr`, `vmess`, `vless`, `trojan`, `hysteria`,
  `hysteria2`/`hy2`, `tuic`, `anytls`, `wireguard`, `socks`, `http(s)`
- Base64 subscriptions (nested up to three levels)

Output:

- mihomo (Clash.Meta) YAML
- sing-box JSON in the 1.12+ format: rules use `rule_set`, never the removed
  `geoip` / `geosite` fields, and DNS uses the new server format

- Quantumult X (`-t quantumultx`, aliases `quanx`, `qx`), following the
  official sample.conf
- V2Ray / Xray Base64 subscription (`-t v2ray`) and plain share links (`-t uri`)

- Surge (`-t surge`, aliases `surge5`, `surge-mac`) and Surfboard
  (`-t surfboard`) profiles
- Stash YAML (`-t stash`), keys in Stash's own spelling
- original Clash / Clash Premium YAML (`-t clash`, aliases `clash-premium`,
  `clashpremium`); GEOSITE, OR and multi-port rules are split and
  Premium-only features are flagged. `clash-meta` still means mihomo.
- Loon `.conf` (`-t loon`)
- Shadowrocket `.conf` (`-t shadowrocket`, alias `sr`) and Egern profile YAML
  (`-t egern`)


## Usage

```sh
cargo build --release
./target/release/submorph -t sing-box config.yaml -o config.json
./target/release/submorph -t mihomo subscription.txt > config.yaml
# URLs are fetched from this computer; several inputs are merged
# (the first keeps its groups and rules, later ones add their nodes)
./target/release/submorph -t surge 'https://provider.example.com/sub?token=...' extra.yaml
```

```
usage: submorph -t <TARGET> [options] [INPUT...]
       submorph serve [serve options]

  -t, --target ID          mihomo (clash-meta), sing-box, stash,
                           clash (original Clash / Premium), surge, surfboard,
                           quantumultx (quanx, qx), loon, shadowrocket (sr),
                           egern, v2ray (base64 links), uri (plain links)
  -o, --output FILE        write the config to FILE instead of stdout
      --provider NAME=FILE inline a rule provider's list (repeatable)
      --no-defaults        do not add a group, final rule or port to bare node lists
      --diagnostics FMT    text (default, to stderr), json (to stderr) or none
      --strict             exit with status 2 when any item was dropped
      --user-agent UA      User-Agent for URL inputs (default: clash.meta submorph/VERSION)
      --timeout SECS       timeout per URL request (default 20)
      --max-size SIZE      largest URL response accepted, e.g. 16M (default 16M)
```

### Web UI and server

- `web/` is a static page that runs the same engine compiled to WebAssembly
  in the browser ([docs/web.md](docs/web.md)); its output is byte-for-byte
  the CLI's.
- `submorph serve` (build with `--features server`) serves subscription
  links that clients refresh (`/sub?target=…&url=…`), short links, a
  conversion API and the web UI. It binds 127.0.0.1 by default, refuses to
  fetch from private and loopback addresses, and can require a token. See
  [deploy/README.md](deploy/README.md) (Docker, systemd, Caddy/Nginx).

As a library:

```rust
let out = submorph::convert(input, "sing-box", &submorph::ConvertOptions::default())?;
println!("{}", out.output);
for d in &out.diagnostics.items {
    eprintln!("{d}");
}
```

## CI

- **CI** (`.github/workflows/ci.yml`, every push and pull request):
  `cargo fmt --check`, clippy with `-D warnings` on all targets and
  features, `cargo test` with default and all features, clippy and a build
  of `crates/submorph-wasm` for `wasm32-unknown-unknown`, the web UI's
  `npm ci`, type check, ESLint and Vitest (including the wasm/CLI parity
  test), and a build of the Dockerfile (not pushed).
- **Kernels** (`.github/workflows/kernels.yml`): converts every sample in
  `bench/samples` to every target and loads the outputs in real kernels:
  sing-box (1.12.0, the oldest supported, the latest stable and the latest
  prerelease), mihomo (pinned v1.19.34, the latest stable and
  Prerelease-Alpha) and Clash Premium 2023.08.17 (from its author's Docker
  Hub image). The `sing-box` target is checked with `sing-box check`;
  `mihomo` and `clash` with `mihomo -t`, `clash` also with Premium. Targets
  without a Linux kernel (Stash, Surge, Surfboard, Quantumult X, Loon, V2Ray,
  URI) are read back through submorph and must keep their nodes with no
  errors; Shadowrocket and Egern get a shape check. Runs on pushes and pull
  requests that touch the converter, weekly, and daily when a kernel
  release appeared. Prereleases only warn; a scheduled failure of a stable
  kernel opens an issue.
- Dependabot keeps the actions, crates and web packages current (weekly).

The kernel check runs the same way locally:

```sh
cargo build --release
scripts/fetch-kernel.sh mihomo v1.19.34 /tmp/kernels      # prints the binary path
SUBMORPH_KERNEL_MIHOMO=/tmp/kernels/mihomo-v1.19.34 \
SUBMORPH_KERNEL_SINGBOX=/path/to/sing-box \
  python3 scripts/kernel-check.py
```

## Scope

submorph only converts subscription formats. Scripts, overrides and
subscription management are out of scope.

## Documentation

- [Requirements](docs/requirements.md)
- [Design](docs/design.md)
- [Benchmark](docs/benchmark.md)
- [Web UI](docs/web.md) and [deploying the server](deploy/README.md)
- [Progress and next steps](docs/progress.md)
- [Research on existing converters](docs/research.html)

## License

MIT. submorph is written from the public format documentation of mihomo and
sing-box; it contains no code from GPL or AGPL converters.

<div align="center">

<a href="https://submorph.juwanh.com">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img src="docs/images/logo.svg" alt="submorph" width="300">
  </picture>
</a>

<p><strong>Convert proxy subscriptions between 13 clients without losing your config.<br>Everything it can't carry over, it tells you about.</strong></p>

<p>
  <a href="https://github.com/Juwan-Hwang/submorph/actions/workflows/ci.yml"><img src="https://github.com/Juwan-Hwang/submorph/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Juwan-Hwang/submorph/actions/workflows/kernels.yml"><img src="https://github.com/Juwan-Hwang/submorph/actions/workflows/kernels.yml/badge.svg" alt="Kernels"></a>
  <a href="https://crates.io/crates/submorph"><img src="https://img.shields.io/crates/v/submorph" alt="crates.io"></a>
  <a href="https://docs.rs/submorph"><img src="https://img.shields.io/docsrs/submorph" alt="docs.rs"></a>
  <a href="https://www.npmjs.com/package/submorph"><img src="https://img.shields.io/npm/v/submorph" alt="npm"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2f6feb" alt="MIT license"></a>
  <a href="https://submorph.juwanh.com"><img src="https://img.shields.io/badge/web_app-submorph.juwanh.com-bf3f0b" alt="Web app"></a>
</p>

<p>
  <a href="https://submorph.juwanh.com"><b>Website</b></a>
  &nbsp;·&nbsp;
  <a href="#documentation"><b>Docs</b></a>
  &nbsp;·&nbsp;
  <a href="deploy/README.md"><b>Self-host</b></a>
  &nbsp;·&nbsp;
  <b>English</b> | <a href="README.zh-CN.md">简体中文</a>
</p>

<br>

<a href="https://submorph.juwanh.com">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/web-app-en-dark.webp">
    <img src="docs/images/web-app-en-light.webp" alt="The submorph web app: a subscription on the left, node counts for every client in the middle, the converted mihomo config on the right" width="100%">
  </picture>
</a>

</div>

<br>

submorph reads a proxy subscription in any common format and writes it out for
another client. Unlike template-based converters, it keeps **your** proxy
groups, rules and DNS, and every node, field, group or rule that the target
can't express is reported by name instead of vanishing. One Rust engine runs
on the command line, in the browser (WebAssembly), and as a small
self-hosted server.

## Highlights

<table>
<tr>
<td width="33%" valign="top">

**Your config, not a template**<br>
Groups, rules, rule providers, DNS and fake-ip come across as written. Nothing
is swapped for a stock rule set.

</td>
<td width="33%" valign="top">

**Every loss is named**<br>
Each dropped, approximated or repaired item gets a diagnostic. With
`--strict`, any drop fails the run with exit code 2.

</td>
<td width="33%" valign="top">

**Checked in real kernels**<br>
CI loads the output in sing-box, Xray, mihomo and Clash Premium, including the
newest releases as they ship.

</td>
</tr>
<tr>
<td width="33%" valign="top">

**13 clients, one engine**<br>
mihomo, sing-box, Xray, Clash, Stash, Surge, Surfboard, Quantumult X, Loon,
Shadowrocket, Egern, V2Ray and plain links.

</td>
<td width="33%" valign="top">

**Local by default**<br>
The web app converts in your browser and the CLI on your machine. Run your
own server only when clients need a link to refresh.

</td>
<td width="33%" valign="top">

**Fast and light**<br>
5,000 nodes to mihomo in 0.09 s with 26 MB peak memory, the fastest of
every tool benchmarked.

</td>
</tr>
</table>

## How it compares

Numbers from the [offline benchmark](docs/benchmark.md) (December 2026, 2-core
arm64, fake hosts and keys, no network)<sup>[1]</sup>.

| | **submorph** | Sub-Store | Sublink Worker | subconverter<sup>[2]</sup> | SubConverter-Extended | SubBoost |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| Nodes kept → mihomo | **97/97** | 86/97 | 71/97 | 74/97 | 81/97 | 86/97 |
| Nodes kept → sing-box | **95/95** | 84/95 | 81/95 | 72/95 | 91/95 | — |
| Loads in mihomo | **6/6** | 5/6 | 2/6 | 5/6 | 4/6 | 4/6 |
| Loads in sing-box 1.12 and 1.14 | **6/6** | 3/6 | 0/6 | 0/6 | 0/6<sup>[3]</sup> | — |
| Loads in Clash Premium | **6/6** | 1/6 | 0/6 | 0/6 | 0/6 | — |
| Own rules kept (16 in `full.yaml`) | **16/16** | nodes only | 0/16 | 0/16 | 0/16 | 0/16 |
| Dropped items named (named / dropped) | **6 / 6** | 0 / 22 | 0 / 149 | 0 / 178 | 0 / 150 | 0 / 61 |
| Bad inputs clearly rejected | **7/7** | 0/7 | 0/7 | 3/7 | 0/7 | 3/7 |
| Time, 5,000 nodes → mihomo | **0.09 s** | 1.35 s | 23.53 s | 2.00 s | 0.25 s<sup>[4]</sup> | 0.67 s |
| Peak memory, same run | **26 MB** | 150 MB | 71 MB | 110 MB | 83 MB<sup>[4]</sup> | 111 MB |

Where it's a tie, it's a tie: on Clash YAML/JSON and share-link input,
Sub-Store and SubBoost also keep 100% of nodes with 100% of fields correct.
submorph's lead over them on node counts comes only from sing-box JSON input,
which they don't read. SubConverter-Extended also keeps 17/17 nodes with 100%
of fields on Clash YAML/JSON → mihomo, and its sing-box output loads in
sing-box 1.14 as often as submorph's (6/6). Sublink Worker also keeps all 6
groups and all 6 DNS servers of `full.yaml` (but replaces its 16 rules with 13
of its own).

<sub>
[1] Run on 2026-12-20. Versions: Sub-Store 2.44.55, Sublink Worker 2.5.0, subconverter v0.9.9, SubConverter-Extended v1.16.0, SubBoost <code>@subboost/core</code> 0.1.0, mihomo v1.19.34, sing-box 1.12.12 and 1.14.10, Clash Premium 2023.08.17. Node counts cover 5 samples, load checks 6. "—" means the tool has no such target or the case wasn't run. Times for Node/Python tools include process start-up; the subconverter builds' don't (they were measured as a running server). The earlier run (2026-12-16) found 4 bugs in submorph's input parsers; they are fixed, and these numbers are from after the fix. Full method, every sample and the cases where submorph is behind are in <a href="docs/benchmark.md">docs/benchmark.md</a>.<br>
[2] The actively maintained asdlokj1qpi233 fork. The original tindy2013 build and the MetaCubeX fork score lower; see the benchmark.<br>
[3] It writes fields sing-box 1.12 doesn't know; in sing-box 1.14 all 6 load.<br>
[4] Node list only (<code>list=true</code>): its Clash target turns a remote subscription into a <code>proxy-providers</code> entry instead of converting it, and a 5,000-node file is too large to pass inline.
</sub>

## Formats

**Input** is detected automatically:

- Clash / mihomo YAML and JSON
- sing-box JSON, including legacy `geoip` / `geosite` rules and the old DNS format
- Surge and Surfboard profiles
- Quantumult X configs and `[server_local]` node lists
- Loon configs and node lists
- Share links: `ss`, `ssr`, `vmess`, `vless`, `trojan`, `hysteria`, `hysteria2` / `hy2`, `tuic`, `anytls`, `naive+https` / `naive+quic`, `wireguard`, `socks`, `http(s)`
- Base64 subscriptions, nested up to three levels

Several inputs can be merged: the first keeps its groups, rules and DNS, and
the rest add their nodes and proxy providers. A node that is already there
(the same protocol, server, port and credentials, and the same transport
path or gRPC service, under any name) is added once: settings it lacked are
filled in from the other input, and where inputs of different formats set
something differently, both forms are kept and each target gets the one
written in its own format (sing-box the sing-box JSON form, mihomo, Clash and
Stash the YAML form, Xray and v2ray the share-link form). mihomo output keeps
the other forms under `x-variants` (and `x-origin`), which mihomo ignores and
submorph reads back, so a mihomo file can be converted again without losing
them. A name that is taken gets a number (`HK 2`), and the chains
(`dialer-proxy`) of its own subscription follow the new name. Added nodes
join the first input's groups that list all of its nodes.

**Fetching as several clients.** Many providers pick the format by
User-Agent. Give `--user-agent` or `--client` more than once (on `/sub` and
`/api/fetch`, `ua=` and `client=`; in the web app with a server, "Fetch as")
and each URL is fetched once per User-Agent and the
answers merged as above, so every target gets the form its provider wrote
for it. The URLs are fetched at the same time, but each URL's User-Agents
one after another, the first first, since providers often limit how often
one subscription token is fetched. The first User-Agent's answer is the
subscription, so its failure fails the conversion; a later one's failure
(a `429 Too Many Requests`, say) only leaves that client's answer out, with
a warning. The default User-Agent is mihomo's. Each `--client` string is
copied byte for byte from the client's source at its latest release as of
2026-12-22 (`submorph --list-clients` prints the file and line); parts the
client fills in at run time are fixed by the id, and the sing-box apps send
an English (United States) language tag.

| `--client` | User-Agent | Read from |
|---|---|---|
| `mihomo` | `clash.meta/v1.19.36` | mihomo v1.19.36 |
| `clash-verge` | `clash-verge/v2.6.0` | Clash Verge Rev v2.6.0 |
| `flclash-android` `flclash-windows` `flclash-macos` `flclash-linux` | `FlClash/v0.9.7 clash-verge Platform/android` (`windows`, `macos`, `linux`) | FlClash v0.9.7 |
| `sfa` `sfi` `sfm` `sft` | `SFA (sing-box 1.14.10; language en_US)` (`SFI`, `SFM`, `SFT`) | sing-box v1.14.10 (Android and Apple apps) |
| `hiddify-android` `hiddify-ios` `hiddify-windows` `hiddify-macos` `hiddify-linux` | `HiddifyNext/5.9.15 (android) like ClashMeta v2ray sing-box` (`ios`, `windows`, `macos`, `linux`) | Hiddify v5.9.15 |
| `v2rayn` | `v2rayN/7.25.6` | v2rayN 7.25.6 |
| `v2rayng` | `v2rayNG/2.3.15` | v2rayNG 2.3.15 |

Stash, Surge, Shadowrocket, Quantumult X, Loon and Egern are closed source
and do not document their exact User-Agent, and Karing's published source
leaves out the code that builds it, so they are not listed; pass the string
you see the client send with `--user-agent`.

**Output** (`-t ID`, case-insensitive):

| Target | `-t` | Aliases | How the output is verified |
|---|---|---|---|
| mihomo (Clash.Meta) | `mihomo` | `clash-meta` `clashmeta` `meta` | `mihomo -t` |
| sing-box 1.12–1.14 | `sing-box` | `singbox` `sb` | `sing-box check` |
| Xray-core | `xray` | `xray-core` | `xray run -test` |
| Clash / Clash Premium | `clash` | `clash-premium` `clashpremium` | `mihomo -t` and Clash Premium `-t` |
| Stash | `stash` | | read back by submorph |
| Surge | `surge` | `surge5` `surge-mac` | read back by submorph |
| Surfboard | `surfboard` | | read back by submorph |
| Quantumult X | `quantumultx` | `quanx` `qx` | read back by submorph |
| Loon | `loon` | | read back by submorph |
| Shadowrocket | `shadowrocket` | `sr` | shape check |
| Egern | `egern` | | shape check |
| V2Ray / v2rayN (Base64) | `v2ray` | `v2rayn` `base64` | read back by submorph |
| Plain share links | `uri` | `links` | read back by submorph |

sing-box output uses the 1.12 format, which every later release loads:
`rule_set` instead of the removed `geoip` / `geosite` fields, and the new DNS
server format. mihomo
`listeners` and `tunnels` become inbounds; a TUN listener bound to a `proxy`
or `rule` still answers its own DNS first, as mihomo does. `xray` writes a full Xray-core
config (v26.11.9 format, or 26.12.22's where it differs; see below) with routing, DNS and balancers; for a v2rayN or
v2rayNG subscription use `v2ray`, the share links. `clash` targets the
original Clash and Premium cores; `clash-meta` still means mihomo.

**sing-box version.** sing-box rejects a whole config when one outbound has a
type it does not know, so node types added after 1.12 are written only for a
client on a release that has them. Say which one with `--sing-box-version`
(`sing_box_version=` on `/sub` and `/convert`, the *sing-box version* choice
in the web app):

| Node type | `1.12` (default) | `1.13` | `1.14` |
|---|:---:|:---:|:---:|
| NaiveProxy | dropped | ✓ | ✓ |
| Snell v4, v6 | dropped | dropped | ✓ |
| Snell v5 | dropped | dropped | as v4 |
| Snell v1–v3 | dropped | dropped | dropped |
| everything else | ✓ | ✓ | ✓ |

The default is the oldest release because a missing node costs one node and
is reported, while an unknown type makes an older core refuse to start.
Current official clients (SFA, SFI / sing-box MT, SFM, SFW, SFL) are on 1.14
(1.14.10 is the latest stable as of 2026-12-21), Karing's core follows 1.14,
Hiddify's builds on 1.13 and later; NekoBox for Android (archived) stays on
1.12, and router and distribution packages can lag. Pick `1.14` for a
current official client. The `1.14` output also loads in the 1.15
pre-releases (checked with 1.15.0-beta.7).

**mihomo and Xray versions.** The same goes for mihomo, which rejects a whole
config over one proxy or listener type it does not know, and for Xray-core.
Say which release with `--mihomo-version` / `--xray-version`
(`mihomo_version=` / `xray_version=` on `/sub` and `/convert`, the *mihomo
version* and *Xray version* choices in the web app). Each defaults to its
oldest release, as for sing-box, and a later version names the newest line at
or below it (`1.19.35` is the `1.19.34` line):

| mihomo | `1.19.34` (default; also 1.19.35) | `1.19.36` |
|---|:---:|:---:|
| NaiveProxy proxy | dropped | ✓ |
| Sudoku v2 proxy (`server-key`) | dropped | ✓ |
| NaiveProxy listener, Sudoku v2 listener (`users`) | dropped | ✓ |
| everything else | ✓ | ✓ |

| Xray-core | `26.11.9` (default) | `26.12.22` |
|---|---|---|
| `REJECT` | `blackhole` outbound | `freedom` with one blocking `firewall` rule (26.12.22 deprecates `blackhole` and builds it this way) |

A sudoku node without `server-key` is v1 and is written for both mihomo lines.

NaiveProxy nodes (`naive+https://` / `naive+quic://` links, sing-box
`naive` outbounds, and `type: naive` from mihomo 1.19.36+ or Stash TestFlight
profiles) are written for `sing-box` 1.13 and later, `mihomo` 1.19.36 and
later, and the share-link targets. sing-box has the NaiveProxy outbound only
in builds that include it, so a config with one is reported as needing such a
build. mihomo's `naive` proxy takes `sni`, `ech-opts` and `ca` of the TLS
settings; the rest is dropped and reported. A mihomo `naive` listener becomes
a sing-box `naive` inbound. No other target has it in a released client, so
they drop these nodes and say so.

sing-box cannot parse ML-DSA SSH keys (`ssh-mldsa44-ed25519`), which mihomo
1.19.36 reads: for the `sing-box` target such host keys and host key
algorithms are left out (the other ones kept), an ML-DSA private key is left
out when the node also has a password, and a node left with nothing else (all
host keys or algorithms ML-DSA, or only an ML-DSA private key) is dropped,
since sing-box rejects the whole config over a key it cannot parse. Each is
reported.

Snell nodes are written for `sing-box` 1.14 and later as its v4 or v6
outbound, with `psk`, `obfs-opts` (`http`, `tls`; v4 only), and mihomo's
`reuse`, `userkey` and `mode` (v6 only). A v5 node is written as v4: sing-box
has no v5 client, and Surge says a v5 server is backward compatible with v4
clients. What it loses is v5's QUIC Proxy Mode (QUIC goes through UDP over TCP
like other UDP instead), reported on the node; Dynamic Record Sizing is
server-side and still applies. v1 to v3 have no sing-box client and are
dropped. Surge's and Loon's `reuse` and Surge's v6 `mode` are read too, and
written back for Surge and mihomo (Surfboard has no `reuse`, reported).

Proxy providers stay providers where the client reads them (mihomo, and the
http ones in Stash, Clash, Loon, Quantumult X and Egern). For every other
client the CLI and `submorph serve` download them and write their nodes into
the output, with the provider's `filter`, `exclude-filter`, `exclude-type` and
`override` applied as mihomo would; `--no-fetch-providers` turns that off.
An http provider is downloaded with its `header`, sent as mihomo sends it (a
`User-Agent` there replaces the default; `Host`, `Accept-Encoding` and
connection headers are not sent, and credentials are not passed to another
host on a redirect). The CLI also reads `file` providers, from mihomo's home
directory: `--home-dir`, or by default the first input file's directory; a
`path` that leads outside it is refused, as mihomo refuses it. `submorph serve`
never reads local files. The web app does not download providers: it reports
each one, and any group left with only DIRECT.

## Quick start

### In the browser

Open **[submorph.juwanh.com](https://submorph.juwanh.com)**, paste a
subscription or open a file, and pick a client. Conversion runs in your
browser through the same engine compiled to WebAssembly; its output is
byte-for-byte the CLI's.

### Command line

```sh
cargo install submorph --locked
```

Requires Rust 1.85 or later. Prebuilt binaries for Linux, macOS and Windows
(with `submorph serve`) are attached to each
[GitHub release](https://github.com/Juwan-Hwang/submorph/releases).

```sh
# A file in, a file out
submorph -t sing-box config.yaml -o config.json

# Read from stdin, write to stdout
cat subscription.txt | submorph -t mihomo > config.yaml

# Fetch a subscription URL from this computer and merge in a local file
submorph -t surge 'https://provider.example.com/sub?token=…' extra.yaml -o surge.conf

# Fetch it as mihomo and as sing-box for Android, and merge the two answers
submorph -t sing-box --client mihomo --client sfa 'https://provider.example.com/sub?token=…'
```

Diagnostics go to stderr, one line per item:

```text
warning[approximated] dns `fallback`: sing-box has no fallback/fallback-filter; fallback servers are not used
error[unsupported] rule-provider "ads": not converted: it is a mihomo binary (.mrs) list with no known sing-box build
error[unsupported] rule #1 (RULE-SET,ads,REJECT): rule provider "ads" could not be converted; rule dropped
```

<details>
<summary><b>All options</b> (<code>submorph --help</code>)</summary>

```text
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
  -V, --version            show the version
```

</details>

### Self-hosted server

`submorph serve` adds subscription links that clients refresh on their own
(`/sub?target=…&url=…`), optional short links, a conversion API and the web
app, in one process. It's behind the `server` feature:

```sh
cargo install submorph --locked --features server
submorph serve                       # http://127.0.0.1:8787, this computer only
```

To serve the web app as well, build it first (`web/`, see
[deploy/README.md](deploy/README.md)) or use the Docker image, which bundles it:

```sh
docker build -t submorph .
docker run -d --name submorph --restart unless-stopped \
  -p 127.0.0.1:8787:8787 -v submorph-data:/data \
  -e SUBMORPH_TOKEN=change-me submorph
```

The image runs with `--trust-proxy`, so put it behind a reverse proxy with
HTTPS. [deploy/README.md](deploy/README.md) has Caddy, Nginx and systemd
examples (written in Chinese).

<details>
<summary><b>Server options</b> (<code>submorph serve --help</code>)</summary>

```text
usage: submorph serve [options]

Runs an HTTP server with subscription links (/sub), a conversion API and the
web UI. Binds to 127.0.0.1 by default, so only this computer can reach it;
use --listen 0.0.0.0:8787 (behind a reverse proxy with HTTPS) to expose it.

options:
  --listen ADDR        address to bind (default 127.0.0.1:8787; env SUBMORPH_LISTEN)
  --token TOKEN        require this token on /sub, /convert and /api/* (as ?token=,
                       `Authorization: Bearer`, or `X-Submorph-Token`; env SUBMORPH_TOKEN)
  --web-root DIR       serve the built web UI from DIR (default: $SUBMORPH_WEB_ROOT,
                       else ./web/dist when present); `none` disables it
  --short-links FILE   enable short links, stored encrypted in FILE
  --short-max N        most short links kept (default 100000)
  --user-agent UA      User-Agent for fetching subscriptions (default: mihomo's,
                       clash.meta/v1.19.36); a /sub link can ask for others
                       with ua= and client= (see `submorph --list-clients`)
  --timeout SECS       timeout per upstream request (default 20)
  --max-size SIZE      largest upstream response (default 16M)
  --max-body SIZE      largest POST body (default 8M)
  --max-urls N         most subscription fetches in one /sub request, URLs times
                       user agents (default 8)
  --rate-limit N       requests per minute per client IP, 0 = off (default 60)
  --trust-proxy        take the client IP from X-Forwarded-For / X-Real-IP
                       (only behind a reverse proxy you control)
  --allow-private      allow fetching subscriptions from private/loopback addresses
                       (a LAN-only helper; never on a public server)
  --cors-origin ORIGIN Access-Control-Allow-Origin for the API (default *)
  --threads N          worker threads (default 4)
  --quiet              no access log
  -h, --help           show this help
```

Environment variables: `SUBMORPH_LISTEN`, `SUBMORPH_TOKEN` and
`SUBMORPH_WEB_ROOT` set the defaults for `--listen`, `--token` and
`--web-root`.

</details>

<details>
<summary><b>HTTP API</b></summary>

| Endpoint | What it does |
|---|---|
| `GET /sub?target=ID&url=URL[&url=URL…]` | Fetch, merge and convert. Optional `strict=1` (422 when anything was dropped), `add_defaults=0`, `fetch_providers=0` (do not download proxy providers the target cannot read), `sing_box_version=` (`1.12`, `1.13` or `1.14`, default `1.12`), `mihomo_version=` (`1.19.34` or `1.19.36`, default `1.19.34`), `xray_version=` (`26.11.9` or `26.12.22`, default `26.11.9`; all three see above, and `/convert` takes them too), `ua=` (a User-Agent) and `client=` (a `--client` id), each repeatable to fetch every URL as several clients (at most 4, and URLs × User-Agents within `--max-urls`), `filename=`. Passes `subscription-userinfo` through and adds `X-Submorph-Diagnostics: error=N; warning=N; info=N`. A later User-Agent's failed fetch only leaves its answer out: it is a warning in the diagnostics and a line in `X-Submorph-Fetch-Warnings` (each `location: message` percent-encoded, joined by `, `; absent when nothing was left out). |
| `GET /s/TOKEN` | A short link; same as the `/sub` it was made from. |
| `POST /convert?target=ID` | Raw subscription in the body, config out: `curl --data-binary @sub.yaml`. Same options as `/sub`; proxy providers are downloaded likewise. |
| `POST /api/convert`, `POST /api/matrix` | The web app's JSON contract; same results as the WebAssembly engine (proxy providers are not downloaded). |
| `POST /api/short` | `{"link": "<a /sub link or its query>"}` → `{"ok": true, "path": "/s/…"}` |
| `GET /api/fetch?url=URL[&url=URL…]` | The subscription, unconverted, for the web app when a provider blocks browsers (CORS) or a client's User-Agent is wanted. Takes `ua=` and `client=` like `/sub`, with the same limits. One answer comes back as the provider sent it; several (more URLs, or clients the provider answers differently) come back merged, as mihomo YAML that keeps every format's form of each node. Passes `subscription-userinfo` through. A later User-Agent's failed fetch is left out as on `/sub`, listed in `X-Submorph-Fetch-Warnings` and counted in `X-Submorph-Diagnostics`. |
| `GET /api/health` | Server info for the web app, including the clients `client=` takes. Never needs the token. |

With a token set, `/sub`, `/convert` and `/api/*` require it as `?token=`,
`Authorization: Bearer` or `X-Submorph-Token`. Outbound fetches only reach
public addresses (every resolved address and every redirect is checked)
unless `--allow-private`. The access log never records query strings.

</details>

### Use as a library

[![crates.io](https://img.shields.io/crates/v/submorph)](https://crates.io/crates/submorph)
[![docs.rs](https://img.shields.io/docsrs/submorph)](https://docs.rs/submorph)

```toml
[dependencies]
submorph = { version = "0.1", default-features = false }
```

```rust
use submorph::{ConvertOptions, Severity, convert};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = std::fs::read_to_string("config.yaml")?;
    let out = convert(&input, "sing-box", &ConvertOptions::default())?;

    std::fs::write("config.json", &out.output)?;
    for d in &out.diagnostics {
        if d.severity >= Severity::Warning {
            eprintln!("{d}");
        }
    }
    Ok(())
}
```

`default-features = false` leaves out the CLI and its HTTP client; the
library then needs no network code at all. For several inputs use
`convert_sources`; for raw bytes (UTF-16, invalid UTF-8), `convert_bytes`;
to inspect or edit the parsed config before rendering, `parse` and
`convert_config`. With the `fetch` feature, `fetch::convert_sources` also
downloads the proxy providers the target cannot read; without it, pass their
contents in `ConvertOptions::proxy_provider_contents`. The
[API documentation](https://docs.rs/submorph) has examples, and
[`examples/`](examples) has runnable ones
(`cargo run --example clash_to_singbox -- config.yaml`).

### Use from JavaScript

[![npm](https://img.shields.io/npm/v/submorph)](https://www.npmjs.com/package/submorph)

The same engine compiled to WebAssembly, with TypeScript types and no
dependencies. It runs in Node.js 18+, Bun, Deno, browsers, bundlers and
Cloudflare Workers, and never touches the network.

```sh
npm install submorph
```

```js
import { init, convert } from 'submorph';

await init(); // loads the WebAssembly module; instant outside the browser

const result = convert(clashYaml, 'sing-box', { singBoxVersion: '1.14' });
console.log(result.output);
for (const d of result.diagnostics) {
  if (d.level !== 'info') console.warn(`${d.level} ${d.location}: ${d.message}`);
}
```

`convert` throws a `SubmorphError` with a `code` when nothing could be
produced. Options are `addDefaults`, `strict`, `singBoxVersion`, `mihomoVersion`, `xrayVersion`,
`ruleProviders` and `proxyProviders`; see the
[package README](crates/submorph-wasm/npm/README.md).

## Privacy

| Where you use it | What leaves your device |
|---|---|
| Web app, pasted text or opened file | Nothing. Conversion runs in your browser. |
| Web app, subscription URL | Your browser fetches it directly. If the provider blocks browsers (CORS), or you pick clients under "Fetch as", the site's server fetches it for you (`/api/fetch`) and returns it unconverted (several clients' answers merged); it sees the URL and the content but logs neither. |
| Auto-update link (`/sub`) | The server that hosts the link fetches and converts your subscription each time a client refreshes. Run your own with `submorph serve` if that matters to you. |
| Command line | Nothing but your own requests to the subscription URL (and to the proxy providers the target client cannot read), made from your computer. |

## How it's tested

- **CI**, on every push and pull request: `cargo fmt --check`, clippy with
  `-D warnings` on all targets and features, `cargo test` with default and
  all features, a `wasm32-unknown-unknown` build of the engine, the web app's
  type check, ESLint and Vitest (including a test that the WebAssembly output
  matches the CLI byte for byte), and a build of the Docker image.
- **Kernels**: every sample in [`bench/samples`](bench/samples), plus the
  node types only newer cores have in [`tests/data/kernel`](tests/data/kernel),
  is converted to every target and loaded in real cores:
  - sing-box **v1.12.0** (oldest supported), the latest stable and the latest prerelease (`sing-box check`), each with the output written for its own release (`--sing-box-version`; a prerelease newer than 1.14 gets the 1.14 output)
  - Xray-core **v26.11.9** (oldest supported), the latest stable and the latest prerelease (`xray run -test`), each with the output written for its own release (`--xray-version`)
  - mihomo **v1.19.34** (oldest supported), the latest stable and Prerelease-Alpha (`mihomo -t`), each with the output written for its own release (`--mihomo-version`; Prerelease-Alpha gets the newest line)
  - Clash Premium **2023.08.17**, its last release (`-t`)

  Targets without a Linux core (Stash, Surge, Surfboard, Quantumult X, Loon,
  V2Ray, URI) are read back through submorph and must keep their nodes with
  no errors; Shadowrocket and Egern get a shape check. The workflow also runs
  weekly, and daily when a new core is released. Prereleases only warn; a
  scheduled failure on a stable core opens an issue.
- **New kernel types**: the same workflow reads the latest stable source of
  mihomo, sing-box and Xray-core for the proxy and listener types it defines
  (`scripts/kernel-types.py`) and compares them with the reviewed lists in
  [`.github/kernel-types`](.github/kernel-types). A new type fails the run
  and, when scheduled, opens one issue per kernel.

Run the kernel check locally:

```sh
cargo build --release
scripts/fetch-kernel.sh mihomo v1.19.34 /tmp/kernels      # prints the binary path
SUBMORPH_KERNEL_MIHOMO=/tmp/kernels/mihomo-v1.19.34 \
SUBMORPH_KERNEL_SINGBOX=/path/to/sing-box \
SUBMORPH_KERNEL_XRAY=/path/to/xray \
  python3 scripts/kernel-check.py
```

## Known gaps

- **No client app testing.** Stash, Surge, Surfboard, Quantumult X, Loon,
  Shadowrocket and Egern output is written from their official docs and read
  back by submorph, but hasn't been loaded in the apps themselves.
- **Egern** has no input parser, and **Shadowrocket** has no dedicated one
  (its `.conf` is read as Surge).
- **GEOSITE** on Quantumult X, Shadowrocket and Egern maps to blackmatrix7 lists
  (approximate, with a warning); categories outside that table are dropped
  and reported.
- **Original Clash**: GEOSITE becomes RULE-SET, which only Premium can load.
- **Xray** has no selectable groups: a `select` group routes to its first
  member, and `url-test`, `fallback` and `load-balance` become balancers.
  GEOIP codes outside the geoip.dat shipped with Xray-core need a full
  geoip.dat (reported).
- Shadowrocket's AnyTLS line and keys like `mport` follow the share-link
  format; its manual doesn't document them.
- The Docker image is built in CI, but the systemd unit and the Caddy/Nginx
  examples haven't been run on a real host yet.
- Conversion never connects to your servers, so it can't tell whether a node
  actually works.

Scripts, overrides and subscription management are out of scope.

## Documentation

The design documents are written in Chinese.

- [Rust API (docs.rs)](https://docs.rs/submorph) · [JavaScript package](crates/submorph-wasm/npm/README.md) · [Changelog](CHANGELOG.md)
- [Requirements](docs/requirements.md) · [Design](docs/design.md)
- [Benchmark](docs/benchmark.md)
- [Web app](docs/web.md) · [Deploying the server](deploy/README.md)
- [Progress and next steps](docs/progress.md)
- [Research on existing converters](docs/research.html)

## Contributing

Issues and pull requests are welcome. Before opening a pull request:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

For changes under `web/`, also run `npm ci`, `npm run typecheck`, `npm run lint` and `npm test` there.

When reporting a conversion bug, include a **minimal** sample that reproduces
it, with made-up hosts, passwords and keys. Never paste a real subscription
into an issue.

## License

[MIT](LICENSE) © 2026 Juwan Hwang.

submorph is written from the public format documentation of mihomo and
sing-box and the clients it targets. It contains no code from GPL or AGPL
converters.

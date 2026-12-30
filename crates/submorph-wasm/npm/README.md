# submorph

Convert proxy subscriptions between 13 clients without losing your config,
and get told about everything that can't be carried over.

This is the [submorph](https://github.com/Juwan-Hwang/submorph) engine
compiled to WebAssembly: the same code as the Rust crate and the CLI, with
byte-for-byte the same output. It has no dependencies, never touches the
network, and runs in Node.js, Bun, Deno, browsers, bundlers and Cloudflare
Workers.

- **Reads** Clash/Mihomo YAML or JSON, sing-box JSON, Surge, Loon and
  Quantumult X configs, share links (`ss`, `ssr`, `vmess`, `vless`,
  `trojan`, `hysteria`, `hysteria2`, `tuic`, `anytls`, `naive`,
  `wireguard`, `socks`, `http`) and Base64 subscriptions. The format is
  detected.
- **Writes** `mihomo`, `sing-box` (1.12 to 1.14), `xray` (Xray-core JSON),
  `stash`, `clash`, `surge`, `surfboard`, `quantumultx`, `loon`,
  `shadowrocket`, `egern`, `v2ray` (Base64 share links) and `uri` (plain
  share links).

## Install

```sh
npm install submorph
```

## Usage

```js
import { init, convert } from 'submorph';

await init(); // loads the WebAssembly module; instant in Node.js, Bun, Deno and Workers

const clash = `
proxies:
  - { name: HK, type: trojan, server: hk.example.com, port: 443, password: secret }
proxy-groups:
  - { name: Proxy, type: select, proxies: [HK, DIRECT] }
rules:
  - MATCH,Proxy
`;

const result = convert(clash, 'sing-box', { singBoxVersion: '1.14' });

console.log(result.output); // the sing-box config, as JSON text
for (const d of result.diagnostics) {
  if (d.level !== 'info') console.warn(`${d.level} ${d.location ?? ''}: ${d.message}`);
}
```

`convert` throws a `SubmorphError` (with a `code` of `empty`, `too-large`,
`parse`, `unknown-target`, `strict`, `internal` or `not-initialized`) when
it cannot produce anything. Anything less than that is a diagnostic:

| `level`   | meaning                                             |
| --------- | --------------------------------------------------- |
| `info`    | the input was repaired; the output means the same   |
| `warning` | the output differs from the input (approximated)    |
| `error`   | an item was dropped entirely                        |

### Options

```ts
convert(input, target, {
  addDefaults: true,         // complete a bare node list with a group, a rule and a port
  strict: false,             // throw (code "strict") if anything would be dropped
  singBoxVersion: '1.12',    // the sing-box release to write for: 1.12, 1.13 or 1.14
  mihomoVersion: '1.19.34',  // the mihomo release to write for: 1.19.34 (also 1.19.35) or 1.19.36
  xrayVersion: '26.11.9',    // the Xray-core release to write for: 26.11.9 or 26.12.22
  ruleProviders: { ads: '…' },  // rule-provider contents to inline, by name
  proxyProviders: { sub: '…' }, // proxy-provider bodies, by name, for clients that can't fetch them
});
```

submorph never downloads anything. To inline remote providers, fetch their
bodies yourself and pass them in `ruleProviders` / `proxyProviders`.

### Other functions

- `targets()`: the built-in targets, `{ id, fileExt }[]`.
- `matrix(input, options?)`: which node survives into which target, for
  every target at once.
- `version()`: the submorph version of this build.

All are synchronous once `init()` has resolved. TypeScript types are
included.

## Environments

| Environment | Entry | Notes |
| --- | --- | --- |
| Node.js 18+, Bun, Deno | `node.js` | loaded from disk on import |
| Browsers, Vite, webpack, esbuild | `index.js` | `await init()` fetches `submorph.wasm` next to the script |
| Cloudflare Workers (Wrangler) | `workerd.js` | the `.wasm` file is bundled as a module |

The right entry is picked through the package's `exports` conditions. If
your bundler does not copy the `.wasm` file on its own, pass its URL to
`init`, for example with Vite:

```js
import wasmUrl from 'submorph/submorph.wasm?url';
await init(wasmUrl);
```

`init` also accepts a `Response`, an `ArrayBuffer` or a compiled
`WebAssembly.Module`.

## Links

- Web app: <https://submorph.juwanh.com>
- Rust crate and CLI: <https://crates.io/crates/submorph>
- Source, formats and known gaps: <https://github.com/Juwan-Hwang/submorph>

## License

MIT

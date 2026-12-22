#!/bin/sh
# Packs the npm package built by scripts/build-npm.sh, installs the tarball
# into a scratch project and checks that it converts a sample in Node.js,
# through both the Node entry and the browser entry (index.js with init()
# given the module bytes), and that its types compile when tsc is available.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
pkg=${NPM_OUT:-"$root/target/npm"}
work=${SMOKE_DIR:-"$root/target/npm-smoke"}

rm -rf "$work"
mkdir -p "$work/app"
tarball=$(cd "$pkg" && npm pack --silent --pack-destination "$work")
cd "$work/app"
printf '{"name":"smoke","private":true,"type":"module"}\n' > package.json
npm install --silent --no-audit --no-fund "$work/$tarball"

cat > node-entry.mjs <<'JS'
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { init, convert, matrix, targets, version, SubmorphError } from 'submorph';

const pkg = JSON.parse(readFileSync(new URL('./node_modules/submorph/package.json', import.meta.url)));
await init();
assert.equal(version(), pkg.version);
assert.ok(targets().some((t) => t.id === 'sing-box' && t.fileExt === 'json'));

const clash = `
proxies:
  - { name: HK, type: trojan, server: hk.example.com, port: 443, password: secret, sni: hk.example.com }
  - { name: JP, type: ss, server: jp.example.com, port: 8388, cipher: aes-128-gcm, password: pw }
proxy-groups:
  - { name: Proxy, type: select, proxies: [HK, JP, DIRECT] }
rules:
  - MATCH,Proxy
`;
const r = convert(clash, 'sing-box', { singBoxVersion: '1.14.10' });
assert.equal(r.sourceFormat, 'clash');
assert.equal(r.fileExt, 'json');
const sb = JSON.parse(r.output);
assert.ok(sb.outbounds.some((o) => o.type === 'trojan' && o.tag === 'HK'));
assert.deepEqual(r.nodes.map((n) => n.name), ['HK', 'JP']);

const links = convert('trojan://pw@a.example.com:443#A', 'mihomo', { addDefaults: false });
assert.match(links.output, /type: trojan/);

const provided = convert(
  'proxy-providers:\n  sub: {type: http, url: "https://example.com/s", path: ./s.yaml}\nproxy-groups:\n  - {name: P, type: select, use: [sub]}\nrules:\n  - MATCH,P\n',
  'sing-box',
  { proxyProviders: { sub: 'trojan://pw@p.example.com:443#P1' } },
);
assert.match(provided.output, /p\.example\.com/);

const m = matrix(clash);
assert.equal(m.rows.length, 2);

assert.throws(() => convert('   ', 'mihomo'), (e) => e instanceof SubmorphError && e.code === 'empty');
assert.throws(() => convert(clash, 'nope'), (e) => e instanceof SubmorphError && e.code === 'unknown-target');
console.log(`node entry: submorph ${version()} ok`);
JS
node node-entry.mjs

cat > browser-entry.mjs <<'JS'
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { init, convert, SubmorphError } from './node_modules/submorph/index.js';

assert.throws(() => convert('x', 'mihomo'), (e) => e instanceof SubmorphError && e.code === 'not-initialized');
const wasmPath = createRequire(import.meta.url).resolve('submorph/submorph.wasm');
await init(readFileSync(wasmPath));
const r = convert('trojan://pw@a.example.com:443#A', 'xray');
assert.ok(JSON.parse(r.output).outbounds.some((o) => o.protocol === 'trojan'));
console.log('browser entry: ok');
JS
node browser-entry.mjs

tsc="$root/web/node_modules/.bin/tsc"
if [ -x "$tsc" ]; then
  cat > types.ts <<'TS'
import { init, convert, type ConvertResult, type Diagnostic, SubmorphError } from 'submorph';
await init();
const r: ConvertResult = convert('trojan://pw@a.example.com:443#A', 'sing-box', { singBoxVersion: '1.13' });
const warnings: Diagnostic[] = r.diagnostics.filter((d) => d.level !== 'info');
const e: SubmorphError | undefined = undefined;
console.log(r.output.length, warnings.length, e);
TS
  printf '{"compilerOptions":{"target":"es2022","module":"nodenext","moduleResolution":"nodenext","strict":true,"noEmit":true,"lib":["es2022","dom"]},"files":["types.ts"]}\n' > tsconfig.json
  "$tsc" -p tsconfig.json
  echo 'types: ok'
else
  echo "tsc not found (run npm ci in web/); skipping the type check" >&2
fi

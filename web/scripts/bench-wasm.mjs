// Conversion time of the wasm engine inside headless Chromium.
// Usage: npx vite build && PLAYWRIGHT=/path/to/playwright/index.mjs node scripts/bench-wasm.mjs FILE...
// Loads the built module from the preview server, then converts each FILE
// to every target (median of RUNS runs) and computes the full matrix.
import { spawn } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { basename } from 'node:path';

const { chromium } = await import(process.env.PLAYWRIGHT ?? 'playwright');
const RUNS = Number(process.env.RUNS ?? 7);
const PORT = 4180;
const server = spawn('node_modules/.bin/vite', ['preview', '--port', String(PORT), '--strictPort'], { stdio: 'pipe' });
await new Promise((res, rej) => {
  server.stdout.on('data', (d) => String(d).includes(String(PORT)) && res());
  server.on('exit', rej);
  setTimeout(() => rej(new Error('preview did not start')), 20000);
});
const js = readdirSync('dist/assets').find((f) => /^submorph_wasm-.*\.js$/.test(f));
const browser = await chromium.launch();
const p = await browser.newPage();
await p.goto(`http://localhost:${PORT}/`);
const initMs = await p.evaluate(async (url) => {
  const t0 = performance.now();
  const m = await import(url);
  await m.default();
  globalThis.__sm = m;
  return performance.now() - t0;
}, `/assets/${js}`);
const results = { initMs: Math.round(initMs), files: [] };
for (const f of process.argv.slice(2)) {
  const input = readFileSync(f, 'utf8');
  const r = await p.evaluate(
    ({ input, runs }) => {
      const m = globalThis.__sm;
      const ids = JSON.parse(m.targets()).map((t) => t.id);
      const med = (xs) => xs.sort((a, b) => a - b)[Math.floor(xs.length / 2)];
      const time = (fn) => {
        const xs = [];
        for (let i = 0; i < runs; i++) {
          const t0 = performance.now();
          fn();
          xs.push(performance.now() - t0);
        }
        return Math.round(med(xs) * 10) / 10;
      };
      const perTarget = {};
      let nodes = 0;
      for (const id of ids) {
        perTarget[id] = time(() => {
          const res = JSON.parse(m.convert(input, id, '{}'));
          if (!res.ok) throw new Error(res.message);
          nodes = res.result.nodes.length;
        });
      }
      const matrix = time(() => JSON.parse(m.matrix(input, '{}')));
      return { nodes, perTarget, matrix };
    },
    { input, runs: RUNS },
  );
  results.files.push({ file: basename(f), bytes: input.length, ...r });
}
console.log(JSON.stringify(results, null, 2));
await browser.close();
server.kill();

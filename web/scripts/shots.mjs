// Screenshots and load timing of the built page.
// Usage: npx vite build && PLAYWRIGHT=/path/to/playwright/index.mjs node scripts/shots.mjs [outDir]
import { spawn } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { join } from 'node:path';

const { chromium } = await import(process.env.PLAYWRIGHT ?? 'playwright');
const out = process.argv[2] ?? '../../web-shots';
mkdirSync(out, { recursive: true });

const PORT = 4179;
const server = spawn('node_modules/.bin/vite', ['preview', '--port', String(PORT), '--strictPort'], { stdio: 'pipe' });
await new Promise((res, rej) => {
  server.stdout.on('data', (d) => String(d).includes(String(PORT)) && res());
  server.on('exit', rej);
  setTimeout(() => rej(new Error('preview did not start')), 20000);
});
const base = `http://localhost:${PORT}/`;

const browser = await chromium.launch();
const errors = [];
const timings = [];

const loaded = new Set();
async function page(viewport, scheme, mobile) {
  const ctx = await browser.newContext({ viewport, colorScheme: scheme, deviceScaleFactor: mobile ? 2 : 1, isMobile: mobile, hasTouch: mobile, serviceWorkers: 'block' });
  const p = await ctx.newPage();
  p.on('request', (r) => r.url().startsWith(base) && loaded.add(new URL(r.url()).pathname.replace(/^\//, '') || 'index.html'));
  p.on('console', (m) => m.type() === 'error' && errors.push(`${scheme}/${viewport.width}: ${m.text()}`));
  p.on('pageerror', (e) => errors.push(`${scheme}/${viewport.width}: ${e.message}`));
  return { ctx, p };
}

async function shoot(name, viewport, scheme, mobile, setup) {
  const { ctx, p } = await page(viewport, scheme, mobile);
  const t0 = Date.now();
  await p.goto(`${base}?demo`, { waitUntil: 'load' });
  await p.waitForSelector('#code-inner .l', { timeout: 10000 });
  const firstOutput = Date.now() - t0;
  await p.waitForFunction(() => document.querySelector('.t-count')?.textContent !== '', null, { timeout: 10000 });
  const nav = await p.evaluate(() => {
    const n = performance.getEntriesByType('navigation')[0];
    const fcp = performance.getEntriesByName('first-contentful-paint')[0];
    return { dcl: Math.round(n.domContentLoadedEventEnd), load: Math.round(n.loadEventEnd), fcp: fcp ? Math.round(fcp.startTime) : null };
  });
  const engine = await p.evaluate(() => document.getElementById('engine-badge')?.dataset.kind ?? null);
  timings.push({ name, engine, firstOutputMs: firstOutput, ...nav });
  if (setup) await setup(p);
  await p.waitForTimeout(250);
  await p.screenshot({ path: join(out, `${name}.png`), fullPage: true });
  await ctx.close();
}

const desktop = { width: 1440, height: 900 };
const mobile = { width: 390, height: 844 };

for (const scheme of ['light', 'dark']) {
  await shoot(`desktop-${scheme}`, desktop, scheme, false);
  await shoot(`mobile-${scheme}`, mobile, scheme, true);
}
await shoot('desktop-light-matrix', desktop, 'light', false, (p) => p.click('#tab-matrix'));
await shoot('desktop-dark-diagnostics', desktop, 'dark', false, async (p) => {
  await p.click('label[for="target-clash"]');
  await p.click('#tab-diagnostics');
});
await shoot('desktop-light-nodes', desktop, 'light', false, async (p) => {
  await p.click('label[for="target-quantumultx"]');
  await p.click('#tab-nodes');
  await p.click('[data-filter="dropped"]');
});
await shoot('desktop-light-share', desktop, 'light', false, async (p) => {
  await p.click('#tab-share');
  await p.fill('#server', 'https://sub.example.com');
  await p.fill('#source', 'https://provider.example.com/api/v1/client/subscribe?token=demo');
});
await shoot('mobile-light-matrix', mobile, 'light', true, (p) => p.click('#tab-matrix'));
await shoot('mobile-dark-share', mobile, 'dark', true, async (p) => {
  await p.click('#tab-share');
  await p.fill('#server', 'https://sub.example.com');
  await p.fill('#source', 'https://provider.example.com/api/v1/client/subscribe?token=demo');
});
await shoot('tablet-light', { width: 900, height: 1000 }, 'light', false);
await shoot('desktop-light-zh', desktop, 'light', false, (p) => p.click('#lang'));

await browser.close();
server.kill();

// gzip size of every built file, and of what a first load actually requests
// (the mock engine is only fetched when the wasm engine fails to load).
const dist = 'dist';
const files = ['index.html', ...readdirSync(join(dist, 'assets')).map((f) => `assets/${f}`)];
const sizes = files.map((f) => {
  const buf = readFileSync(join(dist, f));
  return { file: f, raw: buf.length, gz: gzipSync(buf, { level: 9 }).length, loaded: loaded.has(f) };
});
const sum = (xs) => xs.reduce((a, s) => ({ raw: a.raw + s.raw, gz: a.gz + s.gz }), { raw: 0, gz: 0 });
const total = sum(sizes);
const firstLoad = sum(sizes.filter((s) => s.loaded));
console.log(JSON.stringify({ timings, sizes, total, firstLoad, errors }, null, 2));
process.exit(errors.length ? 1 : 0);

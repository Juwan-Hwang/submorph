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
  // sub.example.com stands for a remote submorph server in the share shots.
  await p.route('https://sub.example.com/**', (r) =>
    r.fulfill({ status: 200, contentType: 'application/json', headers: { 'access-control-allow-origin': '*' }, body: JSON.stringify({ ok: true, name: 'submorph', version: '0.1.0', auth: true, shortLinks: true, maxUrls: 8, web: true }) }),
  );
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
  await p.waitForSelector('#server-status[data-state="ok"]', { timeout: 10000 });
});
await shoot('desktop-light-share-static', desktop, 'light', false, (p) => p.click('#tab-share'));
await shoot('mobile-light-matrix', mobile, 'light', true, (p) => p.click('#tab-matrix'));
await shoot('mobile-dark-share', mobile, 'dark', true, async (p) => {
  await p.click('#tab-share');
  await p.fill('#server', 'https://sub.example.com');
  await p.fill('#source', 'https://provider.example.com/api/v1/client/subscribe?token=demo');
  await p.waitForSelector('#server-status[data-state="ok"]', { timeout: 10000 });
});
// Served by `submorph serve` (when SUBMORPH_BIN points at a build with the
// server feature): server mode connects by itself.
if (process.env.SUBMORPH_BIN) {
  const { mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const SPORT = 4181;
  const dir = mkdtempSync(join(tmpdir(), 'submorph-shots-'));
  const srv = spawn(process.env.SUBMORPH_BIN, ['serve', '--listen', `127.0.0.1:${SPORT}`, '--web-root', 'dist', '--short-links', join(dir, 'short.jsonl'), '--quiet'], { stdio: 'pipe' });
  await new Promise((res, rej) => {
    srv.stderr.on('data', (d) => String(d).includes('listening') && res());
    srv.on('exit', (c) => rej(new Error(`submorph serve exited ${c}`)));
    setTimeout(() => rej(new Error('submorph serve did not start')), 20000);
  });
  const own = `http://127.0.0.1:${SPORT}/`;
  for (const [name, scheme, vp, mob] of [
    ['served-desktop-light-share', 'light', desktop, false],
    ['served-mobile-dark-share', 'dark', mobile, true],
  ]) {
    const { ctx, p } = await page(vp, scheme, mob);
    await p.goto(`${own}?demo`, { waitUntil: 'load' });
    await p.waitForSelector('#server-badge:not([hidden])', { timeout: 10000 });
    await p.click('#tab-share');
    await p.fill('#source', 'https://provider.example.com/api/v1/client/subscribe?token=demo');
    await p.waitForSelector('#server-status[data-state="ok"]', { timeout: 10000 });
    await p.waitForTimeout(250);
    await p.screenshot({ path: join(out, `${name}.png`), fullPage: true });
    await ctx.close();
  }
  srv.kill();
}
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

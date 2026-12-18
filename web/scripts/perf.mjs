// Load and interaction metrics, size budget and axe-core accessibility scan of the built page.
// Usage: npx vite build && PLAYWRIGHT=… AXE=/path/to/axe.min.js node scripts/perf.mjs
// Prints JSON: first-load sizes (gzip -9), FCP / LCP / CLS medians, interaction latency
// (click → next paint) for switching clients and tabs, 5000-node timings, axe violations.
import { spawn } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { join } from 'node:path';

const { chromium } = await import(process.env.PLAYWRIGHT ?? 'playwright');
const AXE = process.env.AXE;
const RUNS = Number(process.env.RUNS ?? 7);
const PORT = 4183;
const server = spawn('node_modules/.bin/vite', ['preview', '--port', String(PORT), '--strictPort'], { stdio: 'pipe' });
process.on('exit', () => server.kill());
await new Promise((res, rej) => {
  server.stdout.on('data', (d) => String(d).includes(String(PORT)) && res());
  server.on('exit', rej);
  setTimeout(() => rej(new Error('preview did not start')), 20000);
});
const base = `http://localhost:${PORT}/`;
const browser = await chromium.launch();
const med = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  return s.length ? Math.round(s[Math.floor(s.length / 2)] * 10) / 10 : null;
};
const max = (xs) => Math.round(Math.max(...xs) * 10) / 10;

const OBSERVE = () => {
  window.__m = { lcp: 0, cls: 0, shifts: [] };
  new PerformanceObserver((l) => {
    for (const e of l.getEntries()) window.__m.lcp = e.startTime;
  }).observe({ type: 'largest-contentful-paint', buffered: true });
  new PerformanceObserver((l) => {
    for (const e of l.getEntries())
      if (!e.hadRecentInput) {
        window.__m.cls += e.value;
        window.__m.shifts.push({ v: e.value, t: Math.round(e.startTime), src: (e.sources || []).map((s) => s.node?.id || s.node?.className || s.node?.nodeName).join(',') });
      }
  }).observe({ type: 'layout-shift', buffered: true });
};

async function newPage(opts = {}) {
  const ctx = await browser.newContext({ viewport: opts.viewport ?? { width: 1440, height: 900 }, serviceWorkers: 'block', colorScheme: opts.scheme ?? 'light' });
  if (opts.lang) await ctx.addInitScript((l) => localStorage.setItem('submorph.lang', l), opts.lang);
  await ctx.addInitScript(OBSERVE);
  const p = await ctx.newPage();
  return { ctx, p };
}

/** Time from a click to the next frame after the DOM settled (an INP-like number). */
async function interaction(p, selector, done) {
  return p.evaluate(
    async ([sel, doneSel]) => {
      const el = document.querySelector(sel);
      const t0 = performance.now();
      el.click();
      const until = Date.now() + 10000;
      while (doneSel && !document.querySelector(doneSel) && Date.now() < until) await new Promise((r) => setTimeout(r, 1));
      await new Promise((r) => requestAnimationFrame(() => setTimeout(r, 0)));
      return performance.now() - t0;
    },
    [selector, done],
  );
}

const load = { fcp: [], lcp: [], cls: [], firstResult: [], dcl: [] };
let emptyRequests = null;
let shifts = [];
for (let i = 0; i < RUNS; i++) {
  for (const url of ['', '?demo']) {
    const { ctx, p } = await newPage();
    const reqs = [];
    p.on('request', (r) => reqs.push(r.url().replace(base, '')));
    const t0 = Date.now();
    await p.goto(base + url, { waitUntil: 'load' });
    if (url) {
      await p.waitForSelector('.summary:not(.idle)');
      load.firstResult.push(Date.now() - t0);
    } else await p.waitForSelector('.empty-state h3');
    await p.waitForTimeout(600);
    const m = await p.evaluate(() => {
      const n = performance.getEntriesByType('navigation')[0];
      const fcp = performance.getEntriesByName('first-contentful-paint')[0];
      return { fcp: fcp?.startTime ?? 0, dcl: n.domContentLoadedEventEnd, ...window.__m };
    });
    if (!url) {
      emptyRequests ??= reqs.filter((u) => /\.(js|css|wasm)$|^$/.test(u));
      load.fcp.push(m.fcp);
      load.lcp.push(m.lcp);
      load.dcl.push(m.dcl);
    }
    load.cls.push(m.cls);
    if (m.shifts.length) shifts = shifts.concat(m.shifts.map((s) => ({ ...s, url })));
    await ctx.close();
  }
}

// interactions on the demo
const inter = { target: [], tab: [] };
{
  const { ctx, p } = await newPage();
  await p.goto(base + '?demo');
  await p.waitForSelector('.summary:not(.idle)');
  await p.waitForTimeout(500);
  const targets = ['sing-box', 'surge', 'quantumultx', 'loon', 'mihomo', 'clash', 'stash'];
  for (const tg of targets) {
    inter.target.push(await interaction(p, `#target-${tg}`, null));
    await p.waitForFunction((x) => document.getElementById('route-to').textContent?.length && document.querySelector(`#target-${x}`).checked, tg);
  }
  for (const tb of ['nodes', 'diagnostics', 'matrix', 'compare', 'output', 'nodes', 'diagnostics', 'matrix']) inter.tab.push(await interaction(p, `#tab-${tb}`, null));
  await ctx.close();
}

// 5000 nodes
const big = {};
{
  const lines = [];
  for (let i = 0; i < 5000; i++) {
    const r = ['HK', 'JP', 'SG', 'US', 'TW'][i % 5];
    lines.push(`trojan://demo-only@${r.toLowerCase()}${i}.example.com:443?sni=${r.toLowerCase()}${i}.example.com#${r}%20${String(i).padStart(4, '0')}`);
  }
  const text = lines.join('\n');
  const { ctx, p } = await newPage();
  await p.goto(base);
  await p.waitForSelector('.empty-state h3');
  await p.waitForTimeout(800);
  // Long tasks on the main thread while the conversion runs (the worker must keep typing responsive).
  await p.evaluate(() => {
    window.__lt = [];
    new PerformanceObserver((l) => l.getEntries().forEach((e) => window.__lt.push(e.duration))).observe({ type: 'longtask', buffered: false });
  });
  const t0 = Date.now();
  await p.evaluate((s) => {
    const ta = document.getElementById('input');
    ta.value = s;
    ta.dispatchEvent(new Event('input', { bubbles: true }));
  }, text);
  await p.waitForSelector('.summary:not(.idle)', { timeout: 60000 });
  big.resultMs = Date.now() - t0;
  await p.waitForFunction(() => document.querySelector('.t-count')?.textContent !== '', null, { timeout: 60000 });
  big.matrixMs = Date.now() - t0;
  // Typing latency with real key presses (keyboard.type) into the 5000-node input, read from the
  // Event Timing API: per interaction, the longest of keydown/keypress/input/keyup from the event's
  // timestamp to the next paint (Chromium rounds to 8 ms). `fast` types faster than the debounce,
  // `slow` pauses past it so a 5000-node conversion lands between key presses.
  await p.waitForFunction(() => !document.querySelector('.result.busy'), null, { timeout: 60000 });
  await p.waitForTimeout(800);
  await p.focus('#input');
  await p.keyboard.press('Control+End');
  const typing = async (text, delay) => {
    await p.evaluate(() => {
      window.__ev = new Map();
      window.__evObs?.disconnect();
      window.__evObs = new PerformanceObserver((l) => {
        for (const e of l.getEntries()) if (e.interactionId) window.__ev.set(e.interactionId, Math.max(window.__ev.get(e.interactionId) ?? 0, e.duration));
      });
      window.__evObs.observe({ type: 'event', durationThreshold: 0, buffered: false });
    });
    await p.keyboard.type(text, { delay });
    await p.waitForTimeout(400);
    const xs = await p.evaluate(() => [...window.__ev.values()]);
    return { keys: text.length, interactions: xs.length, median: med(xs), max: xs.length ? max(xs) : null };
  };
  big.typingFast = await typing(' fast typing here', 40);
  await p.waitForFunction(() => !document.querySelector('.result.busy'), null, { timeout: 60000 });
  big.typingSlow = await typing('abcdef', 320);
  await p.waitForFunction(() => !document.querySelector('.result.busy'), null, { timeout: 60000 });
  await p.waitForTimeout(600);
  // Legacy synthetic measure (value += ' ' plus an input event, to the next frame), kept for comparison.
  const keyLat = [];
  for (let i = 0; i < 6; i++) {
    keyLat.push(
      await p.evaluate(async () => {
        const t = performance.now();
        const ta = document.getElementById('input');
        ta.value += ' ';
        ta.dispatchEvent(new Event('input', { bubbles: true }));
        await new Promise((r) => requestAnimationFrame(() => setTimeout(r, 0)));
        return performance.now() - t;
      }),
    );
    await p.waitForTimeout(60);
  }
  big.keystrokeMs = { median: med(keyLat), max: max(keyLat) };
  await p.waitForFunction(() => !document.querySelector('.result.busy'), null, { timeout: 60000 });
  await p.waitForTimeout(600);
  big.codeDomLines = await p.evaluate(() => document.querySelectorAll('#code-inner .l').length);
  big.scrollFrameMs = await p.evaluate(async () => {
    const el = document.getElementById('code');
    const times = [];
    for (let i = 0; i < 30; i++) {
      const t = performance.now();
      el.scrollTop += 900;
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
      times.push(performance.now() - t);
    }
    return times.sort((a, b) => a - b)[15];
  });
  big.nodesTabMs = Math.round(await interaction(p, '#tab-nodes', '#node-rows tr'));
  big.nodeDomRows = await p.evaluate(() => document.querySelectorAll('#node-rows tr:not(.spacer)').length);
  big.reportTabMs = Math.round(await interaction(p, '#tab-diagnostics', '.report > *'));
  big.matrixTabMs = Math.round(await interaction(p, '#tab-matrix', '#matrix tbody tr'));
  big.targetSwitchMs = Math.round(await interaction(p, '#target-surge', null));
  big.longTasks = await p.evaluate(() => ({ count: window.__lt.length, maxMs: Math.round(Math.max(0, ...window.__lt)) }));
  await ctx.close();
}

// axe
const axe = [];
if (AXE) {
  const src = readFileSync(AXE, 'utf8');
  const scenes = [
    ['empty light', '', null],
    ['demo light', '?demo', null],
    ['demo dark zh', '?demo', null, { scheme: 'dark', lang: 'zh' }],
    ['nodes', '?demo&tab=nodes', '#node-rows tr'],
    ['report', '?demo&tab=diagnostics', '.report > *'],
    ['matrix', '?demo&tab=matrix', '#matrix tbody tr'],
    ['changes', '?demo&tab=compare', '#compare-bar *'],
    ['share', '?demo&tab=share', '#setup-link button'],
    ['process', '?demo&process', '.proc-sec'],
    ['process dark', '?demo&process', '.proc-sec', { scheme: 'dark' }],
    ['report dark', '?demo&tab=diagnostics', '.report > *', { scheme: 'dark' }],
    ['mobile', '?demo', null, { viewport: { width: 390, height: 844 } }],
    ['mobile dark', '?demo', null, { viewport: { width: 390, height: 844 }, scheme: 'dark' }],
    ['mobile empty zh', '', null, { viewport: { width: 390, height: 844 }, lang: 'zh' }],
    ['mobile report', '?demo&tab=diagnostics', '.report > *', { viewport: { width: 390, height: 844 } }],
  ];
  for (const [name, url, wait, opts] of scenes) {
    const { ctx, p } = await newPage(opts);
    await p.goto(base + url);
    await p.waitForSelector(url.includes('demo') ? '.summary:not(.idle)' : '.empty-state h3');
    if (wait) await p.waitForSelector(wait);
    await p.waitForTimeout(400);
    await p.addScriptTag({ content: src });
    const r = await p.evaluate(async () => {
      const res = await window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] } });
      return res.violations.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.slice(0, 4).map((n) => n.target.join(' ') + ' :: ' + n.failureSummary.split('\n').slice(0, 2).join(' ')) }));
    });
    axe.push({ scene: name, violations: r.length, details: r });
    await ctx.close();
  }
  // auto-update link sheet: no server yet, then a (mocked) server with a link and QR code
  for (const [name, opts, server] of [
    ['autolink no server', {}, false],
    ['autolink link', {}, true],
    ['autolink link zh dark mobile', { viewport: { width: 390, height: 844 }, scheme: 'dark', lang: 'zh' }, true],
    ['autolink token', { lang: 'zh' }, 'auth'],
  ]) {
    const { ctx, p } = await newPage(opts);
    await p.route('https://sub.example.com/**', (r) =>
      r.fulfill({ status: 200, contentType: 'application/json', headers: { 'access-control-allow-origin': '*' }, body: JSON.stringify({ ok: true, name: 'submorph', version: '0.1.0', auth: server === 'auth', shortLinks: true, maxUrls: 8, web: true }) }),
    );
    await p.goto(base + '?demo');
    await p.waitForSelector('.summary:not(.idle)');
    await p.click('#autolink-btn');
    await p.waitForSelector('#autolink[open] .al-out');
    if (server) {
      await p.fill('#al-custom', 'https://sub.example.com');
      await p.fill('#al-source', 'https://provider.example.com/api/v1/client/subscribe?token=demo');
      await p.waitForSelector(server === 'auth' ? '.al-token:not([hidden])' : '.al-result .al-qr');
    }
    await p.waitForTimeout(300);
    await p.addScriptTag({ content: src });
    const r = await p.evaluate(async () => (await window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] } })).violations.map((v) => ({ id: v.id, nodes: v.nodes.slice(0, 3).map((n) => n.target.join(' ') + ' :: ' + n.failureSummary.split('\n').slice(0, 2).join(' ')) })));
    axe.push({ scene: name, violations: r.length, details: r });
    await ctx.close();
  }
  // palette open, desktop and phone
  for (const [name, opts] of [['palette', {}], ['palette mobile dark', { viewport: { width: 390, height: 844 }, scheme: 'dark' }]]) {
    const { ctx, p } = await newPage(opts);
    await p.goto(base + '?demo');
    await p.waitForSelector('.summary:not(.idle)');
    await p.keyboard.press('Control+k');
    await p.waitForSelector('.palette[open] [role=option]');
    await p.addScriptTag({ content: src });
    const r = await p.evaluate(async () => (await window.axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] } })).violations.map((v) => ({ id: v.id, nodes: v.nodes.slice(0, 3).map((n) => n.target.join(' ')) })));
    axe.push({ scene: name, violations: r.length, details: r });
    await ctx.close();
  }
}

await browser.close();

// first-load size: what the empty page actually requests, from dist
const dist = 'dist';
const html = readFileSync(join(dist, 'index.html'), 'utf8');
const entry = [...html.matchAll(/(?:src|href)="\.?\/?(assets\/[^"]+\.(?:js|css))"/g)].map((m) => m[1]);
const assets = readdirSync(join(dist, 'assets'));
const pick = (re) => assets.filter((f) => re.test(f)).map((f) => `assets/${f}`);
// Measured: every non-wasm file the empty page requested; falls back to the static guess.
const firstLoad = emptyRequests
  ? emptyRequests.filter((u) => !u.endsWith('.wasm')).map((u) => (u === '' ? 'index.html' : u.split('?')[0]))
  : ['index.html', ...entry, ...pick(/^en-[\w-]{8}\.js$/), ...pick(/^worker-.*\.js$/), ...pick(/^submorph_wasm-.*\.js$/)];
const gz = (f) => gzipSync(readFileSync(join(dist, f)), { level: 9 }).length;
const sizes = Object.fromEntries(firstLoad.map((f) => [f, gz(f)]));
const lazy = Object.fromEntries(assets.filter((f) => !firstLoad.includes(`assets/${f}`) && !f.endsWith('.wasm')).map((f) => [`assets/${f}`, gz(`assets/${f}`)]));
const wasm = assets.filter((f) => f.endsWith('.wasm')).map((f) => ({ file: f, gz: gz(`assets/${f}`) }));

console.log(
  JSON.stringify(
    {
      firstLoadGzip: { total: Object.values(sizes).reduce((a, b) => a + b, 0), files: sizes, requestedByEmptyPage: emptyRequests },
      lazyGzip: lazy,
      wasm,
      load: { runs: RUNS, fcpMs: med(load.fcp), lcpMs: med(load.lcp), dclMs: med(load.dcl), firstResultMs: med(load.firstResult), firstResultMaxMs: max(load.firstResult), clsMax: Math.max(...load.cls), shifts: shifts.slice(0, 8) },
      interactions: { switchClientMs: { median: med(inter.target), max: max(inter.target) }, switchTabMs: { median: med(inter.tab), max: max(inter.tab) } },
      big5000: big,
      axe: axe.map((a) => ({ scene: a.scene, violations: a.violations, details: a.details })),
    },
    null,
    2,
  ),
);
process.exit(0);

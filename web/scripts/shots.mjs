// Screenshots of the built page in every state worth reviewing.
// Usage: npx vite build && PLAYWRIGHT=/path/to/playwright/index.mjs node scripts/shots.mjs [outDir] [filter]
// Set FONTCONFIG_FILE to a config with a colour emoji font so flags render.
import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';

const { chromium } = await import(process.env.PLAYWRIGHT ?? 'playwright');
const out = process.argv[2] ?? '../../web-shots-v2';
const only = process.argv[3] ? new RegExp(process.argv[3]) : null;
mkdirSync(out, { recursive: true });

const PORT = 4181;
const server = spawn('node_modules/.bin/vite', ['preview', '--port', String(PORT), '--strictPort'], { stdio: 'pipe' });
await new Promise((res, rej) => {
  server.stdout.on('data', (d) => String(d).includes(String(PORT)) && res());
  server.on('exit', rej);
  setTimeout(() => rej(new Error('preview did not start')), 20000);
});
const base = `http://localhost:${PORT}/`;
const browser = await chromium.launch();
process.on('exit', () => server.kill());
process.on('uncaughtException', (e) => {
  console.error(e);
  server.kill();
  process.exit(2);
});
const errors = [];

const desktop = { width: 1440, height: 900 };
const mobile = { width: 390, height: 844 };
const tablet = { width: 900, height: 1100 };

/** A 5000-node base64 subscription of fake example.com servers. */
export function bigInput(n = 5000) {
  const lines = [];
  for (let i = 0; i < n; i++) {
    const r = ['HK', 'JP', 'SG', 'US', 'TW'][i % 5];
    lines.push(`trojan://demo-only@${r.toLowerCase()}${i}.example.com:443?sni=${r.toLowerCase()}${i}.example.com#${r}%20${String(i).padStart(4, '0')}`);
  }
  return lines.join('\n');
}

async function shoot(name, { viewport = desktop, scheme = 'light', lang = 'en', url = '?demo', setup, full = false, wait = '.summary:not(.idle)' } = {}) {
  if (only && !only.test(name)) return;
  const isMobile = viewport.width < 600;
  const ctx = await browser.newContext({ viewport, colorScheme: scheme, deviceScaleFactor: isMobile ? 2 : 1, isMobile, hasTouch: isMobile, serviceWorkers: 'block', reducedMotion: 'reduce' });
  // Advanced mode on, so the Changes and Compatibility tabs are there to shoot.
  await ctx.addInitScript((l) => {
    localStorage.setItem('submorph.lang', l);
    localStorage.setItem('submorph.adv', '1');
  }, lang);
  const p = await ctx.newPage();
  await p.route('https://sub.example.com/**', (r) =>
    r.fulfill({ status: 200, contentType: 'application/json', headers: { 'access-control-allow-origin': '*' }, body: JSON.stringify({ ok: true, name: 'submorph', version: '0.1.0', auth: false, shortLinks: true, maxUrls: 8, web: true }) }),
  );
  p.on('console', (m) => m.type() === 'error' && errors.push(`${name}: ${m.text()}`));
  p.on('pageerror', (e) => errors.push(`${name}: ${e.message}`));
  await p.goto(base + url, { waitUntil: 'load' });
  if (wait) await p.waitForSelector(wait, { timeout: 15000 });
  await p.waitForFunction(() => !document.querySelector('.result.busy'));
  if (setup) await setup(p);
  await p.waitForTimeout(350);
  await p.screenshot({ path: join(out, `${name}.png`), fullPage: full });
  await ctx.close();
}

const share = async (p) => {
  await p.click('#autolink-btn');
  await p.waitForSelector('#autolink[open] .al-out');
  await p.fill('#al-custom', 'https://sub.example.com');
  await p.fill('#al-source', 'https://provider.example.com/api/v1/client/subscribe?token=demo');
  await p.waitForSelector('.al-result .qr');
};
const processOps = async (p) => {
  await p.click('#stab-process');
  await p.waitForSelector('.proc-sec');
  await p.fill('.proc-sec[data-sec="filter"] input[type="text"] >> nth=1', 'Home');
  await p.click('.proc-sec[data-sec="names"] summary');
  await p.click('.proc-sec[data-sec="groups"] summary');
  await p.check('.proc-sec[data-sec="groups"] input >> nth=0');
  await p.check('.proc-sec[data-sec="groups"] input >> nth=1');
  await p.waitForTimeout(800);
};

for (const scheme of ['light', 'dark'])
  for (const lang of ['en', 'zh']) {
    await shoot(`desktop-${scheme}-${lang}`, { scheme, lang });
    await shoot(`mobile-${scheme}-${lang}`, { scheme, lang, viewport: mobile, setup: (p) => p.evaluate(() => scrollTo(0, 0)) });
    await shoot(`mobile-${scheme}-${lang}-result`, { scheme, lang, viewport: mobile, setup: (p) => p.evaluate(() => document.getElementById('summary').scrollIntoView()) });
  }
await shoot('desktop-light-en-empty', { url: '', wait: '.empty-state h3' });
await shoot('desktop-dark-zh-empty', { url: '', scheme: 'dark', lang: 'zh', wait: '.empty-state h3' });
await shoot('mobile-light-en-empty', { url: '', viewport: mobile, wait: '.empty-state h3' });
await shoot('mobile-dark-zh-empty', { url: '', viewport: mobile, scheme: 'dark', lang: 'zh', wait: '.empty-state h3' });
await shoot('desktop-light-en-error', {
  url: '',
  wait: null,
  setup: async (p) => {
    await p.fill('#input', 'proxies:\n  - {name: broken, type: ss, server: [oops\n');
    await p.waitForSelector('#error:not([hidden])');
  },
});
await shoot('desktop-light-en-strict', {
  setup: async (p) => {
    await p.click('label[for="target-clash"]');
    await p.click('#stab-process');
    await p.click('.proc-sec[data-sec="output"] summary');
    await p.check('#opt-strict');
    await p.waitForSelector('#error:not([hidden])');
  },
  wait: '.summary',
});
await shoot('desktop-light-en-link', {
  url: '',
  wait: null,
  setup: async (p) => {
    await p.fill('#input', 'https://api.example.com/sub?target=clash&url=https%3A%2F%2Fprovider.example.com%2Fs&emoji=true&include=HK%7CJP&udp=true');
    await p.waitForSelector('#link-card:not([hidden]) button');
  },
});
await shoot('desktop-light-en-nodes', {
  setup: async (p) => {
    await p.click('label[for="target-quantumultx"]');
    await p.waitForTimeout(300);
    await p.click('#tab-nodes');
    await p.waitForSelector('#node-rows tr');
  },
});
await shoot('desktop-dark-en-report', {
  scheme: 'dark',
  setup: async (p) => {
    await p.click('label[for="target-surge"]');
    await p.waitForTimeout(300);
    await p.click('#tab-diagnostics');
    await p.waitForSelector('.rgroup');
  },
});
await shoot('desktop-light-zh-report', {
  lang: 'zh',
  setup: async (p) => {
    await p.click('label[for="target-clash"]');
    await p.waitForTimeout(300);
    await p.click('#tab-diagnostics');
    await p.waitForSelector('.rgroup');
  },
});
await shoot('desktop-light-en-changes', {
  setup: async (p) => {
    await p.click('#tab-compare');
    await processOps(p);
    await p.waitForSelector('.dl.add');
  },
});
await shoot('desktop-dark-en-changes-split', {
  scheme: 'dark',
  setup: async (p) => {
    await p.click('#tab-compare');
    await processOps(p);
    await p.click('#compare-bar [role="radio"] >> nth=1');
    await p.waitForSelector('.split .dl');
  },
});
await shoot('desktop-light-en-matrix', { setup: (p) => p.click('#tab-matrix') });
await shoot('desktop-dark-zh-matrix', { scheme: 'dark', lang: 'zh', setup: (p) => p.click('#tab-matrix') });
await shoot('desktop-light-en-share', { setup: share });
await shoot('desktop-dark-zh-share', { scheme: 'dark', lang: 'zh', setup: share });
await shoot('desktop-light-en-process', { setup: processOps });
await shoot('desktop-dark-zh-process', { scheme: 'dark', lang: 'zh', setup: processOps });
await shoot('desktop-light-en-palette', {
  setup: async (p) => {
    await p.keyboard.press('Control+k');
    await p.keyboard.type('su');
    await p.waitForSelector('.palette[open]');
  },
});
await shoot('desktop-dark-en-palette', {
  scheme: 'dark',
  setup: async (p) => {
    await p.click('#palette-btn');
    await p.waitForSelector('.palette[open]');
  },
});
await shoot('desktop-light-en-huge', {
  url: '',
  wait: null,
  setup: async (p) => {
    await p.evaluate((text) => {
      const ta = document.getElementById('input');
      ta.value = text;
      ta.dispatchEvent(new Event('input', { bubbles: true }));
    }, bigInput());
    await p.waitForSelector('.summary:not(.idle)', { timeout: 30000 });
    await p.waitForFunction(() => document.querySelector('.t-count')?.textContent !== '', null, { timeout: 30000 });
    await p.evaluate(() => (document.getElementById('code').scrollTop = 40000));
  },
});
await shoot('mobile-dark-en-report', {
  scheme: 'dark',
  viewport: mobile,
  setup: async (p) => {
    await p.click('label[for="target-surge"]');
    await p.click('#tab-diagnostics');
    await p.waitForSelector('.rgroup');
  },
});
await shoot('mobile-light-zh-matrix', { lang: 'zh', viewport: mobile, setup: (p) => p.click('#tab-matrix') });
await shoot('mobile-light-en-share', { viewport: mobile, setup: async (p) => { await share(p); await p.evaluate(() => document.querySelector('.al-result .qr').scrollIntoView({ block: 'center' })); } });
await shoot('mobile-light-en-process', { viewport: mobile, setup: async (p) => { await processOps(p); await p.evaluate(() => document.querySelector('.proc-sec[data-sec="names"]').scrollIntoView()); } });
await shoot('desktop-light-en-rules-custom', {
  setup: async (p) => {
    await p.click('#stab-process');
    await p.waitForSelector('.proc-sec');
    await p.click('.proc-sec[data-sec="filter"] summary');
    await p.click('.proc-sec[data-sec="rules"] summary');
    await p.check('.proc-sec[data-sec="rules"] input[value="custom"]');
    await p.click('.proc-sec[data-sec="rules"] .chip >> nth=4');
    await p.evaluate(() => document.querySelector('.proc-sec[data-sec="rules"]').scrollIntoView());
    await p.waitForTimeout(800);
  },
});
await shoot('desktop-dark-zh-nodes', { scheme: 'dark', lang: 'zh', setup: async (p) => { await p.click('#tab-nodes'); await p.waitForSelector('#node-rows tr'); } });
await shoot('desktop-dark-zh-changes', { scheme: 'dark', lang: 'zh', setup: async (p) => { await p.click('#tab-compare'); await processOps(p); await p.waitForSelector('.dl.add'); } });
await shoot('mobile-dark-zh-nodes', { scheme: 'dark', lang: 'zh', viewport: mobile, setup: async (p) => { await p.click('#tab-nodes'); await p.waitForSelector('#node-rows tr'); await p.evaluate(() => document.getElementById('tabs').scrollIntoView()); } });
await shoot('mobile-light-en-changes', { viewport: mobile, setup: async (p) => { await p.click('#tab-compare'); await processOps(p); await p.waitForSelector('.dl.add'); await p.evaluate(() => document.getElementById('tabs').scrollIntoView()); } });
await shoot('mobile-light-en-error', {
  url: '',
  wait: null,
  viewport: mobile,
  setup: async (p) => {
    await p.fill('#input', 'proxies:\n  - {name: broken, type: ss, server: [oops\n');
    await p.waitForSelector('#error:not([hidden])');
    await p.evaluate(() => document.getElementById('error').scrollIntoView({ block: 'center' }));
  },
});
await shoot('mobile-dark-en-palette', { scheme: 'dark', viewport: mobile, setup: async (p) => { await p.keyboard.press('Control+k'); await p.waitForSelector('.palette[open] [role=option]'); } });
await shoot('mobile-light-zh-huge', {
  url: '',
  wait: null,
  lang: 'zh',
  viewport: mobile,
  setup: async (p) => {
    await p.evaluate((text) => {
      const ta = document.getElementById('input');
      ta.value = text;
      ta.dispatchEvent(new Event('input', { bubbles: true }));
    }, bigInput());
    await p.waitForSelector('.summary:not(.idle)', { timeout: 30000 });
    await p.waitForFunction(() => !document.querySelector('.result.busy'), null, { timeout: 30000 });
    await p.evaluate(() => document.getElementById('summary').scrollIntoView());
  },
});
await shoot('tablet-light-en', { viewport: tablet });
await shoot('tablet-dark-zh', { viewport: tablet, scheme: 'dark', lang: 'zh' });

await browser.close();
server.kill();
console.log(JSON.stringify({ errors }, null, 2));
process.exit(errors.length ? 1 : 0);

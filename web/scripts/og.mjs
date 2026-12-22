// Renders public/og.png (1200×630 Open Graph / Twitter card).
// Usage (from web/): PLAYWRIGHT=/path/to/playwright/index.mjs node scripts/og.mjs
// Then quantise and optimise (visually lossless, ~20 KB):
//   magick public/og.png -dither None -colors 128 PNG8:public/og.png && optipng -o7 -strip all public/og.png
const { chromium } = await import(process.env.PLAYWRIGHT ?? 'playwright');

const UI = 'system-ui, "DejaVu Sans", "WenQuanYi Micro Hei", "Noto Sans CJK SC", sans-serif';
const DISPLAY = '"P052", "Palatino Linotype", Palatino, Georgia, serif';
// Every client a config is written for, in the order the app lists them.
const clients = ['mihomo', 'sing-box', 'Xray', 'Stash', 'Clash', 'Surge', 'Surfboard', 'Quantumult X', 'Loon', 'Shadowrocket', 'Egern', 'V2Ray'];

const html = `<!doctype html><meta charset="utf-8"><style>
  :root { --bg: #f3f1ec; --ink: #15140f; --ink-2: #3a3830; --line: #d9d4c8; --accent: #bf3f0b; }
  html, body { margin: 0; width: 1200px; height: 630px; background: var(--bg); overflow: hidden; }
  main { position: absolute; left: 96px; top: 0; right: 96px; }
  .brand { position: absolute; top: 122px; left: 4px; display: flex; align-items: center; gap: 22px; }
  .mark { width: 46px; height: 46px; flex: none; }
  .wordmark { margin: 0; font: 700 56px/1 ${UI}; color: var(--ink); letter-spacing: -0.02em; }
  .wordmark em { font: italic 400 61px/1 ${DISPLAY}; color: var(--accent); letter-spacing: -0.01em; margin-left: 2px; }
  h2 { position: absolute; top: 238px; margin: 0; font: 700 66px/1.15 ${DISPLAY}; color: var(--ink); letter-spacing: -0.01em; white-space: nowrap; }
  h2 em { color: var(--accent); }
  p { position: absolute; top: 334px; margin: 0; font: 400 30px/1.3 ${UI}; color: var(--ink-2); }
  ul { position: absolute; top: 411px; margin: 0; padding: 0; list-style: none; display: flex; flex-wrap: wrap; gap: 10px; width: 1000px; }
  li { font: 400 22px/1 ${UI}; color: var(--ink-2); padding: 9px 16px; border: 1px solid var(--line); border-radius: 21px; background: #fbfaf7; }
</style><main>
  <div class="brand">
    <svg class="mark" viewBox="6 6 20 20"><path fill="var(--ink)" d="M6 6h10.25v20H6z"/><path fill="var(--accent)" d="M16 6a10 10 0 0 1 0 20z"/></svg>
    <h1 class="wordmark">sub<em>morph</em></h1>
  </div>
  <h2>Paste. Pick a client. <em>Copy.</em></h2>
  <p>代理订阅转换 · Runs in your browser · Open source</p>
  <ul>${clients.map((c) => `<li>${c}</li>`).join('')}</ul>
</main>`;

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
await page.setContent(html);
await page.evaluate(() => document.fonts.ready);
await page.screenshot({ path: process.argv[2] ?? 'public/og.png' });
await browser.close();

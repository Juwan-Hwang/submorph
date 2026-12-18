// Regenerates the submorph mark: public/icons/*.svg and *.png.
// Usage (from web/): PLAYWRIGHT=/path/to/playwright/index.mjs node scripts/icons.mjs
// Then optimise the PNGs, e.g. `optipng -o7 -strip all public/icons/*.png`.
//
// The mark sits on a 32-unit grid: a square half (x 6–16, y 6–26) and a
// half-circle (r 10, centred on 16,16). Sizes up to 32 px keep that geometry
// pixel-snapped; 64 px and up move it 0.5 units right, so the round half
// does not read as lighter than the square one. The one-colour version
// leaves a 1-unit gap between the halves.
import { writeFileSync } from 'node:fs';

const { chromium } = await import(process.env.PLAYWRIGHT ?? 'playwright');

export const INK = '#1c1b18';
export const PAPER = '#f4f1ea';
export const ACCENT = '#e0571f';

// Without a gap the square tucks 0.25 units under the round half, so an
// off-pixel seam never lets the tile show through as a hairline.
const halves = (square, round, gap = 0) =>
  `<path fill="${square}" d="M6 6h${gap ? 10 - gap / 2 : 10.25}v20H6z"/><path fill="${round}" d="M${16 + gap / 2} 6a10 10 0 0 1 0 20z"/>`;
const shifted = (inner, dx) => (dx ? `<g transform="translate(${dx} 0)">${inner}</g>` : inner);

/** App icon: rounded ink tile. `dx` is the optical shift in grid units. */
export const tile = (dx = 0) =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7.2" fill="${INK}"/>${shifted(halves(PAPER, ACCENT), dx)}</svg>`;

/** Full-bleed ink square with the mark scaled by `k` about the centre (maskable / apple-touch). */
const bleed = (k, dx) =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" fill="${INK}"/><g transform="translate(16 16) scale(${k}) translate(-16 -16)">${shifted(halves(PAPER, ACCENT), dx)}</g></svg>`;

/** One-colour mark (Safari pinned tab and similar). */
export const mono = (fill = '#000') =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="6 6 20 20">${halves(fill, fill, 1)}</svg>`;

const dir = 'public/icons';
writeFileSync(`${dir}/favicon.svg`, tile(0) + '\n');
writeFileSync(`${dir}/mask-icon.svg`, mono() + '\n');

// [file, px, svg, opaque]
// Maskable: the mark at 0.82 of its regular size, so its far corners stay
// inside the 80% safe circle (corner radius ≈ 0.9 of the safe radius).
const pngs = [
  ['icon-32.png', 32, tile(0), false],
  ['icon-192.png', 192, tile(0.5), false],
  ['icon-512.png', 512, tile(0.5), false],
  ['apple-touch-icon.png', 180, bleed(1, 0.5), true],
  ['maskable-512.png', 512, bleed(0.82, 0.5), true],
];

const browser = await chromium.launch();
for (const [file, px, svg, opaque] of pngs) {
  const page = await browser.newPage({ viewport: { width: px, height: px }, deviceScaleFactor: 1 });
  const uri = 'data:image/svg+xml;base64,' + Buffer.from(svg).toString('base64');
  await page.setContent(
    `<style>html,body{margin:0;background:${opaque ? INK : 'transparent'}}img{display:block}</style><img src="${uri}" width="${px}" height="${px}">`,
  );
  await page.locator('img').evaluate((img) => img.decode());
  await page.screenshot({ path: `${dir}/${file}`, omitBackground: !opaque, clip: { x: 0, y: 0, width: px, height: px } });
  await page.close();
}
await browser.close();
console.log('wrote', pngs.map(([f]) => f).join(', '), 'favicon.svg, mask-icon.svg');

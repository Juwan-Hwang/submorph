import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { detectLang, loadLang, loadMore, t, type Key } from '../src/i18n';
import { en as enCore } from '../src/i18n/en';
import { enMore } from '../src/i18n/en-more';
import { zh as zhCore } from '../src/i18n/zh';
import { zhMore } from '../src/i18n/zh-more';

const en: Record<Key, string> = { ...enCore, ...enMore };
const zh: Record<Key, string> = { ...zhCore, ...zhMore };

const keys = Object.keys(en) as Key[];
const placeholders = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();

describe('i18n', () => {
  it('zh has exactly the en keys', () => {
    expect(Object.keys(zh).sort()).toEqual([...keys].sort());
  });
  it('no empty strings', () => {
    for (const k of keys) {
      expect(en[k].trim(), k).not.toBe('');
      expect(zh[k].trim(), k).not.toBe('');
    }
  });
  it('placeholders match between languages', () => {
    for (const k of keys) expect(placeholders(zh[k]), k).toEqual(placeholders(en[k]));
  });
  it('every key used in index.html and main.ts exists', () => {
    const html = readFileSync('index.html', 'utf8');
    const main = ['src/main.ts', 'src/ui/palette.ts', 'src/ui/tables.ts', 'src/ui/process.ts', 'src/ui/report.ts', 'src/ui/compare.ts', 'src/ui/share.ts', 'src/ui/autolink.ts'].map((f) => readFileSync(f, 'utf8')).join('\n');
    const used = [
      ...[...html.matchAll(/data-i18n(?:-label|-title)?="([^"]+)"/g)].map((m) => m[1]),
      ...[...main.matchAll(/\bt\('([a-z-]+\.[\w-]+)'/g)].map((m) => m[1]),
    ];
    expect(used.length).toBeGreaterThan(40);
    for (const k of used) expect(keys, k).toContain(k);
  });
  it('keeps the glossary: the site server is never "your server"', () => {
    for (const k of keys) {
      expect(zh[k], k).not.toMatch(/你的\s*(submorph\s*)?服务器|你自己的|服务器令牌|服务器引擎|模拟引擎/);
      expect(en[k], k).not.toMatch(/\byour (own )?(submorph )?server\b|server token|mock engine|server engine/i);
    }
  });
  it('uses full-width punctuation in Chinese prose', () => {
    for (const k of keys) {
      // A half-width comma, colon or semicolon right after a Chinese character reads as a typo.
      expect(zh[k], k).not.toMatch(/[\u4e00-\u9fff][,;:!?]/);
      expect(zh[k], k).not.toMatch(/[\u4e00-\u9fff]\((?!\w)/);
    }
  });
  it('keeps header texts short enough not to truncate', () => {
    for (const k of ['privacy.local', 'server.note', 'privacy.mock', 'privacy.mockFallback', 'autolink.open', 'app.tagline'] as Key[]) {
      expect([...zh[k]].length, k).toBeLessThanOrEqual(16);
      expect(en[k].length, k).toBeLessThanOrEqual(52);
    }
  });
  it('keeps the pre-paint Chinese labels in index.html equal to zh', () => {
    const html = readFileSync('index.html', 'utf8');
    const m = /var Z = (\{.*\});/.exec(html);
    expect(m).not.toBeNull();
    const pre = JSON.parse(m![1]) as Record<string, string>;
    expect(Object.keys(pre).length).toBeGreaterThan(20);
    for (const [k, v] of Object.entries(pre)) expect(v, k).toBe(zh[k as Key]);
  });
  it('interpolates and detects language', async () => {
    await loadLang('en');
    await loadLang('zh');
    await loadMore('en');
    expect(t('al.checking', {}, 'en')).toBe(enMore['al.checking']);
    expect(t('rail.kept', { kept: 3, total: 5 }, 'en')).toBe('3 of 5 nodes usable');
    expect(t('rail.kept', { kept: 3, total: 5 }, 'zh')).toBe('可用 3 / 5 个节点');
    expect(detectLang(['zh-CN', 'en'])).toBe('zh');
    expect(detectLang(['en-US', 'zh-CN'])).toBe('en');
    expect(detectLang(['fr-FR'])).toBe('en');
  });
});

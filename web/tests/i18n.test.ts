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
    const main = ['src/main.ts', 'src/ui/palette.ts', 'src/ui/tables.ts', 'src/ui/process.ts', 'src/ui/report.ts', 'src/ui/compare.ts', 'src/ui/share.ts'].map((f) => readFileSync(f, 'utf8')).join('\n');
    const used = [
      ...[...html.matchAll(/data-i18n(?:-label|-title)?="([^"]+)"/g)].map((m) => m[1]),
      ...[...main.matchAll(/\bt\('([a-z-]+\.[\w-]+)'/g)].map((m) => m[1]),
    ];
    expect(used.length).toBeGreaterThan(40);
    for (const k of used) expect(keys, k).toContain(k);
  });
  it('interpolates and detects language', async () => {
    await loadLang('en');
    await loadLang('zh');
    await loadMore('en');
    expect(t('share.checking', {}, 'en')).toBe(enMore['share.checking']);
    expect(t('rail.kept', { kept: 3, total: 5 }, 'en')).toBe('3 of 5 nodes kept');
    expect(t('rail.kept', { kept: 3, total: 5 }, 'zh')).toBe('保留 3 / 5 个节点');
    expect(detectLang(['zh-CN', 'en'])).toBe('zh');
    expect(detectLang(['en-US', 'zh-CN'])).toBe('en');
    expect(detectLang(['fr-FR'])).toBe('en');
  });
});

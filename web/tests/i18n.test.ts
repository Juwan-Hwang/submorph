import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { detectLang, en, t, zh, type Key } from '../src/i18n';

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
    const main = readFileSync('src/main.ts', 'utf8');
    const used = [
      ...[...html.matchAll(/data-i18n(?:-label|-title)?="([^"]+)"/g)].map((m) => m[1]),
      ...[...main.matchAll(/\bt\('([a-z-]+\.[\w-]+)'/g)].map((m) => m[1]),
    ];
    expect(used.length).toBeGreaterThan(40);
    for (const k of used) expect(keys, k).toContain(k);
  });
  it('interpolates and detects language', () => {
    expect(t('rail.kept', { kept: 3, total: 5 }, 'en')).toBe('3 of 5 nodes kept');
    expect(t('rail.kept', { kept: 3, total: 5 }, 'zh')).toBe('保留 3 / 5 个节点');
    expect(detectLang(['zh-CN', 'en'])).toBe('zh');
    expect(detectLang(['en-US', 'zh-CN'])).toBe('en');
    expect(detectLang(['fr-FR'])).toBe('en');
  });
});

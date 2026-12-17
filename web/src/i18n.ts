/**
 * zh / en strings. Each language is its own chunk and only the active one is
 * loaded. `zh` is typed against `en`, so a missing key fails tsc; tests also
 * check that no value is empty and placeholders match.
 */
import type { en } from './i18n/en';

export type Key = keyof typeof en;
export type Lang = 'en' | 'zh';

const DICTS: Partial<Record<Lang, Record<Key, string>>> = {};
const STORE = 'submorph.lang';

export function detectLang(navLangs: readonly string[] = typeof navigator !== 'undefined' ? navigator.languages : []): Lang {
  return navLangs.some((l) => l.toLowerCase().startsWith('zh')) && !navLangs[0]?.toLowerCase().startsWith('en') ? 'zh' : 'en';
}

let current: Lang = 'en';

/** Fetches a language's strings (once). */
export async function loadLang(l: Lang): Promise<void> {
  if (DICTS[l]) return;
  DICTS[l] = l === 'zh' ? (await import('./i18n/zh')).zh : (await import('./i18n/en')).en;
}

export function initLang(): Lang {
  let saved: string | null = null;
  try {
    saved = localStorage.getItem(STORE);
  } catch {
    /* storage may be blocked */
  }
  current = saved === 'zh' || saved === 'en' ? saved : detectLang();
  return current;
}

export function setLang(l: Lang): void {
  current = l;
  try {
    localStorage.setItem(STORE, l);
  } catch {
    /* ignore */
  }
}

export const getLang = (): Lang => current;

export function t(key: Key, params: Record<string, string | number> = {}, lang: Lang = current): string {
  const s = DICTS[lang]?.[key] ?? DICTS.en?.[key] ?? key;
  return s.replace(/\{(\w+)\}/g, (m, k: string) => (k in params ? String(params[k]) : m));
}

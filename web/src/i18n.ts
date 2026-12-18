/**
 * zh / en strings. Each language is its own chunk and only the active one is
 * loaded. `zh` is typed against `en`, so a missing key fails tsc; tests also
 * check that no value is empty and placeholders match.
 */
import type { en } from './i18n/en';
import type { enMore } from './i18n/en-more';

/** Strings the first screen needs. */
export type CoreKey = keyof typeof en;
/** Strings only the on-demand views need; they load with those views. */
export type MoreKey = keyof typeof enMore;
export type Key = CoreKey | MoreKey;
export type Lang = 'en' | 'zh';

const DICTS: Partial<Record<Lang, Record<Key, string>>> = {};
const STORE = 'submorph.lang';

export function detectLang(navLangs: readonly string[] = typeof navigator !== 'undefined' ? navigator.languages : []): Lang {
  return navLangs.some((l) => l.toLowerCase().startsWith('zh')) && !navLangs[0]?.toLowerCase().startsWith('en') ? 'zh' : 'en';
}

let current: Lang = 'en';

/** Fetches a language's strings (once). */
export async function loadLang(l: Lang): Promise<void> {
  if (DICTS[l]?.['app.skip']) return;
  const core = l === 'zh' ? (await import('./i18n/zh')).zh : (await import('./i18n/en')).en;
  DICTS[l] = { ...DICTS[l], ...core } as Record<Key, string>;
  if (MORE[l]) await MORE[l];
}

const MORE: Partial<Record<Lang, Promise<void>>> = {};
/** Loads the on-demand views' strings for a language (once). */
export function loadMore(l: Lang = current): Promise<void> {
  return (MORE[l] ??= (l === 'zh' ? import('./i18n/zh-more').then((m) => m.zhMore) : import('./i18n/en-more').then((m) => m.enMore)).then((d) => {
    DICTS[l] = { ...DICTS[l], ...d } as Record<Key, string>;
  }));
}
export const moreLoaded = (l: Lang = current): boolean => !!DICTS[l]?.['share.title'];
/** Whether a string is loaded in the current language. */
export const has = (key: Key): boolean => !!DICTS[current]?.[key];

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

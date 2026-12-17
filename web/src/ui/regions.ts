/**
 * Region detection from node names (flag emoji first, then keywords) and
 * flag emoji helpers. Pure; tested.
 */

export interface Region {
  code: string;
  /** Short English name used in generated group names. */
  name: string;
  zh: string;
  /** Lower-case keywords; matched as whole words for ASCII, as substrings for CJK. */
  words: string[];
}

/** Order also sets the "sort by region" order. */
export const REGIONS: Region[] = [
  { code: 'HK', name: 'Hong Kong', zh: '香港', words: ['hk', 'hong kong', 'hongkong', '香港', '港'] },
  { code: 'TW', name: 'Taiwan', zh: '台湾', words: ['tw', 'taiwan', '台湾', '臺灣', '台北', '新北', '彰化'] },
  { code: 'JP', name: 'Japan', zh: '日本', words: ['jp', 'japan', '日本', '东京', '東京', '大阪', '埼玉'] },
  { code: 'SG', name: 'Singapore', zh: '新加坡', words: ['sg', 'singapore', '新加坡', '狮城', '獅城'] },
  { code: 'KR', name: 'Korea', zh: '韩国', words: ['kr', 'korea', '韩国', '韓國', '首尔', '首爾'] },
  { code: 'US', name: 'United States', zh: '美国', words: ['us', 'usa', 'united states', 'america', '美国', '美國', '洛杉矶', '圣何塞', '西雅图', '芝加哥', '纽约', '硅谷'] },
  { code: 'GB', name: 'United Kingdom', zh: '英国', words: ['uk', 'gb', 'united kingdom', 'britain', 'england', 'london', '英国', '英國', '伦敦'] },
  { code: 'DE', name: 'Germany', zh: '德国', words: ['de', 'germany', 'frankfurt', '德国', '德國', '法兰克福'] },
  { code: 'FR', name: 'France', zh: '法国', words: ['fr', 'france', 'paris', '法国', '法國', '巴黎'] },
  { code: 'NL', name: 'Netherlands', zh: '荷兰', words: ['nl', 'netherlands', 'amsterdam', '荷兰', '荷蘭'] },
  { code: 'CA', name: 'Canada', zh: '加拿大', words: ['ca', 'canada', '加拿大', '多伦多'] },
  { code: 'AU', name: 'Australia', zh: '澳大利亚', words: ['au', 'australia', 'sydney', '澳大利亚', '澳洲', '悉尼'] },
  { code: 'RU', name: 'Russia', zh: '俄罗斯', words: ['ru', 'russia', 'moscow', '俄罗斯', '俄羅斯', '莫斯科'] },
  { code: 'IN', name: 'India', zh: '印度', words: ['in', 'india', 'mumbai', '印度', '孟买'] },
  { code: 'TR', name: 'Turkey', zh: '土耳其', words: ['tr', 'turkey', 'türkiye', 'istanbul', '土耳其'] },
  { code: 'AR', name: 'Argentina', zh: '阿根廷', words: ['ar', 'argentina', '阿根廷'] },
  { code: 'BR', name: 'Brazil', zh: '巴西', words: ['br', 'brazil', '巴西'] },
  { code: 'MY', name: 'Malaysia', zh: '马来西亚', words: ['my', 'malaysia', '马来西亚', '馬來西亞', '吉隆坡'] },
  { code: 'TH', name: 'Thailand', zh: '泰国', words: ['th', 'thailand', '泰国', '泰國', '曼谷'] },
  { code: 'VN', name: 'Vietnam', zh: '越南', words: ['vn', 'vietnam', '越南'] },
  { code: 'PH', name: 'Philippines', zh: '菲律宾', words: ['ph', 'philippines', '菲律宾', '菲律賓'] },
  { code: 'ID', name: 'Indonesia', zh: '印尼', words: ['indonesia', '印尼', '印度尼西亚'] },
  { code: 'MO', name: 'Macao', zh: '澳门', words: ['mo', 'macao', 'macau', '澳门', '澳門'] },
  { code: 'IT', name: 'Italy', zh: '意大利', words: ['it', 'italy', '意大利'] },
  { code: 'ES', name: 'Spain', zh: '西班牙', words: ['es', 'spain', '西班牙'] },
  { code: 'CH', name: 'Switzerland', zh: '瑞士', words: ['ch', 'switzerland', '瑞士'] },
  { code: 'SE', name: 'Sweden', zh: '瑞典', words: ['se', 'sweden', '瑞典'] },
  { code: 'AE', name: 'UAE', zh: '阿联酋', words: ['ae', 'uae', 'dubai', '阿联酋', '迪拜'] },
  { code: 'CN', name: 'China', zh: '中国', words: ['cn', 'china', '中国', '回国', '国内'] },
];

const BY_CODE = new Map(REGIONS.map((r) => [r.code, r]));
const RI_A = 0x1f1e6;

/** "HK" → "🇭🇰" */
export function flagOf(code: string): string {
  return [...code.toUpperCase()].map((c) => String.fromCodePoint(RI_A + c.charCodeAt(0) - 65)).join('');
}

/** The ISO code of the first flag emoji in `s`, if any. */
export function flagCode(s: string): string | null {
  const cps = [...s].map((c) => c.codePointAt(0)!);
  for (let i = 0; i + 1 < cps.length; i++) {
    const a = cps[i] - RI_A;
    const b = cps[i + 1] - RI_A;
    if (a >= 0 && a < 26 && b >= 0 && b < 26) return String.fromCharCode(65 + a, 65 + b);
  }
  return null;
}

/** Removes regional-indicator flags (and the space after them) and the 🏳/🏴 flags. */
export function stripFlags(s: string): string {
  return s
    .replace(/(?:[\u{1F1E6}-\u{1F1FF}]{2}|[\u{1F3F3}\u{1F3F4}]\u{FE0F}?(?:\u{200D}[^\s]+)?)\s*/gu, '')
    .trim();
}

const ascii = /^[a-z ]+$/;
const wordRe = new Map<string, RegExp>();
function matches(name: string, w: string): boolean {
  if (!ascii.test(w)) return name.includes(w);
  let re = wordRe.get(w);
  if (!re) wordRe.set(w, (re = new RegExp(`(?:^|[^a-z])${w.replace(/ /g, '[ _-]?')}(?:$|[^a-z])`)));
  return re.test(name);
}

/** Region of a node from its name, or null. Flag emoji win over keywords. */
export function regionOf(name: string): Region | null {
  const f = flagCode(name);
  if (f) return BY_CODE.get(f === 'UK' ? 'GB' : f) ?? { code: f, name: f, zh: f, words: [] };
  const n = name.toLowerCase();
  // Longer keywords first so "hong kong" beats a stray "hk"-less match, and CJK beats two-letter codes.
  let best: Region | null = null;
  let bestLen = 0;
  for (const r of REGIONS) {
    for (const w of r.words) if (w.length > bestLen && matches(n, w)) {
      best = r;
      bestLen = w.length;
    }
  }
  return best;
}

export const regionRank = (code: string | undefined): number => {
  const i = REGIONS.findIndex((r) => r.code === code);
  return i < 0 ? REGIONS.length : i;
};

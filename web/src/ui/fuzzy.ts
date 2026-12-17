/**
 * Subsequence fuzzy match for the command palette. Higher score is better;
 * null means no match. Word starts and consecutive runs score extra. Pure; tested.
 */
export function fuzzyScore(query: string, text: string): number | null {
  const q = query.trim().toLowerCase();
  if (!q) return 0;
  const s = text.toLowerCase();
  if (s.includes(q)) return 1000 - s.indexOf(q) * 2 - s.length * 0.01 + (s.startsWith(q) ? 200 : 0);
  let score = 0;
  let qi = 0;
  let run = 0;
  for (let i = 0; i < s.length && qi < q.length; i++) {
    if (s[i] !== q[qi]) {
      run = 0;
      continue;
    }
    const wordStart = i === 0 || /[\s\-_/.·]/.test(s[i - 1]);
    score += 10 + (wordStart ? 15 : 0) + run * 8;
    run++;
    qi++;
  }
  return qi === q.length ? score - s.length * 0.01 : null;
}

export function rank<T>(items: T[], query: string, text: (x: T) => string): T[] {
  if (!query.trim()) return items;
  return items
    .map((x, i) => ({ x, i, s: fuzzyScore(query, text(x)) }))
    .filter((r) => r.s !== null)
    .sort((a, b) => b.s! - a.s! || a.i - b.i)
    .map((r) => r.x);
}

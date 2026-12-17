/**
 * Line diff (Myers O(ND)) with common prefix/suffix trimming, a cost cap and
 * hunks with context. Pure; tested.
 */

export type Op = { t: 'eq' | 'del' | 'add'; a: number; b: number; text: string };

export interface DiffResult {
  ops: Op[];
  added: number;
  removed: number;
  /** True when the edit distance exceeded the cap and the middle was diffed as one replace block. */
  approximate: boolean;
}

/** Above this edit distance the middle section is reported as a single replace. */
export const MAX_EDITS = 4000;

function myers(a: string[], b: string[], maxD: number): Array<'eq' | 'del' | 'add'> | null {
  const n = a.length;
  const m = b.length;
  const max = n + m;
  const off = max + 1;
  const v = new Int32Array(2 * max + 3);
  const trace: Int32Array[] = [];
  for (let d = 0; d <= Math.min(max, maxD); d++) {
    trace.push(v.slice());
    for (let k = -d; k <= d; k += 2) {
      let x = k === -d || (k !== d && v[off + k - 1] < v[off + k + 1]) ? v[off + k + 1] : v[off + k - 1] + 1;
      let y = x - k;
      while (x < n && y < m && a[x] === b[y]) {
        x++;
        y++;
      }
      v[off + k] = x;
      if (x >= n && y >= m) {
        // backtrack
        const path: Array<'eq' | 'del' | 'add'> = [];
        let cx = n;
        let cy = m;
        for (let dd = d; dd > 0; dd--) {
          const pv = trace[dd];
          const kk = cx - cy;
          const prevK = kk === -dd || (kk !== dd && pv[off + kk - 1] < pv[off + kk + 1]) ? kk + 1 : kk - 1;
          const px = pv[off + prevK];
          const py = px - prevK;
          while (cx > px && cy > py) {
            path.push('eq');
            cx--;
            cy--;
          }
          path.push(cx === px ? 'add' : 'del');
          cx = px;
          cy = py;
        }
        while (cx > 0 && cy > 0) {
          path.push('eq');
          cx--;
          cy--;
        }
        return path.reverse();
      }
    }
  }
  return null;
}

export function splitLines(s: string): string[] {
  if (!s) return [];
  const lines = s.split('\n');
  if (lines[lines.length - 1] === '') lines.pop();
  return lines;
}

export function diffLines(before: string, after: string, maxEdits = MAX_EDITS): DiffResult {
  const a = splitLines(before);
  const b = splitLines(after);
  let pre = 0;
  while (pre < a.length && pre < b.length && a[pre] === b[pre]) pre++;
  let suf = 0;
  while (suf < a.length - pre && suf < b.length - pre && a[a.length - 1 - suf] === b[b.length - 1 - suf]) suf++;
  const am = a.slice(pre, a.length - suf);
  const bm = b.slice(pre, b.length - suf);
  const ops: Op[] = [];
  for (let i = 0; i < pre; i++) ops.push({ t: 'eq', a: i, b: i, text: a[i] });
  let path = myers(am, bm, maxEdits);
  const approximate = path === null;
  if (!path) path = [...am.map(() => 'del' as const), ...bm.map(() => 'add' as const)];
  let x = pre;
  let y = pre;
  let added = 0;
  let removed = 0;
  for (const p of path) {
    if (p === 'eq') ops.push({ t: 'eq', a: x++, b: y, text: b[y++] });
    else if (p === 'del') {
      ops.push({ t: 'del', a: x, b: y, text: a[x++] });
      removed++;
    } else {
      ops.push({ t: 'add', a: x, b: y, text: b[y++] });
      added++;
    }
  }
  for (let i = 0; i < suf; i++) ops.push({ t: 'eq', a: x++, b: y, text: b[y++] });
  return { ops, added, removed, approximate };
}

export interface Hunk {
  /** Index into ops of the first and one-past-last op shown. */
  start: number;
  end: number;
}

/** Changed regions with `context` unchanged lines around each; overlapping regions merge. */
export function hunks(ops: Op[], context = 3): Hunk[] {
  const out: Hunk[] = [];
  for (let i = 0; i < ops.length; i++) {
    if (ops[i].t === 'eq') continue;
    let j = i;
    while (j < ops.length && ops[j].t !== 'eq') j++;
    const start = Math.max(0, i - context);
    const end = Math.min(ops.length, j + context);
    const last = out[out.length - 1];
    if (last && start <= last.end) last.end = end;
    else out.push({ start, end });
    i = j - 1;
  }
  return out;
}

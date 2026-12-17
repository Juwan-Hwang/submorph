import { describe, expect, it } from 'vitest';
import { diffLines, hunks, splitLines } from '../src/ui/diff';
import { countLines, formatBytes, formatMs, looksLikeSubscriptionUrl, utf8Length } from '../src/ui/format';
import { fuzzyScore, rank } from '../src/ui/fuzzy';
import { groupDiagnostics, nodeStates, summarize } from '../src/ui/summary';
import { windowFor } from '../src/ui/virtual';
import { convertSync } from '../src/mock/engine';
import { SAMPLE_INPUT } from '../src/sample';
import type { Diagnostic, NodeInfo } from '../src/engine';

/** Apply a diff's ops to `a` and check it yields `b`. */
function replay(a: string, b: string) {
  const d = diffLines(a, b);
  const outB = d.ops.filter((o) => o.t !== 'del').map((o) => o.text);
  const outA = d.ops.filter((o) => o.t !== 'add').map((o) => o.text);
  expect(outA).toEqual(splitLines(a));
  expect(outB).toEqual(splitLines(b));
  return d;
}

describe('diffLines', () => {
  it('reports no changes for equal text', () => {
    const d = replay('a\nb\nc\n', 'a\nb\nc\n');
    expect(d.added + d.removed).toBe(0);
    expect(hunks(d.ops)).toEqual([]);
  });
  it('finds a minimal edit in the middle', () => {
    const d = replay('a\nb\nc\nd\ne', 'a\nb\nX\nd\ne');
    expect([d.added, d.removed]).toEqual([1, 1]);
  });
  it('handles pure insertions, deletions and empty sides', () => {
    expect(replay('', 'a\nb').added).toBe(2);
    expect(replay('a\nb', '').removed).toBe(2);
    const d = replay('a\nc', 'a\nb\nc');
    expect([d.added, d.removed]).toEqual([1, 0]);
  });
  it('is minimal on a classic example', () => {
    const d = replay('A\nB\nC\nA\nB\nB\nA', 'C\nB\nA\nB\nA\nC');
    expect(d.added + d.removed).toBe(5);
  });
  it('round-trips random edits', () => {
    let seed = 7;
    const rnd = () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff);
    for (let k = 0; k < 40; k++) {
      const a = Array.from({ length: 30 + Math.floor(rnd() * 30) }, () => String.fromCharCode(97 + Math.floor(rnd() * 6)));
      const b = a.filter(() => rnd() > 0.2).flatMap((x) => (rnd() > 0.85 ? [x, 'new'] : [x]));
      replay(a.join('\n'), b.join('\n'));
    }
  });
  it('falls back to one replace block above the edit cap', () => {
    const a = Array.from({ length: 50 }, (_, i) => `a${i}`).join('\n');
    const b = Array.from({ length: 50 }, (_, i) => `b${i}`).join('\n');
    const d = diffLines(a, b, 10);
    expect(d.approximate).toBe(true);
    expect([d.added, d.removed]).toEqual([50, 50]);
  });
  it('groups changes into hunks with context, merging close ones', () => {
    const a = Array.from({ length: 40 }, (_, i) => `l${i}`);
    const b = [...a];
    b[5] = 'x';
    b[8] = 'y';
    b[30] = 'z';
    const d = diffLines(a.join('\n'), b.join('\n'));
    const hs = hunks(d.ops, 2);
    expect(hs).toHaveLength(2);
    expect(d.ops.slice(hs[0].start, hs[0].end).filter((o) => o.t !== 'eq')).toHaveLength(4);
  });
});

describe('format', () => {
  it('formats bytes', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(5 * 1024 * 1024)).toBe('5.0 MB');
    expect(formatBytes(300 * 1024)).toBe('300 KB');
  });
  it('counts UTF-8 bytes like TextEncoder', () => {
    for (const s of ['abc', '中文', '🇭🇰 HK', 'é\n']) expect(utf8Length(s)).toBe(new TextEncoder().encode(s).length);
  });
  it('counts lines', () => {
    expect(countLines('')).toBe(0);
    expect(countLines('a')).toBe(1);
    expect(countLines('a\nb\n')).toBe(2);
    expect(countLines('a\n\nb')).toBe(3);
  });
  it('formats milliseconds', () => {
    expect(formatMs(3.14159)).toBe('3.1');
    expect(formatMs(42.6)).toBe('43');
  });
  it('recognises a pasted subscription URL but not a config', () => {
    expect(looksLikeSubscriptionUrl(' https://sub.example.com/api?token=x \n')).toBe(true);
    expect(looksLikeSubscriptionUrl('ss://abc@host:1#x')).toBe(false);
    expect(looksLikeSubscriptionUrl('https://a.example.com\nhttps://b.example.com')).toBe(false);
    expect(looksLikeSubscriptionUrl(SAMPLE_INPUT)).toBe(false);
  });
});

describe('fuzzy', () => {
  it('prefers prefixes and word starts', () => {
    expect(fuzzyScore('sur', 'Surge')! > fuzzyScore('sur', 'Surfboard')! - 1).toBe(true);
    expect(fuzzyScore('qx', 'Quantumult X')).not.toBeNull();
    expect(fuzzyScore('zz', 'Surge')).toBeNull();
    expect(rank(['Loon', 'Surge', 'sing-box'], 'sb', (x) => x)[0]).toBe('sing-box');
    expect(rank(['a', 'b'], '', (x) => x)).toEqual(['a', 'b']);
  });
});

describe('windowFor', () => {
  it('covers the viewport plus overscan and clamps at the ends', () => {
    expect(windowFor(0, 200, 20, 1000, 5)).toEqual({ start: 0, end: 15 });
    expect(windowFor(2000, 200, 20, 1000, 5)).toEqual({ start: 95, end: 115 });
    expect(windowFor(1e9, 200, 20, 1000, 5).end).toBe(1000);
    expect(windowFor(0, 200, 20, 0)).toEqual({ start: 0, end: 0 });
  });
});

describe('summary', () => {
  const nodes: NodeInfo[] = [
    { name: 'a', protocol: 'ss', keptByTarget: true },
    { name: 'b', protocol: 'vmess', keptByTarget: true },
    { name: 'c', protocol: 'ssr', keptByTarget: false },
  ];
  const diagnostics: Diagnostic[] = [
    { level: 'info', location: 'input', message: 'decoded base64' },
    { level: 'warning', node: 'b', message: 'h2 approximated' },
    { level: 'error', node: 'c', message: 'dropped: ssr unsupported' },
    { level: 'info', node: 'a', message: 'renamed' },
  ];
  it('buckets nodes into clean, approximated and dropped', () => {
    const s = summarize({ nodes, diagnostics });
    expect([s.total, s.clean, s.approx, s.dropped]).toEqual([3, 1, 1, 1]);
    expect(s.byLevel).toEqual({ error: 1, warning: 1, info: 2 });
    expect(nodeStates({ nodes, diagnostics }).get('b')).toBe('approx');
  });
  it('groups diagnostics by node, config notes first, worst first', () => {
    const g = groupDiagnostics({ nodes, diagnostics });
    expect(g.map((x) => x.node)).toEqual([null, 'c', 'b', 'a']);
    expect(g[1].state).toBe('dropped');
    expect(groupDiagnostics({ nodes, diagnostics }, new Set(['error'])).map((x) => x.node)).toEqual(['c']);
  });
  it('totals always add up on the demo for every target', () => {
    for (const target of ['mihomo', 'clash', 'quantumultx', 'surfboard']) {
      const r = convertSync({ input: SAMPLE_INPUT, target });
      const s = summarize(r);
      expect(s.clean + s.approx + s.dropped).toBe(s.total);
      expect(s.total - s.dropped).toBe(r.nodes.filter((n) => n.keptByTarget).length);
    }
  });
});

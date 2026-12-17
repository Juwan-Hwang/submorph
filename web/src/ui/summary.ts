/**
 * What a conversion did to the user's nodes, in three buckets the whole UI
 * shares: kept as-is, kept but approximated, dropped. Pure; tested.
 */
import type { ConvertResult, Diagnostic, Level } from '../engine';

export interface Summary {
  total: number;
  /** Kept with no warning against the node. */
  clean: number;
  /** Kept, but at least one warning says the output differs. */
  approx: number;
  dropped: number;
  byLevel: Record<Level, number>;
}

export type NodeState = 'clean' | 'approx' | 'dropped';

export function nodeStates(r: Pick<ConvertResult, 'nodes' | 'diagnostics'>): Map<string, NodeState> {
  const warned = new Set<string>();
  for (const d of r.diagnostics) if (d.level === 'warning' && d.node) warned.add(d.node);
  const m = new Map<string, NodeState>();
  for (const n of r.nodes) m.set(n.name, !n.keptByTarget ? 'dropped' : warned.has(n.name) ? 'approx' : 'clean');
  return m;
}

export function summarize(r: Pick<ConvertResult, 'nodes' | 'diagnostics'>): Summary {
  const s: Summary = { total: r.nodes.length, clean: 0, approx: 0, dropped: 0, byLevel: { error: 0, warning: 0, info: 0 } };
  for (const st of nodeStates(r).values()) s[st]++;
  // Duplicate names collapse in the map; count the remainder as clean/dropped by flag.
  const counted = s.clean + s.approx + s.dropped;
  if (counted < s.total) {
    const seen = new Set<string>();
    for (const n of r.nodes) {
      if (!seen.has(n.name)) {
        seen.add(n.name);
        continue;
      }
      if (n.keptByTarget) s.clean++;
      else s.dropped++;
    }
  }
  for (const d of r.diagnostics) s.byLevel[d.level]++;
  return s;
}

export interface DiagGroup {
  /** Node name, or null for config-level notes (groups, rules, input). */
  node: string | null;
  protocol?: string;
  state?: NodeState;
  items: Diagnostic[];
  /** Highest level in the group, for sorting and colouring. */
  level: Level;
}

const RANK: Record<Level, number> = { error: 0, warning: 1, info: 2 };

/**
 * Diagnostics grouped by the node they are about, worst first; config-level
 * notes come first in their own group. Order within a group is preserved.
 */
export function groupDiagnostics(r: Pick<ConvertResult, 'nodes' | 'diagnostics'>, levels?: ReadonlySet<Level>): DiagGroup[] {
  const states = nodeStates(r);
  const proto = new Map(r.nodes.map((n) => [n.name, n.protocol]));
  const groups = new Map<string | null, DiagGroup>();
  for (const d of r.diagnostics) {
    if (levels && !levels.has(d.level)) continue;
    const key = d.node ?? null;
    let g = groups.get(key);
    if (!g) {
      g = { node: key, protocol: key ? proto.get(key) : undefined, state: key ? states.get(key) : undefined, items: [], level: d.level };
      groups.set(key, g);
    }
    g.items.push(d);
    if (RANK[d.level] < RANK[g.level]) g.level = d.level;
  }
  const order = [...groups.values()];
  const idx = new Map(order.map((g, i) => [g, i]));
  return order.sort((a, b) => {
    if ((a.node === null) !== (b.node === null)) return a.node === null ? -1 : 1;
    return RANK[a.level] - RANK[b.level] || idx.get(a)! - idx.get(b)!;
  });
}

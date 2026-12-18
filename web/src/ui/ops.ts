/**
 * The node-processing settings and their defaults. Kept apart from the
 * pipeline itself so the first load stays small: the pipeline module is only
 * fetched once a setting is turned on. Pure; tested.
 */
export type Tri = 'keep' | 'on' | 'off';
export type RulePreset = 'keep' | 'minimal' | 'balanced' | 'full' | 'custom';

export interface Ops {
  /** Keep only nodes whose name matches (regex, case-insensitive; `|` separates alternatives). */
  include: string;
  /** Drop nodes whose name matches. */
  exclude: string;
  /** Protocol ids to drop (ss, vmess, hysteria2…). */
  excludeTypes: string[];
  /** Drop "info" pseudo-nodes (traffic left, expiry, website) and placeholder servers. */
  dropInfo: boolean;
  /** Drop nodes with the same type, server, port and credential as an earlier one. */
  dedupe: boolean;
  /** Rename rules, one per line: `pattern => replacement` (or subconverter's `pattern@replacement`). */
  rename: string;
  prefix: string;
  flag: 'keep' | 'add' | 'remove';
  /** Prefix names with the protocol, like subconverter's append_type: `[SS] name`. */
  appendType: boolean;
  sort: 'none' | 'name' | 'region';
  udp: Tri;
  tfo: Tri;
  /** Skip certificate verification. */
  scv: Tri;
  /** Add a url-test group of every node. */
  autoGroup: boolean;
  /** Add a url-test group per region. */
  regionGroups: boolean;
  rules: RulePreset;
  /** With rules = 'custom': the routing categories to write (ids from the pipeline's CATEGORIES). */
  ruleSets: string[];
  /** Clash-style rule lines placed before every other rule: `DOMAIN-SUFFIX,example.com,Proxy`. */
  customRules: string;
  /** Output nodes only: no groups, rules or DNS. */
  nodesOnly: boolean;
}

export const DEFAULT_OPS: Ops = {
  include: '',
  exclude: '',
  excludeTypes: [],
  dropInfo: false,
  dedupe: false,
  rename: '',
  prefix: '',
  flag: 'keep',
  appendType: false,
  sort: 'none',
  udp: 'keep',
  tfo: 'keep',
  scv: 'keep',
  autoGroup: false,
  regionGroups: false,
  rules: 'keep',
  ruleSets: [],
  customRules: '',
  nodesOnly: false,
};

/** Keys whose value differs from the default. */
export function activeOps(o: Ops): (keyof Ops)[] {
  return (Object.keys(DEFAULT_OPS) as (keyof Ops)[]).filter((k) => JSON.stringify(o[k]) !== JSON.stringify(DEFAULT_OPS[k]));
}

export function normaliseOps(raw: unknown): Ops {
  const o: Ops = { ...DEFAULT_OPS, excludeTypes: [], ruleSets: [] };
  if (!raw || typeof raw !== 'object') return o;
  const r = raw as Record<string, unknown>;
  for (const k of Object.keys(DEFAULT_OPS) as (keyof Ops)[]) {
    const v = r[k];
    const d = DEFAULT_OPS[k];
    if (Array.isArray(d)) {
      if (Array.isArray(v)) (o as unknown as Record<string, unknown>)[k] = v.filter((x) => typeof x === 'string');
    } else if (typeof v === typeof d) (o as unknown as Record<string, unknown>)[k] = v;
  }
  return o;
}


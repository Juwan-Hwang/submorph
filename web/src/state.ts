/** App state shared by main.ts and the lazily loaded views. */
import { resolveTarget, type ConvertResult, type Engine, type EngineError, type Level, type NodeInfo, type OptionSpec, type Options, type TargetId } from './engine';
import { DEFAULT_OPS, normaliseOps, type Ops } from './ui/ops';
import { store } from './ui/dom';
import type { ServerInfo } from './serverClient';
import type { MatrixResult } from './workerProtocol';

export type Tab = 'output' | 'nodes' | 'diagnostics' | 'compare' | 'matrix' | 'share';
export const TABS: Tab[] = ['output', 'nodes', 'diagnostics', 'compare', 'matrix', 'share'];
export type Theme = 'system' | 'light' | 'dark';
export type NodeFilter = 'all' | 'clean' | 'approx' | 'dropped';

function json<T>(k: string, fallback: T): T {
  try {
    const v = store.get(k);
    return v ? (JSON.parse(v) as T) : fallback;
  } catch {
    return fallback;
  }
}

export interface Removed {
  name: string;
  protocol: string;
  reason: string;
}

export interface State {
  input: string;
  /** Further sources merged after `input`. */
  extra: string[];
  target: TargetId;
  options: Options;
  optionSpecs: OptionSpec[];
  ops: Ops;
  fileName: string;
  engineKind: Engine['kind'] | null;
  engineVersion: string;
  result: ConvertResult | null;
  /** Target the result belongs to. */
  resultTarget: TargetId | null;
  /** Nodes removed on purpose by node processing (not counted as dropped). */
  removed: Removed[];
  /** Nodes node processing could not carry (lost for every client). */
  lost: number;
  error: EngineError | null;
  matrix: MatrixResult | null;
  busy: boolean;
  tab: Tab;
  stab: 'input' | 'process';
  nodeQuery: string;
  nodeFilter: NodeFilter;
  nodeProto: string;
  diagLevels: Set<Level>;
  diagQuery: string;
  /** Previous output per target, and pinned baselines. */
  baseline: Map<TargetId, string>;
  pinned: Map<TargetId, string>;
  diffView: 'unified' | 'split';
  /** Server the auto-update link uses: this site's own, or one the visitor hosts. */
  server: string;
  /** Subscription URL(s) for the auto-update link, one per line. */
  source: string;
  serverInfo: ServerInfo | null | undefined;
  /** This page's own server ('' on static hosting), once detected. */
  siteBase: string;
  siteInfo: ServerInfo | null;
  /** Access token for `server`, when it needs one. */
  token: string;
  /** Clients (ids from the server) to fetch subscriptions as; empty: the server's default. */
  clients: string[];
  rememberToken: boolean;
}

export const state: State = {
  input: '',
  extra: [],
  target: resolveTarget(store.get('target') ?? '')?.id ?? 'mihomo',
  options: json<Options>('options', {}),
  optionSpecs: [],
  ops: normaliseOps(json('ops', DEFAULT_OPS)),
  fileName: store.get('fileName') ?? '',
  engineKind: null,
  engineVersion: '',
  result: null,
  resultTarget: null,
  removed: [],
  lost: 0,
  error: null,
  matrix: null,
  busy: false,
  tab: 'output',
  stab: 'input',
  nodeQuery: '',
  nodeFilter: 'all',
  nodeProto: '',
  diagLevels: new Set<Level>(['error', 'warning', 'info']),
  diagQuery: '',
  baseline: new Map(),
  pinned: new Map(),
  diffView: (store.get('diffView') as 'split') === 'split' ? 'split' : 'unified',
  server: store.get('server') ?? '',
  source: '',
  serverInfo: undefined,
  siteBase: '',
  siteInfo: null,
  token: '',
  rememberToken: false,
  clients: json<string[]>('clients', []).filter((c) => typeof c === 'string').slice(0, 4),
};

/** Whether the selected server is this site's own. */
export const usingSite = () => !!state.siteBase && state.server.trim() === state.siteBase;

export function effectiveOptions(): Options {
  const o: Options = {};
  for (const s of state.optionSpecs) o[s.key] = state.options[s.key] ?? s.default;
  return o;
}

export type { NodeInfo };

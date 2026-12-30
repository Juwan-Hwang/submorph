/**
 * The engine contract between the web UI and a converter backend.
 *
 * The UI runs on the real engine, submorph compiled to WebAssembly
 * (src/wasm/). The MOCK engine (src/mock/) is only used when the wasm module
 * is missing from the build or fails to load; the UI then shows a badge.
 */

export type TargetId =
  | 'mihomo'
  | 'sing-box'
  | 'xray'
  | 'stash'
  | 'clash'
  | 'surge'
  | 'surfboard'
  | 'quantumultx'
  | 'loon'
  | 'shadowrocket'
  | 'egern'
  | 'v2ray'
  | 'uri';

export type Syntax = 'yaml' | 'json' | 'ini' | 'text';

export interface TargetInfo {
  id: TargetId;
  /** Display name. */
  name: string;
  /** No longer maintained upstream; the UI tags it and lists it late. */
  legacy?: boolean;
  /** Accepted aliases, matched case-insensitively (the CLI `-t` values). */
  aliases: string[];
  /** File extension of the output, without the dot. */
  fileExt: string;
  mime: string;
  syntax: Syntax;
}

/** Formats the engine can read; `unknown` only appears on failure. */
export type SourceFormat =
  | 'clash'
  | 'sing-box'
  | 'surge'
  | 'quantumultx'
  | 'loon'
  | 'uri'
  | 'base64'
  | 'unknown';

export type Level = 'info' | 'warning' | 'error';

/** Mirrors submorph::diag::Kind. */
export type DiagnosticKind =
  | 'repaired'
  | 'invalid'
  | 'unsupported'
  | 'approximated'
  | 'field-dropped'
  | 'renamed';

export interface Diagnostic {
  /** info: repaired, meaning unchanged · warning: output differs · error: item dropped. */
  level: Level;
  kind?: DiagnosticKind;
  /** Node name when the diagnostic is about one node. */
  node?: string;
  /** Where: `proxy "HK 01"`, `group "Auto"`, `rule #12`, `dns`, `input line 3`. */
  location?: string;
  field?: string;
  message: string;
}

export interface NodeInfo {
  name: string;
  /** Lower-case protocol id: ss, ssr, vmess, vless, trojan, hysteria, hysteria2, tuic, anytls, naive, wireguard, socks, http, snell… */
  protocol: string;
  server?: string;
  port?: number;
  /** Whether the node survives into this conversion's target. */
  keptByTarget: boolean;
}

export type OptionValue = boolean | string | number | Record<string, string>;
export type Options = Record<string, OptionValue>;

export interface ConvertRequest {
  input: string;
  /** Target id or any alias. */
  target: string;
  options?: Options;
}

export interface ConvertResult {
  output: string;
  fileExt: string;
  sourceFormat: SourceFormat;
  nodes: NodeInfo[];
  diagnostics: Diagnostic[];
  /** Wall time of the conversion itself, in milliseconds. */
  ms: number;
}

/** A generic option the engine exposes; the UI renders it without knowing it. */
export interface OptionSpec {
  key: string;
  type: 'bool' | 'string' | 'enum' | 'map';
  default: OptionValue;
  choices?: string[];
  /** Targets the option applies to; every target when absent. */
  targets?: TargetId[];
  label: { en: string; zh: string };
  help?: { en: string; zh: string };
}

export type EngineErrorCode = 'parse' | 'unknown-target' | 'too-large' | 'empty' | 'strict' | 'internal';

/** Thrown when a conversion produced nothing at all. */
export class EngineError extends Error {
  constructor(
    public readonly code: EngineErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'EngineError';
  }
}

export interface MatrixResult {
  targets: TargetId[];
  /** Kept node count per target, same order as `targets`. */
  totals: number[];
  /** One row per node; a cell is null when kept, else the drop reason. */
  rows: { name: string; protocol: string; cells: (string | null)[] }[];
}

export interface Engine {
  /** `mock` is fake data for UI development; `wasm` runs locally; `server` goes over HTTP. */
  readonly kind: 'mock' | 'wasm' | 'server';
  readonly version: string;
  /** Set on the mock engine when the wasm engine failed to load, with why. */
  readonly fallbackReason?: string;
  convert(req: ConvertRequest): Promise<ConvertResult>;
  /** Every target at once, parsing the input a single time (optional). */
  matrix?(req: Omit<ConvertRequest, 'target'>): Promise<MatrixResult>;
  targets(): TargetInfo[];
  options(): OptionSpec[];
}

/** The thirteen targets, in the order the UI shows them. Same ids and aliases as the CLI. */
export const TARGETS: readonly TargetInfo[] = [
  { id: 'mihomo', name: 'mihomo', aliases: ['clash-meta', 'meta', 'clashmeta'], fileExt: 'yaml', mime: 'text/yaml', syntax: 'yaml' },
  { id: 'sing-box', name: 'sing-box', aliases: ['singbox', 'sb'], fileExt: 'json', mime: 'application/json', syntax: 'json' },
  { id: 'xray', name: 'Xray', aliases: ['xray-core'], fileExt: 'json', mime: 'application/json', syntax: 'json' },
  { id: 'stash', name: 'Stash', aliases: [], fileExt: 'yaml', mime: 'text/yaml', syntax: 'yaml' },
  { id: 'clash', name: 'Clash', legacy: true, aliases: ['clash-premium', 'clashpremium'], fileExt: 'yaml', mime: 'text/yaml', syntax: 'yaml' },
  { id: 'surge', name: 'Surge', aliases: ['surge5', 'surge-mac'], fileExt: 'conf', mime: 'text/plain', syntax: 'ini' },
  { id: 'surfboard', name: 'Surfboard', aliases: [], fileExt: 'conf', mime: 'text/plain', syntax: 'ini' },
  { id: 'quantumultx', name: 'Quantumult X', aliases: ['quanx', 'qx'], fileExt: 'conf', mime: 'text/plain', syntax: 'ini' },
  { id: 'loon', name: 'Loon', aliases: [], fileExt: 'conf', mime: 'text/plain', syntax: 'ini' },
  { id: 'shadowrocket', name: 'Shadowrocket', aliases: ['sr'], fileExt: 'conf', mime: 'text/plain', syntax: 'ini' },
  { id: 'egern', name: 'Egern', aliases: [], fileExt: 'yaml', mime: 'text/yaml', syntax: 'yaml' },
  { id: 'v2ray', name: 'V2Ray', aliases: ['v2rayn', 'base64'], fileExt: 'txt', mime: 'text/plain', syntax: 'text' },
  { id: 'uri', name: 'URI', aliases: ['links'], fileExt: 'txt', mime: 'text/plain', syntax: 'text' },
];

/** The order the UI lists clients in: engine order, legacy clients last (just before the plain link lists). */
export const UI_TARGETS: readonly TargetInfo[] = [
  ...TARGETS.filter((t) => !t.legacy && t.id !== 'v2ray' && t.id !== 'uri'),
  ...TARGETS.filter((t) => t.legacy),
  ...TARGETS.filter((t) => t.id === 'v2ray' || t.id === 'uri'),
];

/** Resolve a target id or alias (case-insensitive, trimmed). */
export function resolveTarget(idOrAlias: string): TargetInfo | undefined {
  const k = idOrAlias.trim().toLowerCase();
  return TARGETS.find((t) => t.id === k || t.aliases.includes(k));
}

export function targetInfo(id: TargetId): TargetInfo {
  const t = resolveTarget(id);
  if (!t) throw new EngineError('unknown-target', id);
  return t;
}

/** Options submorph's ConvertOptions understands today (see src/lib.rs). */
export const DEFAULT_OPTION_SPECS: OptionSpec[] = [
  {
    key: 'add_defaults',
    type: 'bool',
    default: true,
    label: { en: 'Complete bare node lists', zh: '补全纯节点列表' },
    help: {
      en: 'Add a selector group, a final rule and a listening port when the input has none, so the output works on its own.',
      zh: '输入只有节点时，补上选择组、兜底规则和监听端口，使输出可直接使用。',
    },
  },
  {
    key: 'strict',
    type: 'bool',
    default: false,
    label: { en: 'Strict: fail if anything is dropped', zh: '严格模式：有内容被丢弃即失败' },
    help: { en: 'Same as the CLI --strict flag.', zh: '与命令行 --strict 相同。' },
  },
  {
    key: 'sing_box_version',
    type: 'enum',
    default: '1.12',
    choices: ['1.12', '1.13', '1.14'],
    targets: ['sing-box'],
    label: { en: 'sing-box version', zh: 'sing-box 版本' },
    help: {
      en: 'The sing-box release your client runs. Node types it does not have are left out, since one unknown type makes sing-box reject the whole config: NaiveProxy needs 1.13, Snell 1.14.',
      zh: '客户端所用的 sing-box 版本。它不支持的节点类型会被略去，因为 sing-box 遇到一个不认识的类型就会拒绝整份配置：NaiveProxy 需要 1.13，Snell 需要 1.14。',
    },
  },
  {
    key: 'mihomo_version',
    type: 'enum',
    default: '1.19.34',
    choices: ['1.19.34', '1.19.36'],
    targets: ['mihomo'],
    label: { en: 'mihomo version', zh: 'mihomo 版本' },
    help: {
      en: 'The mihomo release your client runs (1.19.34 also covers 1.19.35). Proxy and listener types it does not have are left out, since one unknown type makes mihomo reject the whole config: NaiveProxy and Sudoku v2 need 1.19.36.',
      zh: '客户端所用的 mihomo 版本（1.19.34 也适用于 1.19.35）。它不支持的代理和监听类型会被略去，因为 mihomo 遇到一个不认识的类型就会拒绝整份配置：NaiveProxy 和 Sudoku v2 需要 1.19.36。',
    },
  },
  {
    key: 'xray_version',
    type: 'enum',
    default: '26.11.9',
    choices: ['26.11.9', '26.12.22'],
    targets: ['xray'],
    label: { en: 'Xray version', zh: 'Xray 版本' },
    help: {
      en: 'The Xray-core release your client runs. From 26.12.22, REJECT is written as freedom with a blocking firewall rule instead of the deprecated blackhole outbound.',
      zh: '客户端所用的 Xray-core 版本。26.12.22 起，REJECT 写成带拦截 firewall 规则的 freedom，而不是已弃用的 blackhole 出站。',
    },
  },
  {
    key: 'providers',
    type: 'map',
    default: {},
    label: { en: 'Inline rule providers', zh: '内联规则集' },
    help: {
      en: 'Provider name → rule list contents, inlined into the output (sing-box cannot read Clash lists remotely).',
      zh: '规则集名称 → 规则内容，直接写入输出（sing-box 无法远程读取 Clash 规则列表）。',
    },
  },
];

/**
 * Pick the engine: the wasm engine when it loads, else the mock engine with
 * `fallbackReason` set so the UI can say why.
 */
export async function loadEngine(): Promise<Engine> {
  try {
    const { loadWasmEngine } = await import('./wasm/engine');
    return await loadWasmEngine();
  } catch (e) {
    const { MockEngine } = await import('./mock/engine');
    return new MockEngine(e instanceof Error ? e.message : String(e));
  }
}

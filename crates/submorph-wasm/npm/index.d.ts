/**
 * submorph: convert proxy subscriptions between clients, reporting
 * everything that cannot be carried over.
 *
 * The same engine as the `submorph` Rust crate and CLI, compiled to
 * WebAssembly. Output is byte-for-byte what the CLI writes.
 *
 * @packageDocumentation
 */

/** Ids of the built-in targets. Aliases (`clash-meta`, `sb`, `qx`...) are accepted too. */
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

/** The format the input was read as. */
export type SourceFormat = 'clash' | 'sing-box' | 'surge' | 'quantumultx' | 'loon' | 'uri' | 'base64';

/** sing-box release lines submorph writes for. */
export type SingBoxVersion = '1.12' | '1.13' | '1.14';

/** mihomo release lines submorph writes for (1.19.34 also covers 1.19.35). */
export type MihomoVersion = '1.19.34' | '1.19.36';

/** Xray-core release lines submorph writes for. */
export type XrayVersion = '26.11.9' | '26.12.22';

export interface ConvertOptions {
  /**
   * Add a selector group, a final rule and a listening port when the input
   * has none (a bare node list), so the output works on its own.
   * @defaultValue true
   */
  addDefaults?: boolean;
  /**
   * Fail with code `strict` when anything would be dropped.
   * @defaultValue false
   */
  strict?: boolean;
  /**
   * The sing-box release the `sing-box` target writes for. Accepts a full
   * version such as `1.14.10`; node types added after it are dropped with
   * a diagnostic.
   * @defaultValue '1.12'
   */
  singBoxVersion?: SingBoxVersion | (string & {});
  /**
   * The mihomo release the `mihomo` target writes for. Accepts a full
   * version such as `1.19.35`, which takes the line below it; proxy and
   * listener types added after it are dropped with a diagnostic.
   * @defaultValue '1.19.34'
   */
  mihomoVersion?: MihomoVersion | (string & {});
  /**
   * The Xray-core release the `xray` target writes for. Accepts any release
   * such as `v26.12.22`; settings a later release deprecated are written
   * the old way for older ones.
   * @defaultValue '26.11.9'
   */
  xrayVersion?: XrayVersion | (string & {});
  /**
   * Rule-provider contents by provider name (Clash rule lists in YAML
   * `payload:` or text form), written into the output.
   */
  ruleProviders?: Record<string, string>;
  /**
   * Proxy-provider contents by provider name (node lists in any input
   * format). Clients that cannot read providers get these nodes written
   * into their config. Nothing is downloaded: fetch the bodies yourself.
   */
  proxyProviders?: Record<string, string>;
}

/** `info`: repaired, meaning unchanged · `warning`: output differs · `error`: item dropped. */
export type Level = 'info' | 'warning' | 'error';

export type DiagnosticKind =
  | 'repaired'
  | 'invalid'
  | 'unsupported'
  | 'approximated'
  | 'field-dropped'
  | 'renamed';

/** One thing that was repaired, approximated or dropped. */
export interface Diagnostic {
  level: Level;
  kind: DiagnosticKind;
  /** Node name, when the diagnostic is about one node. */
  node?: string;
  /** Where: `proxy "HK 01"`, `group "Auto"`, `rule #12 (...)`, `dns`. */
  location?: string;
  /** The field concerned, when there is one. */
  field?: string;
  message: string;
}

/** A node read from the input. */
export interface NodeInfo {
  name: string;
  /** Lower-case protocol id: `ss`, `vmess`, `vless`, `trojan`, `hysteria2`, `tuic`, `socks`... */
  protocol: string;
  server?: string;
  port?: number;
  /** Whether the node made it into this conversion's output. */
  keptByTarget: boolean;
}

export interface ConvertResult {
  /** The rendered config. */
  output: string;
  /** File extension for the output, without the dot. */
  fileExt: string;
  sourceFormat: SourceFormat;
  nodes: NodeInfo[];
  diagnostics: Diagnostic[];
  /** Time the conversion took, in milliseconds. */
  ms: number;
}

export interface MatrixResult {
  targets: TargetId[];
  /** Nodes kept per target, in the order of `targets`. */
  totals: number[];
  /** One row per node; a cell is `null` when the node is kept, else why it is dropped. */
  rows: { name: string; protocol: string; cells: (string | null)[] }[];
}

export interface TargetInfo {
  id: TargetId;
  fileExt: string;
}

export type SubmorphErrorCode =
  | 'empty'
  | 'too-large'
  | 'parse'
  | 'unknown-target'
  | 'strict'
  | 'internal'
  | 'not-initialized';

/** Thrown when a call produced nothing at all. */
export declare class SubmorphError extends Error {
  readonly name: 'SubmorphError';
  readonly code: SubmorphErrorCode;
  constructor(code: SubmorphErrorCode, message: string);
}

// The instance type of a global class, or never where the project's `lib`
// and `types` do not declare it, so these types compile with or without the
// DOM library.
type GlobalInstance<K extends string> = typeof globalThis extends Record<K, abstract new (...args: any) => infer T>
  ? T
  : never;
type WasmModule = typeof globalThis extends { WebAssembly: { Module: abstract new (...args: any) => infer T } }
  ? T
  : never;

/** Where to load the WebAssembly module from (browsers and bundlers). */
export type InitInput =
  | string
  | GlobalInstance<'URL'>
  | GlobalInstance<'Request'>
  | GlobalInstance<'Response'>
  | ArrayBuffer
  | ArrayBufferView
  | WasmModule;

/**
 * Loads the WebAssembly module. In browsers and bundlers, await it once
 * before any other call; `source` defaults to `submorph.wasm` next to the
 * package's JavaScript. In Node.js, Bun, Deno and Cloudflare Workers the
 * module is loaded on import and this resolves at once.
 */
export declare function init(source?: InitInput | Promise<InitInput>): Promise<void>;

/**
 * Parses `input` (Clash/Mihomo YAML or JSON, sing-box JSON, Surge, Loon,
 * Quantumult X, share links or a Base64 subscription) and renders it for
 * `target`.
 *
 * @throws {@link SubmorphError} when nothing could be produced.
 */
export declare function convert(input: string, target: TargetId | (string & {}), options?: ConvertOptions): ConvertResult;

/** Which node survives into which target, for every target at once. Never strict. */
export declare function matrix(input: string, options?: Omit<ConvertOptions, 'strict'>): MatrixResult;

/** The built-in targets. */
export declare function targets(): TargetInfo[];

/** The submorph version this build was made from. */
export declare function version(): string;

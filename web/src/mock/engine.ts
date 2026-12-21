/**
 * MOCK ENGINE — fake conversions for UI development.
 *
 * The support matrix below is a plausible approximation of each client's
 * capabilities so the UI can show kept/dropped nodes and diagnostics. It is
 * NOT authoritative: the Rust engine (compiled to wasm) owns the real tables.
 */
import {
  DEFAULT_OPTION_SPECS,
  EngineError,
  TARGETS,
  resolveTarget,
  type ConvertRequest,
  type ConvertResult,
  type Diagnostic,
  type Engine,
  type NodeInfo,
  type OptionSpec,
  type TargetId,
  type TargetInfo,
} from '../engine';
import { scan, type RawNode } from './parse';
import { render } from './render';

/** Largest input the mock accepts, in characters. */
export const MAX_INPUT = 8 * 1024 * 1024;

interface Caps {
  protocols: ReadonlySet<string>;
  /** Transports the client cannot express; nodes using them are dropped. */
  noNetworks?: ReadonlySet<string>;
  /** Whether Shadowsocks 2022 ciphers are understood. */
  ss2022: boolean;
}

const set = (...xs: string[]) => new Set(xs);

const ALL = set('ss', 'ssr', 'vmess', 'vless', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'anytls', 'wireguard', 'socks', 'http', 'snell', 'ssh');

export const CAPS: Record<TargetId, Caps> = {
  mihomo: { protocols: ALL, ss2022: true },
  'sing-box': {
    protocols: set('ss', 'vmess', 'vless', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'anytls', 'naive', 'wireguard', 'socks', 'http', 'ssh'),
    ss2022: true,
  },
  xray: {
    protocols: set('ss', 'vmess', 'vless', 'trojan', 'hysteria2', 'wireguard', 'socks', 'http'),
    noNetworks: set('h2', 'quic'),
    ss2022: true,
  },
  stash: {
    protocols: set('ss', 'ssr', 'vmess', 'vless', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'wireguard', 'socks', 'http', 'snell'),
    ss2022: true,
  },
  clash: { protocols: set('ss', 'ssr', 'vmess', 'trojan', 'snell', 'socks', 'http'), ss2022: false },
  surge: {
    protocols: set('ss', 'vmess', 'trojan', 'hysteria2', 'tuic', 'anytls', 'wireguard', 'socks', 'http', 'snell', 'ssh'),
    noNetworks: set('grpc'),
    ss2022: true,
  },
  surfboard: { protocols: set('ss', 'vmess', 'trojan', 'wireguard', 'socks', 'http'), noNetworks: set('grpc', 'h2'), ss2022: false },
  quantumultx: { protocols: set('ss', 'ssr', 'vmess', 'vless', 'trojan', 'http', 'socks'), noNetworks: set('grpc', 'h2'), ss2022: true },
  loon: { protocols: set('ss', 'ssr', 'vmess', 'vless', 'trojan', 'hysteria2', 'wireguard', 'http', 'socks'), ss2022: true },
  shadowrocket: {
    protocols: set('ss', 'vmess', 'vless', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'anytls', 'wireguard', 'socks', 'http', 'snell'),
    ss2022: true,
  },
  egern: { protocols: set('ss', 'vmess', 'vless', 'trojan', 'hysteria2', 'tuic', 'anytls', 'wireguard', 'socks', 'http'), ss2022: true },
  v2ray: { protocols: set('ss', 'vmess', 'vless', 'trojan', 'hysteria2', 'tuic', 'anytls', 'naive', 'wireguard', 'socks', 'http'), ss2022: true },
  uri: { protocols: set('ss', 'ssr', 'vmess', 'vless', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'anytls', 'naive', 'wireguard', 'socks', 'http'), ss2022: true },
};

const PROTO_LABEL: Record<string, string> = {
  ss: 'Shadowsocks',
  ssr: 'ShadowsocksR',
  vmess: 'VMess',
  vless: 'VLESS',
  trojan: 'Trojan',
  hysteria: 'Hysteria v1',
  hysteria2: 'Hysteria2',
  tuic: 'TUIC',
  anytls: 'AnyTLS',
  naive: 'NaiveProxy',
  wireguard: 'WireGuard',
  socks: 'SOCKS5',
  http: 'HTTP',
  snell: 'Snell',
  ssh: 'SSH',
};

export const protoLabel = (p: string): string => PROTO_LABEL[p] ?? p;

export const isSs2022 = (cipher?: string): boolean => !!cipher && cipher.toLowerCase().startsWith('2022-');

/** Why `target` cannot carry `node`, or null when it can. */
export function dropReason(target: TargetInfo, node: RawNode): string | null {
  const caps = CAPS[target.id];
  if (!caps.protocols.has(node.protocol)) {
    if (target.id === 'shadowrocket' && (node.protocol === 'ssr' || node.protocol === 'ssh'))
      return `${target.name} .conf files have no ${protoLabel(node.protocol)} proxy line; import the node as a share link instead`;
    return `${target.name} has no ${protoLabel(node.protocol)} support; pick a client that does (see the Matrix tab)`;
  }
  if (node.protocol === 'ss' && isSs2022(node.cipher) && !caps.ss2022)
    return `${target.name} cannot use Shadowsocks 2022 cipher \`${node.cipher}\``;
  const net = node.network?.toLowerCase();
  if (net && caps.noNetworks?.has(net)) return `${target.name} has no ${net} transport for ${protoLabel(node.protocol)}`;
  return null;
}

const now = (): number => (typeof performance !== 'undefined' ? performance.now() : Date.now());

export class MockEngine implements Engine {
  readonly kind = 'mock' as const;
  readonly version = '0.0.0-mock';

  /** `fallbackReason`: why the wasm engine is not used, when it failed. */
  constructor(readonly fallbackReason?: string) {}

  targets(): TargetInfo[] {
    return [...TARGETS];
  }

  options(): OptionSpec[] {
    return DEFAULT_OPTION_SPECS;
  }

  async convert(req: ConvertRequest): Promise<ConvertResult> {
    return convertSync(req);
  }
}

/** Synchronous core, exported for tests and the worker. */
export function convertSync(req: ConvertRequest): ConvertResult {
  const t0 = now();
  const target = resolveTarget(req.target);
  if (!target) throw new EngineError('unknown-target', `unknown target \`${req.target}\``);
  if (!req.input.trim()) throw new EngineError('empty', 'input is empty');
  if (req.input.length > MAX_INPUT) throw new EngineError('too-large', `input exceeds ${MAX_INPUT / 1024 / 1024} MiB`);

  const s = scan(req.input);
  if (s.format === 'unknown') throw new EngineError('parse', 'could not recognise the input format');
  if (s.nodes.length === 0 && s.diagnostics.length === 0)
    throw new EngineError('parse', 'no proxies found in the input');

  const diagnostics: Diagnostic[] = [...s.diagnostics];
  if (s.base64Layers > 0)
    diagnostics.push({ level: 'info', kind: 'repaired', location: 'input', message: `decoded ${s.base64Layers} base64 layer(s)` });

  const seen = new Map<string, number>();
  const kept: RawNode[] = [];
  const nodes: NodeInfo[] = s.nodes.map((n) => {
    let name = n.name;
    const c = seen.get(name) ?? 0;
    seen.set(n.name, c + 1);
    if (c > 0) {
      name = `${n.name} ${c + 1}`;
      diagnostics.push({ level: 'info', kind: 'renamed', node: n.name, location: `proxy "${n.name}"`, message: `duplicate name renamed to "${name}"` });
    }
    const why = dropReason(target, n);
    if (why) {
      diagnostics.push({ level: 'error', kind: 'unsupported', node: name, location: `proxy "${name}"`, message: why });
    } else {
      kept.push({ ...n, name });
      if (n.protocol === 'hysteria2' && (target.id === 'surge' || target.id === 'loon'))
        diagnostics.push({
          level: 'warning',
          kind: 'field-dropped',
          node: name,
          location: `proxy "${name}"`,
          field: 'obfs',
          message: `${target.name} ignores Salamander obfuscation settings (if any); such a node only works when the server does not require obfs`,
        });
      if (n.network === 'h2' && target.id === 'stash')
        diagnostics.push({ level: 'warning', kind: 'approximated', node: name, location: `proxy "${name}"`, field: 'network', message: 'h2 transport written as http-opts' });
    }
    return { name, protocol: n.protocol, server: n.server, port: n.port, keptByTarget: !why };
  });

  const bare = s.format === 'uri' || s.format === 'base64';
  const addDefaults = req.options?.add_defaults !== false;
  if (bare && addDefaults && target.syntax !== 'text')
    diagnostics.push({ level: 'info', kind: 'repaired', location: 'group "Proxy"', message: 'input had only nodes; added a selector group and a final rule' });

  const dropped = nodes.length - kept.length;
  if (req.options?.strict && diagnostics.some((d) => d.level === 'error'))
    throw new EngineError('strict', `strict mode: ${dropped} node(s) dropped for ${target.name}`);
  if (kept.length === 0) diagnostics.push({ level: 'error', location: 'output', message: `no node survives conversion to ${target.name}` });

  const output = render(target, kept, { addDefaults: addDefaults && bare });
  return { output, fileExt: target.fileExt, sourceFormat: s.format, nodes, diagnostics, ms: Math.max(0.01, now() - t0) };
}

/**
 * MOCK ENGINE — format detection and a shallow node scan.
 * Good enough to drive the UI with the user's own input; NOT a real parser.
 * The Rust/wasm engine replaces all of this.
 */
import type { Diagnostic, SourceFormat } from '../engine';

export interface RawNode {
  name: string;
  protocol: string;
  server?: string;
  port?: number;
  /** Original share link, when the input had one. */
  uri?: string;
  /** Shadowsocks cipher, when visible (SS-2022 support differs per client). */
  cipher?: string;
  /** Transport: tcp, ws, grpc, h2, http, quic… when visible. */
  network?: string;
}

export interface Scan {
  format: SourceFormat;
  nodes: RawNode[];
  diagnostics: Diagnostic[];
  /** Base64 layers peeled before reaching the content. */
  base64Layers: number;
}

const SCHEMES: Record<string, string> = {
  ss: 'ss',
  ssr: 'ssr',
  vmess: 'vmess',
  vless: 'vless',
  trojan: 'trojan',
  hysteria: 'hysteria',
  hysteria2: 'hysteria2',
  hy2: 'hysteria2',
  tuic: 'tuic',
  anytls: 'anytls',
  'naive+https': 'naive',
  'naive+quic': 'naive',
  wireguard: 'wireguard',
  wg: 'wireguard',
  socks: 'socks',
  socks5: 'socks',
  http: 'http',
  https: 'http',
  snell: 'snell',
  ssh: 'ssh',
};

const URI_RE = /^([a-z0-9+]+):\/\//i;

export function b64decode(s: string): string | null {
  const clean = s.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (clean.length < 8 || !/^[A-Za-z0-9+/]+=*$/.test(clean)) return null;
  try {
    const bin = atob(clean + '='.repeat((4 - (clean.length % 4)) % 4));
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function hostPort(s: string): { server?: string; port?: number } {
  const m = /^\[?([^\]@/?#]+?)\]?:(\d{1,5})/.exec(s);
  return m ? { server: m[1], port: Number(m[2]) } : {};
}

export function parseUri(line: string): RawNode | null {
  const m = URI_RE.exec(line);
  if (!m) return null;
  const protocol = SCHEMES[m[1].toLowerCase()];
  if (!protocol) return null;
  const rest = line.slice(m[0].length);
  if (protocol === 'vmess') {
    const json = b64decode(rest.split('#')[0]);
    if (json) {
      try {
        const v = JSON.parse(json) as { ps?: string; add?: string; port?: string | number; net?: string };
        return { name: v.ps || v.add || 'vmess', protocol, server: v.add, port: Number(v.port) || undefined, uri: line, network: v.net };
      } catch {
        /* fall through to URL form */
      }
    }
  }
  const hash = rest.indexOf('#');
  const name = hash >= 0 ? safeDecode(rest.slice(hash + 1)) : '';
  let body = hash >= 0 ? rest.slice(0, hash) : rest;
  if (protocol === 'ss' && !body.includes('@')) {
    const dec = b64decode(body.split(/[/?]/)[0]);
    if (dec) body = dec;
  }
  const at = body.lastIndexOf('@');
  const hp = hostPort(at >= 0 ? body.slice(at + 1) : body);
  let cipher: string | undefined;
  if (protocol === 'ss' && at > 0) {
    const user = safeDecode(body.slice(0, at));
    cipher = (user.includes(':') ? user : (b64decode(user) ?? '')).split(':')[0] || undefined;
  }
  const network = /[?&]type=([a-z0-9]+)/i.exec(body)?.[1];
  return { name: name || hp.server || protocol, protocol, ...hp, uri: line, cipher, network };
}

function scanClashYaml(text: string): RawNode[] {
  const nodes: RawNode[] = [];
  const sec = /^proxies:\s*$/m.exec(text);
  if (!sec) return nodes;
  const body = text.slice(sec.index + sec[0].length);
  const end = /^\S/m.exec(body);
  const block = end ? body.slice(0, end.index) : body;
  // flow style: - {name: X, type: ss, server: a, port: 1}
  for (const m of block.matchAll(/^\s*-\s*\{(.*)\}\s*$/gm)) {
    const f = Object.fromEntries(
      m[1].split(/,\s*(?=[\w-]+\s*:)/).map((kv) => {
        const i = kv.indexOf(':');
        return [kv.slice(0, i).trim(), kv.slice(i + 1).trim().replace(/^["']|["']$/g, '')];
      }),
    );
    if (f.name && f.type)
      nodes.push({ name: f.name, protocol: f.type, server: f.server, port: Number(f.port) || undefined, cipher: f.cipher, network: f.network });
  }
  // block style
  for (const item of block.split(/^\s*-\s+(?=[\w-]+\s*:)/m).slice(1)) {
    if (item.trimStart().startsWith('{')) continue;
    const get = (k: string) => new RegExp(`^\\s*${k}\\s*:\\s*["']?([^"'\\n]*?)["']?\\s*$`, 'm').exec(item)?.[1];
    const name = get('name');
    const type = get('type');
    if (name && type)
      nodes.push({ name, protocol: type, server: get('server'), port: Number(get('port')) || undefined, cipher: get('cipher'), network: get('network') });
  }
  return nodes;
}

const GROUP_TYPES = new Set(['selector', 'urltest', 'direct', 'block', 'dns']);

function scanSingBox(text: string): RawNode[] | null {
  try {
    const cfg = JSON.parse(text) as { outbounds?: { type?: string; tag?: string; server?: string; server_port?: number }[]; endpoints?: { type?: string; tag?: string }[] };
    if (!Array.isArray(cfg.outbounds) && !Array.isArray(cfg.endpoints)) return null;
    const out = [...(cfg.outbounds ?? []), ...(cfg.endpoints ?? [])];
    return out
      .filter((o) => o.type && !GROUP_TYPES.has(o.type))
      .map((o) => ({
        name: o.tag ?? o.type!,
        protocol: o.type === 'shadowsocks' ? 'ss' : o.type!,
        server: (o as { server?: string }).server,
        port: (o as { server_port?: number }).server_port,
      }));
  } catch {
    return null;
  }
}

function scanClashJson(text: string): RawNode[] | null {
  try {
    const cfg = JSON.parse(text) as { proxies?: { name?: string; type?: string; server?: string; port?: number }[] };
    if (!Array.isArray(cfg.proxies)) return null;
    return cfg.proxies.filter((p) => p.name && p.type).map((p) => ({ name: p.name!, protocol: p.type!, server: p.server, port: p.port }));
  } catch {
    return null;
  }
}

const SURGE_TYPES: Record<string, string> = {
  ss: 'ss',
  shadowsocks: 'ss',
  shadowsocksr: 'ssr',
  vmess: 'vmess',
  vless: 'vless',
  trojan: 'trojan',
  hysteria2: 'hysteria2',
  tuic: 'tuic',
  'tuic-v5': 'tuic',
  wireguard: 'wireguard',
  socks5: 'socks',
  'socks5-tls': 'socks',
  http: 'http',
  https: 'http',
  snell: 'snell',
  anytls: 'anytls',
};

function section(text: string, name: string): string | null {
  const re = new RegExp(`^\\[${name}\\]\\s*$`, 'im');
  const m = re.exec(text);
  if (!m) return null;
  const rest = text.slice(m.index + m[0].length);
  const next = /^\[[^\]]+\]\s*$/m.exec(rest);
  return next ? rest.slice(0, next.index) : rest;
}

function scanIniProxies(body: string): RawNode[] {
  const nodes: RawNode[] = [];
  for (const raw of body.split('\n')) {
    const line = raw.trim();
    if (!line || /^[#;/]/.test(line)) continue;
    const eq = line.indexOf('=');
    if (eq < 0) continue;
    const name = line.slice(0, eq).trim();
    const [type, server, port] = line
      .slice(eq + 1)
      .split(',')
      .map((s) => s.trim());
    const protocol = SURGE_TYPES[type?.toLowerCase()];
    if (protocol) nodes.push({ name, protocol, server, port: Number(port) || undefined });
  }
  return nodes;
}

const QX_TYPES: Record<string, string> = {
  shadowsocks: 'ss',
  vmess: 'vmess',
  vless: 'vless',
  trojan: 'trojan',
  http: 'http',
  socks5: 'socks',
};

function scanQx(body: string): RawNode[] {
  const nodes: RawNode[] = [];
  for (const raw of body.split('\n')) {
    const m = /^\s*(shadowsocks|vmess|vless|trojan|http|socks5)\s*=\s*([^,]+),(.*)$/i.exec(raw);
    if (!m) continue;
    const hp = hostPort(m[2].trim());
    const tag = /tag\s*=\s*([^,]+)/.exec(m[3])?.[1].trim();
    nodes.push({ name: tag || hp.server || m[1], protocol: QX_TYPES[m[1].toLowerCase()], ...hp });
  }
  return nodes;
}

/** Detect the input format and list its nodes. */
export function scan(input: string, depth = 0): Scan {
  const text = input.replace(/^\uFEFF/, '').trim();
  const diagnostics: Diagnostic[] = [];
  if (!text) return { format: 'unknown', nodes: [], diagnostics, base64Layers: 0 };

  if (text.startsWith('{')) {
    const sb = scanSingBox(text);
    if (sb) return { format: 'sing-box', nodes: sb, diagnostics, base64Layers: 0 };
    const cj = scanClashJson(text);
    if (cj) return { format: 'clash', nodes: cj, diagnostics, base64Layers: 0 };
  }
  if (/^(proxies|proxy-groups|mixed-port|port|rules):/m.test(text)) {
    return { format: 'clash', nodes: scanClashYaml(text), diagnostics, base64Layers: 0 };
  }
  const qx = section(text, 'server_local');
  if (qx !== null || /^\s*(shadowsocks|vmess|trojan)\s*=.*tag\s*=/im.test(text)) {
    return { format: 'quantumultx', nodes: scanQx(qx ?? text), diagnostics, base64Layers: 0 };
  }
  const proxy = section(text, 'Proxy');
  if (proxy !== null) {
    const loon = /=\s*(Shadowsocks|ShadowsocksR|Trojan|Vmess|VLESS|Hysteria2)\s*,/.test(proxy);
    return { format: loon ? 'loon' : 'surge', nodes: scanIniProxies(proxy), diagnostics, base64Layers: 0 };
  }

  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.some((l) => URI_RE.test(l))) {
    const nodes: RawNode[] = [];
    lines.forEach((l, i) => {
      const n = parseUri(l);
      if (n) nodes.push(n);
      else
        diagnostics.push({
          level: 'error',
          kind: 'invalid',
          location: `input line ${i + 1}`,
          message: URI_RE.test(l) ? `unsupported link scheme \`${l.split(':')[0]}\`` : 'not a share link',
        });
    });
    return { format: 'uri', nodes, diagnostics, base64Layers: 0 };
  }

  if (depth < 3) {
    const dec = b64decode(text);
    if (dec) {
      const inner = scan(dec, depth + 1);
      return {
        ...inner,
        format: depth === 0 ? 'base64' : inner.format,
        base64Layers: inner.base64Layers + 1,
      };
    }
  }
  return { format: 'unknown', nodes: [], diagnostics, base64Layers: 0 };
}

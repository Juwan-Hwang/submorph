/**
 * Reads converter links people already have — subconverter `/sub?target=…`
 * links (sub-web, ACL4SSR-style pages, sub.dler.io and their forks) and
 * submorph's own `/sub` links — into this page's settings, so switching is
 * one paste. Also encodes the page's settings (never subscription content)
 * into a shareable `#setup=` hash. Pure; tested.
 */
import { resolveTarget, type TargetId } from '../engine';
import { DEFAULT_OPS, normaliseOps, type Ops } from './ops';

export interface ImportedLink {
  kind: 'subconverter' | 'submorph';
  target: TargetId | null;
  /** The subscription URLs it converts, in order. */
  sources: string[];
  ops: Partial<Ops>;
  options: Record<string, boolean | string>;
  fileName?: string;
  /** Parameters we read but cannot honour, for an honest note. */
  ignored: string[];
}

/** subconverter `target` values → ours. */
const SC_TARGET: Record<string, TargetId> = {
  clash: 'mihomo',
  clashr: 'clash',
  clashmeta: 'mihomo',
  meta: 'mihomo',
  singbox: 'sing-box',
  'sing-box': 'sing-box',
  surge: 'surge',
  surfboard: 'surfboard',
  quanx: 'quantumultx',
  quantumultx: 'quantumultx',
  loon: 'loon',
  v2ray: 'v2ray',
  mixed: 'uri',
  ss: 'uri',
  ssr: 'uri',
  trojan: 'uri',
  sssub: 'uri',
  stash: 'stash',
  shadowrocket: 'shadowrocket',
  egern: 'egern',
};

const truthy = (v: string | null) => v !== null && /^(1|true|yes|on)$/i.test(v);
const tri = (v: string | null): Ops['udp'] => (v === null ? 'keep' : truthy(v) ? 'on' : 'off');

/** subconverter's rename: `old@new` pairs joined by a backtick. */
function scRename(v: string): string {
  return v
    .split('`')
    .map((p) => p.trim())
    .filter(Boolean)
    .map((p) => {
      const i = p.lastIndexOf('@');
      return i < 0 ? `${p} => ` : `${p.slice(0, i)} => ${p.slice(i + 1)}`;
    })
    .join('\n');
}

/** The newest of `lines` at or below release `v` (`v1.19.35` → `1.19.34`); `v` itself when it is not a release or is older than all of them. */
export function releaseLine(v: string, lines: readonly string[]): string {
  const nums = (x: string) => x.trim().replace(/^v/i, '').split('-')[0].split('.').map(Number);
  const want = nums(v);
  if (want.some((n) => !Number.isInteger(n))) return v.trim();
  const le = (a: number[], b: number[]) => {
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) < (b[i] ?? 0);
    }
    return true;
  };
  return [...lines].reverse().find((l) => le(nums(l), want)) ?? v.trim();
}

/** subconverter include/exclude: `/regex/` or keywords joined by `|`, possibly wrapped. */
const scPattern = (v: string) => v.replace(/^\/(.*)\/[a-z]*$/s, '$1');

export function parseConverterLink(text: string): ImportedLink | null {
  let u: URL;
  try {
    u = new URL(text.trim());
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  const p = u.searchParams;
  const target = p.get('target');
  const rawUrl = p.getAll('url');
  if (!target || !rawUrl.length || !/\/sub\/?$/.test(u.pathname)) return null;
  const sources = rawUrl.flatMap((x) => x.split('|')).map((s) => s.trim()).filter(Boolean);
  // submorph links carry several `url` params or its own option names; subconverter joins URLs with `|`.
  const kind: ImportedLink['kind'] = p.has('add_defaults') || p.has('strict') || p.has('sing_box_version') || p.has('mihomo_version') || p.has('xray_version') || rawUrl.length > 1 ? 'submorph' : 'subconverter';
  const id: TargetId | null = (kind === 'subconverter' ? SC_TARGET[target.toLowerCase()] : undefined) ?? resolveTarget(target)?.id ?? null;
  const ops: Partial<Ops> = {};
  const options: Record<string, boolean | string> = {};
  const ignored: string[] = [];
  const known = new Set(['target', 'url', 'ver', 'token']);
  for (const [k, v] of p.entries()) {
    switch (k) {
      case 'include':
        ops.include = scPattern(v);
        break;
      case 'exclude':
        ops.exclude = scPattern(v);
        break;
      case 'emoji':
        ops.flag = truthy(v) ? 'add' : 'remove';
        break;
      case 'add_emoji':
        if (truthy(v)) ops.flag = 'add';
        break;
      case 'remove_emoji':
        if (truthy(v) && ops.flag !== 'add') ops.flag = 'remove';
        break;
      case 'sort':
        ops.sort = truthy(v) ? 'name' : 'none';
        break;
      case 'udp':
        ops.udp = tri(v);
        break;
      case 'tfo':
        ops.tfo = tri(v);
        break;
      case 'scv':
        ops.scv = tri(v);
        break;
      case 'append_type':
        ops.appendType = truthy(v);
        break;
      case 'list':
        ops.nodesOnly = truthy(v);
        break;
      case 'fdn':
        ops.dropInfo = truthy(v);
        break;
      case 'rename':
        ops.rename = scRename(v);
        break;
      case 'filename':
        break;
      case 'strict':
        options.strict = truthy(v);
        break;
      case 'add_defaults':
        options.add_defaults = truthy(v);
        break;
      case 'sing_box_version':
        // the release line, as the option offers it (1.14.10 → 1.14)
        options.sing_box_version = /^v?(\d+\.\d+)/i.exec(v.trim())?.[1] ?? v.trim();
        break;
      case 'mihomo_version':
        // the release line, as the option offers it (v1.19.35 → 1.19.34, v1.19.37 → 1.19.36)
        options.mihomo_version = releaseLine(v, ['1.19.34', '1.19.36']);
        break;
      case 'xray_version':
        options.xray_version = releaseLine(v, ['26.11.9', '26.12.22']);
        break;
      default:
        if (!known.has(k)) ignored.push(k);
    }
  }
  return { kind, target: id, sources, ops, options, fileName: p.get('filename') ?? undefined, ignored };
}

/* ---------- setup permalinks ---------- */
export interface Setup {
  target?: TargetId;
  ops?: Partial<Ops>;
  options?: Record<string, unknown>;
}

function b64url(s: string): string {
  let bin = '';
  for (const b of new TextEncoder().encode(s)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function unb64url(s: string): string {
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  return new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
}

/** Only non-default ops travel, so links stay short. */
export function encodeSetup(s: { target: TargetId; ops: Ops; options: Record<string, unknown> }): string {
  const ops: Partial<Ops> = {};
  for (const k of Object.keys(DEFAULT_OPS) as (keyof Ops)[]) if (JSON.stringify(s.ops[k]) !== JSON.stringify(DEFAULT_OPS[k])) (ops as Record<string, unknown>)[k] = s.ops[k];
  return `setup=${b64url(JSON.stringify({ v: 1, target: s.target, ops, options: s.options }))}`;
}

export function decodeSetup(hash: string): Setup | null {
  const m = /(?:^#?|&)setup=([\w-]+)/.exec(hash);
  if (!m) return null;
  try {
    const j = JSON.parse(unb64url(m[1])) as { target?: string; ops?: unknown; options?: Record<string, unknown> };
    const target = j.target ? resolveTarget(j.target)?.id : undefined;
    const ops = normaliseOps({ ...DEFAULT_OPS, ...(j.ops as object) });
    const options: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(j.options ?? {})) if (typeof v === 'boolean' || typeof v === 'string' || typeof v === 'number') options[k] = v;
    return { target, ops, options };
  } catch {
    return null;
  }
}

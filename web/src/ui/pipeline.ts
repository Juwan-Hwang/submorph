/**
 * Node processing: filter, rename, sort, set properties, add groups and rule
 * presets, merge several sources. Runs on the engine's own sing-box JSON (a
 * structured, lossless form for every protocol sing-box can hold): the UI
 * asks the engine for sing-box, edits the JSON here, and hands the result back
 * to the engine for the chosen target. Pure; tested.
 */
import type { Diagnostic } from '../engine';
import { flagCode, flagOf, regionOf, regionRank, stripFlags } from './regions';

import type { Ops, RulePreset } from './ops';

export type { Ops, Tri, RulePreset } from './ops';
export { DEFAULT_OPS, activeOps, normaliseOps } from './ops';

/* ---------- sing-box JSON shapes (only what we touch) ---------- */
export interface Outbound {
  type: string;
  tag: string;
  outbounds?: string[];
  default?: string;
  server?: string;
  server_port?: number;
  network?: string;
  tcp_fast_open?: boolean;
  tls?: { enabled?: boolean; insecure?: boolean; [k: string]: unknown };
  detour?: string;
  [k: string]: unknown;
}
export interface Rule {
  outbound?: string;
  action?: string;
  rule_set?: string[];
  [k: string]: unknown;
}
export interface SingBox {
  outbounds?: Outbound[];
  endpoints?: Outbound[];
  route?: { rules?: Rule[]; rule_set?: { tag: string; [k: string]: unknown }[]; final?: string; [k: string]: unknown };
  dns?: { servers?: { detour?: string; [k: string]: unknown }[]; [k: string]: unknown };
  [k: string]: unknown;
}

const GROUP_TYPES = new Set(['selector', 'urltest']);
const SPECIAL_TYPES = new Set(['selector', 'urltest', 'direct', 'block', 'dns']);
const TLS_ALWAYS = new Set(['hysteria', 'hysteria2', 'tuic']);

/** sing-box type → the UI's protocol id (the one NodeInfo uses). */
export function protoId(type: string): string {
  return type === 'shadowsocks' ? 'ss' : type === 'shadowsocksr' ? 'ssr' : type;
}

const LABEL: Record<string, string> = {
  ss: 'SS',
  ssr: 'SSR',
  vmess: 'VMess',
  vless: 'VLESS',
  trojan: 'Trojan',
  hysteria: 'Hysteria',
  hysteria2: 'Hy2',
  tuic: 'TUIC',
  anytls: 'AnyTLS',
  naive: 'Naive',
  wireguard: 'WG',
  socks: 'SOCKS',
  http: 'HTTP',
  ssh: 'SSH',
  shadowtls: 'ShadowTLS',
};

export const isNode = (o: Outbound) => !SPECIAL_TYPES.has(o.type);

/** Every node: outbounds that are not groups or built-ins, then endpoints (WireGuard). */
export function nodesOf(cfg: SingBox): Outbound[] {
  return [...(cfg.outbounds ?? []).filter(isNode), ...(cfg.endpoints ?? [])];
}

/* ---------- regex helpers ---------- */
export function safeRegex(src: string, notes?: Diagnostic[], what = 'pattern'): RegExp | null {
  const s = src.trim();
  if (!s) return null;
  try {
    return new RegExp(s, 'iu');
  } catch {
    notes?.push({ level: 'warning', kind: 'approximated', location: 'node processing', field: what, message: `"${s}" is not a valid regular expression; matched as plain text` });
    return new RegExp(s.replace(/[.*+?^${}()[\]\\]/g, '\\$&'), 'iu');
  }
}

export interface RenameRule {
  re: RegExp;
  to: string;
}

export function parseRenames(text: string, notes?: Diagnostic[]): RenameRule[] {
  const out: RenameRule[] = [];
  for (const raw of text.split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    let i = line.indexOf('=>');
    let len = 2;
    if (i < 0) {
      i = line.lastIndexOf('@');
      len = 1;
    }
    const from = i < 0 ? line : line.slice(0, i);
    const to = i < 0 ? '' : line.slice(i + len);
    const re = safeRegex(from.trim(), notes, 'rename');
    if (re) out.push({ re: new RegExp(re.source, 'giu'), to: to.trim() });
  }
  return out;
}

const INFO_RE = /(剩余|流量|到期|过期|有效期|官网|网址|套餐|重置|距离下次|客服|群组|频道|expire|traffic|remaining|days? left|website|reset|official|telegram group)/iu;

function credential(o: Outbound): string {
  return String(o.password ?? o.uuid ?? o.private_key ?? o.username ?? '');
}

/* ---------- groups & rules ---------- */
const AUTO = '♻️ Auto';
const TEST_URL = 'https://www.gstatic.com/generate_204';

const geosite = (n: string) => `https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-${n}.srs`;
const geoip = (n: string) => `https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-${n}.srs`;

interface Category {
  id: string;
  /** Group name written into the config; null routes straight to DIRECT / reject. */
  group: string | null;
  sites: string[];
  ips?: string[];
  /** Where it goes: a selectable group whose first member is proxy or direct, or a fixed action. */
  via: 'proxy' | 'direct' | 'reject';
  presets: Exclude<RulePreset, 'keep' | 'custom'>[];
}

export const CATEGORIES: Category[] = [
  { id: 'ads', group: null, sites: ['category-ads-all'], via: 'reject', presets: ['balanced', 'full'] },
  { id: 'private', group: null, sites: ['private'], ips: ['private'], via: 'direct', presets: ['minimal', 'balanced', 'full'] },
  { id: 'ai', group: '🤖 AI', sites: ['openai', 'anthropic', 'google-gemini'], via: 'proxy', presets: ['balanced', 'full'] },
  { id: 'youtube', group: '📹 YouTube', sites: ['youtube'], via: 'proxy', presets: ['balanced', 'full'] },
  { id: 'google', group: '🔍 Google', sites: ['google'], via: 'proxy', presets: ['balanced', 'full'] },
  { id: 'telegram', group: '📲 Telegram', sites: ['telegram'], ips: ['telegram'], via: 'proxy', presets: ['balanced', 'full'] },
  { id: 'github', group: '🐱 GitHub', sites: ['github'], via: 'proxy', presets: ['balanced', 'full'] },
  { id: 'streaming', group: '🎬 Streaming', sites: ['netflix', 'disney', 'primevideo', 'hbo', 'spotify'], via: 'proxy', presets: ['balanced', 'full'] },
  { id: 'social', group: '🌐 Social', sites: ['twitter', 'facebook', 'instagram', 'tiktok', 'reddit', 'discord'], via: 'proxy', presets: ['full'] },
  { id: 'games', group: '🎮 Games', sites: ['steam', 'epicgames', 'nintendo', 'playstation', 'xbox'], via: 'proxy', presets: ['full'] },
  { id: 'microsoft', group: 'Ⓜ️ Microsoft', sites: ['microsoft'], via: 'direct', presets: ['balanced', 'full'] },
  { id: 'apple', group: '🍏 Apple', sites: ['apple'], via: 'direct', presets: ['balanced', 'full'] },
  { id: 'bilibili', group: '📺 Bilibili', sites: ['bilibili'], via: 'direct', presets: ['full'] },
  { id: 'cn', group: null, sites: ['cn'], ips: ['cn'], via: 'direct', presets: ['minimal', 'balanced', 'full'] },
];

/* ---------- the transform ---------- */
export interface OpsResult {
  cfg: SingBox;
  notes: Diagnostic[];
  /** Nodes removed by filters, by name, with the reason. */
  removed: { name: string; protocol: string; reason: string }[];
}

const note = (notes: Diagnostic[], level: Diagnostic['level'], message: string, extra: Partial<Diagnostic> = {}) =>
  notes.push({ level, kind: level === 'error' ? 'unsupported' : 'approximated', location: 'node processing', message, ...extra });

/** The categories a rules setting writes: a preset's, or the ones picked one by one. */
export function categoriesFor(o: Pick<Ops, 'rules' | 'ruleSets'>): Category[] {
  if (o.rules === 'keep') return [];
  if (o.rules === 'custom') return CATEGORIES.filter((c) => o.ruleSets.includes(c.id));
  const preset = o.rules;
  return CATEGORIES.filter((c) => c.presets.includes(preset));
}

/** Rewrites every reference to a tag (groups, rules, final, DNS and node detours). */
function retag(cfg: SingBox, map: Map<string, string | null>) {
  if (!map.size) return;
  const fix = (t: string | undefined) => (t !== undefined && map.has(t) ? map.get(t) : t);
  for (const o of [...(cfg.outbounds ?? []), ...(cfg.endpoints ?? [])]) {
    if (o.outbounds) o.outbounds = o.outbounds.map(fix).filter((x): x is string => typeof x === 'string');
    if (o.default !== undefined) {
      const d = fix(o.default);
      if (d) o.default = d;
      else delete o.default;
    }
    if (o.detour !== undefined) {
      const d = fix(o.detour);
      if (d) o.detour = d;
      else delete o.detour;
    }
  }
  for (const r of cfg.route?.rules ?? []) if (r.outbound !== undefined) r.outbound = fix(r.outbound) ?? undefined;
  if (cfg.route) cfg.route.rules = (cfg.route.rules ?? []).filter((r) => r.outbound !== undefined || r.action !== undefined);
  if (cfg.route?.final !== undefined) cfg.route.final = fix(cfg.route.final) ?? undefined;
  for (const s of cfg.dns?.servers ?? []) if (s.detour !== undefined) s.detour = fix(s.detour) ?? undefined;
}

function ensureDirect(cfg: SingBox): string {
  const d = (cfg.outbounds ?? []).find((o) => o.type === 'direct');
  if (d) return d.tag;
  (cfg.outbounds ??= []).push({ type: 'direct', tag: 'DIRECT' });
  return 'DIRECT';
}

function uniqueTag(want: string, taken: Set<string>): string {
  let t = want;
  for (let i = 2; taken.has(t); i++) t = `${want} ${i}`;
  taken.add(t);
  return t;
}

/**
 * Tags for `wanted`, in order, as the converter names nodes: every free tag
 * is kept by its first use before any number is handed out, so a numbered
 * tag never takes one that appears later in the list (`[A, A, 'A 2']` gives
 * `[A, 'A 3', 'A 2']`).
 */
function assignTags(wanted: string[], taken: Set<string>): string[] {
  const kept = wanted.map((w) => (taken.has(w) ? undefined : (taken.add(w), w)));
  return wanted.map((w, i) => kept[i] ?? uniqueTag(w, taken));
}

/** The main selector: the route's final group if it is a selector, else the first selector; created when missing. */
function mainSelector(cfg: SingBox, nodes: string[]): Outbound {
  const outs = (cfg.outbounds ??= []);
  const fin = outs.find((o) => o.tag === cfg.route?.final && o.type === 'selector');
  const sel = fin ?? outs.find((o) => o.type === 'selector');
  if (sel) return sel;
  const taken = new Set(outs.map((o) => o.tag));
  const created: Outbound = { type: 'selector', tag: uniqueTag('Proxy', taken), outbounds: [...nodes] };
  outs.unshift(created);
  cfg.route ??= {};
  cfg.route.final ??= created.tag;
  return created;
}

export function applyOps(input: SingBox, o: Ops): OpsResult {
  const cfg = structuredClone(input) as SingBox;
  const notes: Diagnostic[] = [];
  const removed: OpsResult['removed'] = [];
  const drop = new Map<string, string | null>();
  const remove = (n: Outbound, reason: string) => {
    removed.push({ name: n.tag, protocol: protoId(n.type), reason });
    drop.set(n.tag, null);
  };

  // 1. filters
  const inc = safeRegex(o.include, notes, 'include');
  const exc = safeRegex(o.exclude, notes, 'exclude');
  const types = new Set(o.excludeTypes);
  const seen = new Set<string>();
  for (const n of nodesOf(cfg)) {
    const p = protoId(n.type);
    if (types.has(p)) remove(n, `protocol ${LABEL[p] ?? p} is excluded`);
    else if (inc && !inc.test(n.tag)) remove(n, `name does not match the include pattern`);
    else if (exc && exc.test(n.tag)) remove(n, `name matches the exclude pattern`);
    else if (o.dropInfo && (INFO_RE.test(n.tag) || !n.server || /^(127\.|0\.0\.0\.0$|localhost$)/.test(String(n.server)) || n.server_port === 0))
      remove(n, `looks like an information entry, not a server`);
    else if (o.dedupe) {
      const key = `${n.type}|${n.server}|${n.server_port}|${credential(n)}`;
      if (seen.has(key)) remove(n, `duplicate of an earlier node with the same server and credentials`);
      seen.add(key);
    }
  }
  if (drop.size) {
    cfg.outbounds = (cfg.outbounds ?? []).filter((x) => !drop.has(x.tag) || !isNode(x));
    if (cfg.endpoints) cfg.endpoints = cfg.endpoints.filter((x) => !drop.has(x.tag));
    retag(cfg, drop);
  }

  // 2. names
  const renames = parseRenames(o.rename, notes);
  const prefix = o.prefix;
  if (renames.length || prefix || o.flag !== 'keep' || o.appendType) {
    const taken = new Set((cfg.outbounds ?? []).filter((x) => !isNode(x)).map((x) => x.tag));
    const nodes = nodesOf(cfg);
    const wanted = nodes.map((n) => {
      let name = n.tag;
      for (const r of renames) name = name.replace(r.re, r.to);
      name = name.trim() || n.tag;
      if (o.flag === 'remove') name = stripFlags(name) || name;
      if (o.appendType) name = `[${LABEL[protoId(n.type)] ?? n.type}] ${name}`;
      if (prefix) name = prefix + name;
      if (o.flag === 'add') {
        const r = regionOf(n.tag);
        if (r && !flagCode(name)) name = `${flagOf(r.code)} ${name}`;
      }
      return name;
    });
    const map = new Map<string, string | null>();
    assignTags(wanted, taken).forEach((final, i) => {
      if (final !== nodes[i].tag) {
        map.set(nodes[i].tag, final);
        nodes[i].tag = final;
      }
    });
    retag(cfg, map);
  }

  // 3. properties
  for (const n of nodesOf(cfg)) {
    if (o.udp === 'on' && n.network === 'tcp') delete n.network;
    if (o.udp === 'off' && n.type !== 'wireguard' && !TLS_ALWAYS.has(n.type)) n.network = 'tcp';
    if (o.tfo !== 'keep') n.tcp_fast_open = o.tfo === 'on';
    if (o.scv !== 'keep' && (n.tls || TLS_ALWAYS.has(n.type))) n.tls = { enabled: true, ...n.tls, insecure: o.scv === 'on' };
  }

  // 4. order
  if (o.sort !== 'none') {
    const coll = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
    const key = (n: Outbound) => (o.sort === 'region' ? regionRank(regionOf(n.tag)?.code) : 0);
    const cmp = (a: Outbound, b: Outbound) => key(a) - key(b) || coll.compare(stripFlags(a.tag), stripFlags(b.tag));
    const sorted = nodesOf(cfg).sort(cmp);
    const rank = new Map(sorted.map((n, i) => [n.tag, i]));
    const nodeSet = new Set(rank.keys());
    let k = 0;
    const outs = cfg.outbounds ?? [];
    const nodeIdx = outs.map((x, i) => (isNode(x) ? i : -1)).filter((i) => i >= 0);
    const sortedOut = outs.filter(isNode).sort(cmp);
    for (const i of nodeIdx) outs[i] = sortedOut[k++];
    for (const g of outs) {
      if (!g.outbounds) continue;
      const members = g.outbounds.filter((m) => nodeSet.has(m)).sort((a, b) => rank.get(a)! - rank.get(b)!);
      let j = 0;
      g.outbounds = g.outbounds.map((m) => (nodeSet.has(m) ? members[j++] : m));
    }
  }

  // 5. nodes only
  if (o.nodesOnly) {
    cfg.outbounds = (cfg.outbounds ?? []).filter(isNode);
    for (const k of Object.keys(cfg)) if (k !== 'outbounds' && k !== 'endpoints') delete cfg[k];
    return finish(cfg, notes, removed);
  }

  // 6. groups
  const nodeTags = nodesOf(cfg).map((n) => n.tag);
  const taken = new Set([...(cfg.outbounds ?? []), ...(cfg.endpoints ?? [])].map((x) => x.tag));
  const extra: string[] = [];
  const added: Outbound[] = [];
  if (o.autoGroup && nodeTags.length) {
    const tag = uniqueTag(AUTO, taken);
    added.push({ type: 'urltest', tag, outbounds: [...nodeTags], url: TEST_URL, interval: '5m', tolerance: 50 });
    extra.push(tag);
  }
  if (o.regionGroups && nodeTags.length) {
    const by = new Map<string, string[]>();
    for (const t of nodeTags) {
      const r = regionOf(t);
      if (!r) continue;
      if (!by.has(r.code)) by.set(r.code, []);
      by.get(r.code)!.push(t);
    }
    for (const [code, members] of [...by.entries()].sort((a, b) => regionRank(a[0]) - regionRank(b[0]))) {
      const tag = uniqueTag(`${flagOf(code)} ${code}`, taken);
      added.push({ type: 'urltest', tag, outbounds: members, url: TEST_URL, interval: '5m', tolerance: 50 });
      extra.push(tag);
    }
    if (!by.size) note(notes, 'info', 'no region could be read from the node names, so no region groups were added');
  }
  const needsMain = extra.length > 0 || o.rules !== 'keep' || o.customRules.trim() !== '';
  const main = needsMain ? mainSelector(cfg, nodeTags) : null;
  if (main && extra.length) {
    main.outbounds = [...extra, ...(main.outbounds ?? []).filter((m) => !extra.includes(m))];
  }
  if (added.length) {
    const outs = cfg.outbounds!;
    const at = outs.indexOf(main!) + 1;
    outs.splice(at, 0, ...added);
  }

  // 7. rules
  if (main && (o.rules !== 'keep' || o.customRules.trim())) {
    cfg.route ??= {};
    const route = cfg.route;
    const rules: Rule[] = [];
    const direct = ensureDirect(cfg);
    rules.push(...customRules(o.customRules, cfg, main.tag, direct, notes));
    if (o.rules !== 'keep') {
      const sets = new Map((route.rule_set ?? []).map((s) => [s.tag, s]));
      const addSet = (tag: string, url: string) => sets.set(tag, { tag, type: 'remote', format: 'binary', url, download_detour: direct });
      const choices = [main.tag, direct, ...extra];
      const groups: Outbound[] = [];
      for (const c of categoriesFor(o)) {
        const setTags = [...c.sites.map((s) => `geosite-${s}`), ...(c.ips ?? []).map((s) => `geoip-${s}`)];
        c.sites.forEach((s) => addSet(`geosite-${s}`, geosite(s)));
        (c.ips ?? []).forEach((s) => addSet(`geoip-${s}`, geoip(s)));
        if (c.via === 'reject') {
          rules.push({ rule_set: setTags, action: 'reject' });
          continue;
        }
        let out = c.via === 'direct' ? direct : main.tag;
        if (c.group) {
          const tag = uniqueTag(c.group, taken);
          const first = c.via === 'direct' ? [direct, main.tag] : [main.tag, direct];
          groups.push({ type: 'selector', tag, outbounds: [...first, ...choices.filter((x) => !first.includes(x))] });
          out = tag;
        }
        rules.push({ rule_set: setTags, outbound: out });
      }
      route.rule_set = [...sets.values()];
      const outs = cfg.outbounds!;
      outs.splice(outs.indexOf(main) + 1 + added.length, 0, ...groups);
      route.final = main.tag;
      route.rules = rules;
    } else {
      route.rules = [...rules, ...(route.rules ?? [])];
    }
  }
  return finish(cfg, notes, removed);
}

function finish(cfg: SingBox, notes: Diagnostic[], removed: OpsResult['removed']): OpsResult {
  // Groups emptied by filters would be invalid in every client.
  for (const g of cfg.outbounds ?? []) {
    if (GROUP_TYPES.has(g.type) && g.outbounds && g.outbounds.length === 0) {
      g.outbounds = [ensureDirect(cfg)];
      note(notes, 'warning', `group "${g.tag}" lost all its members to the filters; it now holds DIRECT`, { location: `group "${g.tag}"` });
    }
  }
  return { cfg, notes, removed };
}

const RULE_KEY: Record<string, string> = {
  DOMAIN: 'domain',
  'DOMAIN-SUFFIX': 'domain_suffix',
  'DOMAIN-KEYWORD': 'domain_keyword',
  'DOMAIN-REGEX': 'domain_regex',
  'IP-CIDR': 'ip_cidr',
  'IP-CIDR6': 'ip_cidr',
  'SRC-IP-CIDR': 'source_ip_cidr',
  'PROCESS-NAME': 'process_name',
  'DST-PORT': 'port',
  'DEST-PORT': 'port',
};

/** Clash-style lines → sing-box rules. Unknown policies go to the main group, with a note. */
export function customRules(text: string, cfg: SingBox, mainTag: string, direct: string, notes: Diagnostic[]): Rule[] {
  const tags = new Set([...(cfg.outbounds ?? []), ...(cfg.endpoints ?? [])].map((x) => x.tag));
  const out: Rule[] = [];
  text.split('\n').forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) return;
    const [type, value, policy] = line.split(',').map((s) => s.trim());
    const T = (type ?? '').toUpperCase();
    const loc = `custom rule #${i + 1}`;
    if (!value) return note(notes, 'error', `"${line}" needs TYPE,VALUE,POLICY`, { location: loc });
    let rule: Rule;
    if (T === 'GEOSITE' || T === 'GEOIP') {
      const n = value.toLowerCase();
      const tag = `${T.toLowerCase()}-${n}`;
      cfg.route ??= {};
      const sets = (cfg.route.rule_set ??= []);
      if (!sets.some((s) => s.tag === tag)) sets.push({ tag, type: 'remote', format: 'binary', url: T === 'GEOSITE' ? geosite(n) : geoip(n), download_detour: direct });
      rule = { rule_set: [tag] };
    } else if (RULE_KEY[T]) {
      const key = RULE_KEY[T];
      rule = { [key]: key === 'port' ? [Number(value)] : [value] };
    } else return note(notes, 'error', `rule type ${type} is not supported in custom rules`, { location: loc });
    const P = (policy ?? '').trim();
    if (/^(REJECT|REJECT-DROP|BLOCK)$/i.test(P)) rule.action = 'reject';
    else if (/^DIRECT$/i.test(P)) rule.outbound = direct;
    else if (tags.has(P)) rule.outbound = P;
    else {
      if (P && !/^(PROXY)$/i.test(P)) note(notes, 'warning', `no group named "${P}"; sent to "${mainTag}"`, { location: loc });
      rule.outbound = mainTag;
    }
    out.push(rule);
  });
  return out;
}

/** JSON with object keys sorted, to compare two outbounds whatever their key order. */
function canonical(v: unknown): string {
  return JSON.stringify(v, (_, x: unknown) =>
    x && typeof x === 'object' && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : x,
  );
}

/** An outbound without its tag, its chain set to `detour`, for finding the same node under another name. */
const exact = (n: Outbound, detour: string | undefined) => canonical({ ...n, tag: '', detour });

const lower = (v: unknown) => String(v ?? '').toLowerCase();
const text = (v: unknown) => String(v ?? '');

/**
 * What makes two outbounds the same endpoint, as the converter decides it
 * (`variants::identity`): the type, the server (any case) and port, the
 * credentials, and the transport path or service name the server routes by;
 * `null` for a type without them, which is matched on every setting.
 */
function endpoint(n: Outbound): string | null {
  const peer = (n.peers as { public_key?: unknown }[] | undefined)?.[0]?.public_key ?? n.peer_public_key;
  const cred: Record<string, () => unknown[]> = {
    shadowsocks: () => [lower(n.method), text(n.password)],
    shadowsocksr: () => [lower(n.method), text(n.password)],
    vmess: () => [lower(n.uuid)],
    vless: () => [lower(n.uuid)],
    trojan: () => [text(n.password)],
    hysteria2: () => [text(n.password)],
    anytls: () => [text(n.password)],
    snell: () => [text(n.psk ?? n.password)],
    hysteria: () => [text(n.auth_str ?? n.auth)],
    tuic: () => [lower(n.uuid), text(n.password)],
    naive: () => [text(n.username), text(n.password)],
    socks: () => [text(n.username), text(n.password)],
    http: () => [text(n.username), text(n.password)],
    ssh: () => [text(n.user), text(n.password), text(n.private_key)],
    wireguard: () => [text(n.private_key), text(peer)],
  };
  const c = cred[n.type];
  if (!c) return null;
  const t = n.transport as { type?: string; path?: string; service_name?: string } | undefined;
  const route = t ? [t.type, t.type === 'grpc' ? text(t.service_name) : text(t.path) || '/'] : null;
  return JSON.stringify([n.type, lower(n.server), n.server_port ?? 0, ...c(), route]);
}

/** The format family each engine source format is filed under, as `SourceFormat::id` names it. */
export function formatFamily(f: string): string {
  return f === 'uri' || f === 'base64' ? 'links' : f;
}

const isMap = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const unset = (v: unknown) => v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length);
/** Settings, not identity or bookkeeping: the name, the chain and the variant keys are left alone. */
const SKIP = new Set(['tag', 'detour', 'x-origin', 'x-variants']);

interface Folded {
  filled: string[];
  conflicts: string[];
}

/** Fills what `a` leaves unset from `b`; a setting both set differently is a conflict, and `a` keeps its own. */
function fold(a: Record<string, unknown>, b: Record<string, unknown>, at = '', r: Folded = { filled: [], conflicts: [] }): Folded {
  for (const [k, v] of Object.entries(b)) {
    if (!at && SKIP.has(k)) continue;
    const path = at ? `${at}.${k}` : k;
    const mine = a[k];
    if (unset(v)) continue;
    if (unset(mine)) {
      a[k] = structuredClone(v);
      r.filled.push(path);
    } else if (isMap(mine) && isMap(v)) fold(mine, v, path, r);
    else if (!at && k === 'server' ? lower(mine) !== lower(v) : canonical(mine) !== canonical(v)) r.conflicts.push(path);
  }
  return r;
}

/** A JSON merge patch (RFC 7396) that turns `from` into `to`. */
function patchOf(from: Record<string, unknown>, to: Record<string, unknown>): Record<string, unknown> {
  const p: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(to)) {
    const old = from[k];
    if (canonical(old) === canonical(v)) continue;
    p[k] = isMap(old) && isMap(v) ? patchOf(old, v) : structuredClone(v);
  }
  for (const k of Object.keys(from)) if (!(k in to)) p[k] = null;
  return p;
}

/** The forms of one kept node: its own family, and other families' forms of it that differ. */
interface Forms {
  own: string;
  others: Map<string, Outbound>;
}

type Absorbed = { kind: 'same' } | { kind: 'filled'; filled: string[] } | { kind: 'variant'; differs: string[]; filled: string[] } | { kind: 'conflict'; differs: string[] };

/** Adds `form`, read from a source of family `from`, to `node` (the same endpoint): as `variants::absorb`. */
function absorb(node: Outbound, forms: Forms, form: Outbound, from: string): Absorbed {
  const filled = (f: string[]): Absorbed => (f.length ? { kind: 'filled', filled: f } : { kind: 'same' });
  // the same host, however it is spelled
  form = { ...form, server: node.server };
  const theirs = forms.others.get(from);
  let result: Absorbed;
  if (forms.own === from || theirs) {
    const r = fold(theirs ?? node, form);
    const mine = theirs ? fold(node, form) : r;
    for (const o of forms.others.values()) if (o !== theirs) fold(o, form);
    result = r.conflicts.length ? { kind: 'conflict', differs: r.conflicts } : filled(mine.filled);
  } else {
    const r = fold(node, form);
    for (const o of forms.others.values()) fold(o, form);
    if (r.conflicts.length) {
      const v = structuredClone(form);
      fold(v, node);
      forms.others.set(from, v);
      result = { kind: 'variant', differs: r.conflicts, filled: r.filled };
    } else result = filled(r.filled);
  }
  // a form that folding made equal to the node's own adds nothing
  for (const [f, o] of forms.others) if (!fold(structuredClone(node), o).conflicts.length) forms.others.delete(f);
  return result;
}

/** Writes a node's other forms as the converter reads them back: `x-origin` and `x-variants` (merge patches). */
function writeForms(node: Outbound, forms: Forms) {
  if (!forms.others.size) return;
  const base = { ...node };
  const variants: Record<string, unknown> = {};
  for (const [f, o] of forms.others) {
    const patch = patchOf(base, { ...o, tag: node.tag, detour: node.detour });
    if (Object.keys(patch).length) variants[f] = patch;
  }
  if (!Object.keys(variants).length) return;
  if (forms.own !== 'sing-box') node['x-origin'] = forms.own;
  node['x-variants'] = variants;
}

/**
 * Merges several configs: the first is the base (its groups, rules and DNS
 * stay); later ones add their nodes. `formats` are the sources' formats
 * (`ConvertResult.sourceFormat`), by position. A node the config already has
 * (the same endpoint, see `endpoint`, chained through the same node) is added
 * once: settings it leaves unset are filled in, and a source of another
 * format family that sets some differently keeps its form as a variant,
 * which the converter writes for targets of that format. A clashing name
 * gets a number that is free in the config and not a name a later node of
 * its own source keeps, and the source's chains (`detour`) follow it. Added
 * nodes join every base group that already listed every base node.
 */
export function mergeConfigs(cfgs: SingBox[], formats: string[] = []): { cfg: SingBox; notes: Diagnostic[] } {
  const notes: Diagnostic[] = [];
  const base = structuredClone(cfgs[0] ?? {}) as SingBox;
  const familyOf = (i: number) => formatFamily(formats[i] ?? 'sing-box');
  const baseNodes = new Set(nodesOf(base).map((n) => n.tag));
  const allGroups = (base.outbounds ?? []).filter((g) => GROUP_TYPES.has(g.type) && baseNodes.size > 0 && [...baseNodes].every((n) => g.outbounds?.includes(n)));
  const taken = new Set([...(base.outbounds ?? []), ...(base.endpoints ?? [])].map((x) => x.tag));
  // the nodes in the config, by endpoint and chain (or every setting), and the forms of each
  const known = new Map<string, Outbound>();
  const forms = new Map<Outbound, Forms>();
  const keyOf = (n: Outbound, detour: string | undefined) => {
    const e = endpoint(n);
    return e === null ? `=${exact(n, detour)}` : `${e}|${detour ?? ''}`;
  };
  const remember = (n: Outbound, family: string) => {
    forms.set(n, { own: family, others: new Map() });
    if (!known.has(keyOf(n, n.detour))) known.set(keyOf(n, n.detour), n);
  };
  for (const n of nodesOf(base)) remember(n, familyOf(0));
  const added: string[] = [];
  cfgs.slice(1).forEach((src, k) => {
    const label = `source #${k + 2}`;
    const family = familyOf(k + 1);
    const groups = (src.outbounds ?? []).filter((g) => GROUP_TYPES.has(g.type)).length;
    const rules = src.route?.rules?.length ?? 0;
    if (groups || rules)
      note(notes, 'warning', `only nodes are merged from later sources: ${groups} group(s) and ${rules} rule(s) of this source were not used; put the subscription whose groups and rules you want first`, { location: label });
    const nodes = nodesOf(src);
    const index = new Map(nodes.map((n, i) => [n.tag, i]));
    const srcGroups = new Set((src.outbounds ?? []).filter((g) => GROUP_TYPES.has(g.type)).map((g) => g.tag));
    // what a chain inside the source points at once its target is settled;
    // a chain through one of its groups, which are not merged, is removed
    const chain = (n: Outbound, final: (i: number) => string | null): string | null | undefined => {
      if (n.detour === undefined || srcGroups.has(n.detour)) return undefined;
      const j = index.get(n.detour);
      return j === undefined ? n.detour : final(j);
    };
    // the node the config already has for each one; a node chained through a new node is new
    const same: (Outbound | null | undefined)[] = [];
    const sameAs = (i: number): Outbound | null => {
      if (same[i] !== undefined) return same[i];
      same[i] = null; // a chain that loops back is new
      const d = chain(nodes[i], (j) => sameAs(j)?.tag ?? null);
      return (same[i] = d === null ? null : (known.get(keyOf(nodes[i], d)) ?? null));
    };
    nodes.forEach((_, i) => sameAs(i));
    const named = assignTags(
      nodes.filter((_, i) => same[i] === null).map((n) => n.tag),
      taken,
    ).values();
    const final = nodes.map((_, i) => (same[i] === null ? named.next().value : undefined));
    nodes.forEach((n, i) => {
      const kept = same[i];
      const at = { node: n.tag, location: `proxy "${n.tag}" (${label})` };
      if (kept) {
        const r = absorb(kept, forms.get(kept)!, { ...n, detour: kept.detour }, family);
        const prefix = `the same node as "${kept.tag}"`;
        const took = (f: string[]) => (f.length ? `; it filled in ${f.join(', ')}, which "${kept.tag}" left unset` : '');
        if (r.kind === 'same') note(notes, 'info', `${prefix}; not added again`, { kind: 'repaired', ...at });
        else if (r.kind === 'filled') note(notes, 'info', `${prefix}; not added again${took(r.filled)}`, { kind: 'repaired', ...at });
        else if (r.kind === 'variant')
          note(notes, 'info', `${prefix} (same server, port and credentials), written differently by this ${family} source (${r.differs.join(', ')}); not added again but kept as its ${family} variant, which targets that read ${family} use${took(r.filled)}`, {
            kind: 'repaired',
            ...at,
          });
        else note(notes, 'warning', `${prefix} (same server, port and credentials), but with a different ${r.differs.join(', ')}; "${kept.tag}" already has a ${family} form, which was kept`, { kind: 'field-dropped', ...at });
      } else if (final[i] !== n.tag) note(notes, 'info', `name already taken; renamed to "${final[i]}"`, { kind: 'renamed', node: final[i], location: at.location });
    });
    const nameOf = (j: number) => final[j] ?? same[j]!.tag;
    const fresh: Outbound[] = [];
    nodes.forEach((n, i) => {
      const tag = final[i];
      if (tag === undefined) return;
      const c = structuredClone(n);
      c.tag = tag;
      const d = chain(n, nameOf);
      if (d && (index.has(n.detour!) || taken.has(d))) c.detour = d;
      else if (n.detour !== undefined) {
        delete c.detour;
        const why = srcGroups.has(n.detour) ? 'is a group of this source, and groups of later sources are not merged' : 'does not exist';
        note(notes, 'warning', `chain target "${n.detour}" ${why}; the node connects directly`, { kind: 'field-dropped', field: 'detour', node: tag, location: `proxy "${n.tag}" (${label})` });
      }
      if (n.type === 'wireguard' && src.endpoints?.includes(n)) (base.endpoints ??= []).push(c);
      else (base.outbounds ??= []).push(c);
      added.push(tag);
      fresh.push(c);
    });
    // later sources match these too, not the source itself (its own repeats stay)
    for (const c of fresh) remember(c, family);
  });
  for (const [n, f] of forms) writeForms(n, f);
  if (added.length && !allGroups.length && (base.outbounds ?? []).some((g) => GROUP_TYPES.has(g.type)))
    note(notes, 'warning', 'no group of the first source lists all of its nodes, so the merged nodes were not added to any group', { location: 'merge' });
  for (const g of allGroups) g.outbounds = [...(g.outbounds ?? []), ...added];
  return { cfg: base, notes };
}

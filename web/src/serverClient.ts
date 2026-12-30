/**
 * Server mode: a `submorph serve` instance, either the one serving this page
 * (detected through same-origin /api/health) or one the user hosts elsewhere.
 * Clients subscribe to its /sub links, which it refreshes on every update;
 * the page also uses it to fetch subscriptions that block browsers (CORS).
 * Conversion itself always stays local (wasm) — the server is never needed
 * for converting what is pasted.
 */
import type { Options, TargetId } from './engine';

export class ServerLinkError extends Error {
  constructor(
    public readonly code: 'bad-base' | 'bad-source' | 'unavailable' | 'auth' | 'rate' | 'failed',
    message: string,
    /** For `rate`: seconds the server asked to wait. */
    public readonly retryAfter = 0,
  ) {
    super(message);
    this.name = 'ServerLinkError';
  }
}

/** What GET /api/health reports. */
export interface ServerInfo {
  name: 'submorph';
  version: string;
  /** Whether /sub and /api/* need a token. */
  auth: boolean;
  shortLinks: boolean;
  maxUrls: number;
  web: boolean;
  /** Clients `client=` takes (their exact User-Agents live on the server). */
  clients: { id: string; name: string }[];
}

/** Most clients one fetch can ask for (the server's limit). */
export const MAX_CLIENTS = 4;

export function normaliseBase(base: string): URL {
  let u: URL;
  try {
    u = new URL(base.trim());
  } catch {
    throw new ServerLinkError('bad-base', 'server address must be a full http(s) URL');
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new ServerLinkError('bad-base', 'server address must use http or https');
  u.search = '';
  u.hash = '';
  if (!u.pathname.endsWith('/')) u.pathname += '/';
  return u;
}

export function isHttpUrl(s: string): boolean {
  try {
    const u = new URL(s.trim());
    return u.protocol === 'https:' || u.protocol === 'http:';
  } catch {
    return false;
  }
}

/** The directory this page is served from, as a server base URL. */
export function pageBase(loc: { href: string } = location): string {
  return normaliseBase(new URL('./', loc.href).toString()).toString();
}

/**
 * Asks `base` (default: this page's own server) whether it is a submorph
 * server. Resolves to null for static hosting (404, HTML, network error).
 */
export async function detectServer(base: string = pageBase(), timeoutMs = 3000): Promise<ServerInfo | null> {
  let url: URL;
  try {
    url = new URL('api/health', normaliseBase(base));
  } catch {
    return null;
  }
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { credentials: 'omit', cache: 'no-store', signal: ctl.signal });
    if (!res.ok || !(res.headers.get('content-type') ?? '').includes('json')) return null;
    const j = (await res.json()) as Partial<ServerInfo> & { ok?: boolean };
    if (j.name !== 'submorph' || typeof j.version !== 'string') return null;
    return {
      name: 'submorph',
      version: j.version,
      auth: !!j.auth,
      shortLinks: !!j.shortLinks,
      maxUrls: typeof j.maxUrls === 'number' ? j.maxUrls : 1,
      web: !!j.web,
      clients: Array.isArray(j.clients) ? j.clients.filter((c) => typeof c?.id === 'string' && typeof c?.name === 'string') : [],
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** Subscription URLs, one per line (or `|`-separated), in order. */
export function splitSources(source: string): string[] {
  return source
    .split(/[\n|]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Kernel release options and the target each one is for. */
export const KERNEL_VERSION_OPTIONS = [
  ['sing_box_version', 'sing-box'],
  ['mihomo_version', 'mihomo'],
  ['xray_version', 'xray'],
] as const;

/**
 * `<base>/sub?target=<id>&url=<source>[&url=...]` plus options that differ
 * from the defaults, and the token when the server needs one.
 */
export function subLink(base: string, target: TargetId, source: string, options: Options = {}, token = '', fileName = '', clients: string[] = []): string {
  const sources = splitSources(source);
  if (!sources.length || !sources.every(isHttpUrl)) throw new ServerLinkError('bad-source', 'subscription must be an http(s) URL');
  const u = new URL('sub', normaliseBase(base));
  u.searchParams.set('target', target);
  for (const s of sources) u.searchParams.append('url', s);
  if (options.strict === true) u.searchParams.set('strict', '1');
  if (options.add_defaults === false) u.searchParams.set('add_defaults', '0');
  // Always sent for its kernel's target, so the link keeps meaning the same release if the server's default changes.
  for (const [key, t] of KERNEL_VERSION_OPTIONS) {
    const v = options[key];
    if (target === t && typeof v === 'string') u.searchParams.set(key, v);
  }
  for (const c of clients) u.searchParams.append('client', c);
  const name = fileName.trim().replace(/\.[a-z0-9]{1,5}$/i, '');
  if (name) u.searchParams.set('filename', name);
  // Clients cannot send headers, so a link for a server that needs a token has to carry it.
  if (token.trim()) u.searchParams.set('token', token.trim());
  return u.toString();
}

/** The link without its token, for showing on screen. */
export function redactToken(link: string): string {
  try {
    const u = new URL(link);
    if (!u.searchParams.has('token')) return link;
    u.searchParams.set('token', '••••••');
    return u.toString().replace(/%E2%80%A2/g, '•');
  } catch {
    return link;
  }
}

/** Host (and port) of a server base, for naming it on screen. */
export function hostOf(base: string): string {
  try {
    return new URL(base).host;
  } catch {
    return base;
  }
}

/* ---------- access tokens ---------- */
const TOKEN_PREFIX = 'submorph.token:';
interface KV {
  getItem(k: string): string | null;
  setItem(k: string, v: string): void;
  removeItem(k: string): void;
}
function storages(): { local: KV | null; session: KV | null } {
  const get = (f: () => KV): KV | null => {
    try {
      return f();
    } catch {
      return null;
    }
  };
  return { local: get(() => localStorage), session: get(() => sessionStorage) };
}
const tokenKey = (base: string) => {
  try {
    return TOKEN_PREFIX + normaliseBase(base).toString();
  } catch {
    return TOKEN_PREFIX + base.trim();
  }
};

/**
 * The token saved for a server: "remember on this device" keeps it in
 * localStorage, otherwise it lives only in this tab (sessionStorage). It is
 * never put in the page URL.
 */
export function loadToken(base: string, s = storages()): { token: string; remember: boolean } {
  const k = tokenKey(base);
  const local = s.local?.getItem(k);
  if (local) return { token: local, remember: true };
  return { token: s.session?.getItem(k) ?? '', remember: false };
}

export function saveToken(base: string, token: string, remember: boolean, s = storages()): void {
  const k = tokenKey(base);
  const v = token.trim();
  try {
    s.local?.removeItem(k);
    s.session?.removeItem(k);
    if (v) (remember ? s.local : s.session)?.setItem(k, v);
  } catch {
    /* storage may be full or blocked */
  }
}

/** Reads a non-OK answer into a ServerLinkError. */
async function failure(res: Response): Promise<ServerLinkError> {
  if (res.status === 401) return new ServerLinkError('auth', 'the server needs a valid token');
  if (res.status === 429) {
    const wait = Number(res.headers.get('Retry-After'));
    return new ServerLinkError('rate', 'too many requests', Number.isFinite(wait) && wait > 0 ? Math.ceil(wait) : 60);
  }
  const text = (await res.text().catch(() => '')).trim();
  let msg = text;
  try {
    msg = (JSON.parse(text) as { message?: string }).message ?? text;
  } catch {
    /* plain text */
  }
  return new ServerLinkError(res.status === 404 ? 'unavailable' : 'failed', (msg || `HTTP ${res.status}`).slice(0, 300));
}

export interface LinkTest {
  /** Nodes the server read from the subscription(s), when it says. */
  nodes: number | null;
  /** Items the conversion dropped. */
  dropped: number;
  bytes: number;
}

/** Fetches a /sub (or short) link the way a client would and reports what came back. */
export async function testLink(link: string): Promise<LinkTest> {
  let res: Response;
  try {
    res = await fetch(link, { credentials: 'omit', cache: 'no-store' });
  } catch (e) {
    throw new ServerLinkError('failed', e instanceof Error ? e.message : String(e));
  }
  if (!res.ok) throw await failure(res);
  const body = await res.text();
  const n = res.headers.get('X-Submorph-Nodes');
  const diag = /error=(\d+)/.exec(res.headers.get('X-Submorph-Diagnostics') ?? '');
  return { nodes: n !== null && /^\d+$/.test(n) ? Number(n) : null, dropped: diag ? Number(diag[1]) : 0, bytes: body.length };
}

function authHeaders(token: string): Record<string, string> {
  return token.trim() ? { Authorization: `Bearer ${token.trim()}` } : {};
}

/**
 * Creates a short link on the server (`POST /api/short`). The short link
 * works without the token, and the server stores it encrypted.
 */
export async function shortLink(base: string, long: string, token = ''): Promise<string> {
  const b = normaliseBase(base);
  let res: Response;
  try {
    res = await fetch(new URL('api/short', b), {
      method: 'POST',
      credentials: 'omit',
      headers: { 'Content-Type': 'application/json', ...authHeaders(token) },
      body: JSON.stringify({ link: long }),
    });
  } catch (e) {
    throw new ServerLinkError('failed', e instanceof Error ? e.message : String(e));
  }
  if (!res.ok) throw await failure(res);
  const j = (await res.json().catch(() => ({}))) as { ok?: boolean; path?: string; message?: string };
  if (!res.ok || !j.ok || !j.path) throw new ServerLinkError('failed', j.message ?? `HTTP ${res.status}`);
  return new URL(j.path.replace(/^\//, ''), b).toString();
}

/** What `GET /api/fetch` gave. */
export interface ServerFetch {
  /** The subscription, or the clients' answers merged. */
  text: string;
  /**
   * The chosen clients whose fetch failed (a provider refusing a second
   * request for one subscription, say), as `subscription (as "UA"): why`;
   * their answers are left out.
   */
  skipped: string[];
}

/** `X-Submorph-Fetch-Warnings`: percent-encoded lines separated by `, `. */
export function fetchWarnings(header: string | null): string[] {
  return (header ?? '')
    .split(', ')
    .filter(Boolean)
    .map((w) => {
      try {
        return decodeURIComponent(w);
      } catch {
        return w;
      }
    });
}

/**
 * Fetches a subscription through the server (`GET /api/fetch`), as the given
 * clients (`client=`; none: the server's default). One answer comes back
 * unchanged; answers that differ by client come back merged.
 */
export async function fetchViaServer(base: string, source: string, token = '', clients: string[] = []): Promise<ServerFetch> {
  const u = new URL('api/fetch', normaliseBase(base));
  u.searchParams.set('url', source.trim());
  for (const c of clients) u.searchParams.append('client', c);
  let res: Response;
  try {
    res = await fetch(u, { credentials: 'omit', cache: 'no-store', headers: authHeaders(token) });
  } catch (e) {
    throw new ServerLinkError('failed', e instanceof Error ? e.message : String(e));
  }
  if (!res.ok) throw await failure(res);
  return { text: await res.text(), skipped: fetchWarnings(res.headers.get('X-Submorph-Fetch-Warnings')) };
}

import { afterEach, describe, expect, it, vi } from 'vitest';
import { TARGETS } from '../src/engine';
import {
  b64urlNoPad,
  clashLink,
  egernLink,
  importLink,
  loonLink,
  quantumultXLink,
  shadowrocketLink,
  singBoxLink,
  stashLink,
  surgeLink,
} from '../src/schemes';
import { ServerLinkError, detectServer, fetchViaServer, hostOf, loadToken, pageBase, redactToken, saveToken, shortLink, splitSources, subLink, testLink } from '../src/serverClient';

const URL_ = 'https://sub.example.com/sub?target=surge&url=https%3A%2F%2Fa.example.com%2Fs%3Ftoken%3Ddemo';

describe('import schemes', () => {
  it('sing-box', () => expect(singBoxLink(URL_, 'My Sub')).toBe(`sing-box://import-remote-profile?url=${encodeURIComponent(URL_)}#My%20Sub`));
  it('surge', () => expect(surgeLink(URL_)).toBe(`surge:///install-config?url=${encodeURIComponent(URL_)}`));
  it('stash', () => expect(stashLink(URL_)).toBe(`stash://install-config?url=${encodeURIComponent(URL_)}`));
  it('loon', () => expect(loonLink(URL_)).toBe(`loon://import?sub=${encodeURIComponent(URL_)}`));
  it('clash', () => expect(clashLink(URL_)).toBe(`clash://install-config?url=${encodeURIComponent(URL_)}`));
  it('egern', () => expect(egernLink(URL_, '订阅')).toBe(`egern:/profiles/new?name=${encodeURIComponent('订阅')}&url=${encodeURIComponent(URL_)}`));
  it('quantumult x carries server_remote JSON', () => {
    const link = quantumultXLink(URL_, 'Demo');
    expect(link.startsWith('quantumult-x:///add-resource?remote-resource=')).toBe(true);
    const json = JSON.parse(decodeURIComponent(link.split('remote-resource=')[1]));
    expect(json).toEqual({ server_remote: [`${URL_}, tag=Demo`] });
  });
  it('shadowrocket uses url-safe base64 without padding', () => {
    const link = shadowrocketLink(URL_, 'A B');
    const m = /^shadowrocket:\/\/add\/sub:\/\/([A-Za-z0-9_-]+)\?remark=A%20B$/.exec(link);
    expect(m).not.toBeNull();
    const std = m![1].replace(/-/g, '+').replace(/_/g, '/');
    expect(atob(std + '='.repeat((4 - (std.length % 4)) % 4))).toBe(URL_);
    expect(b64urlNoPad('a')).toBe('YQ');
    expect(b64urlNoPad('\u00ff\u00fe')).not.toMatch(/[+/=]/);
  });
  it('importLink covers scheme targets and marks Shadowrocket unofficial', () => {
    const withScheme = TARGETS.filter((t) => importLink(t.id, URL_, 'x')).map((t) => t.id);
    expect(withScheme).toEqual(['mihomo', 'sing-box', 'stash', 'clash', 'surge', 'quantumultx', 'loon', 'shadowrocket', 'egern']);
    expect(importLink('shadowrocket', URL_, 'x')?.unofficial).toBe(true);
    expect(importLink('surge', URL_, 'x')?.unofficial).toBeUndefined();
    expect(importLink('uri', URL_, 'x')).toBeNull();
  });
});

describe('server links', () => {
  it('builds /sub links under the base path', () => {
    expect(subLink('https://s.example.com', 'surge', 'https://a.example.com/s?token=demo')).toBe(
      'https://s.example.com/sub?target=surge&url=https%3A%2F%2Fa.example.com%2Fs%3Ftoken%3Ddemo',
    );
    expect(subLink('https://s.example.com/api/?x=1#h', 'loon', 'https://a.example.com/')).toBe('https://s.example.com/api/sub?target=loon&url=https%3A%2F%2Fa.example.com%2F');
  });
  it('adds non-default options', () => {
    const l = subLink('https://s.example.com', 'mihomo', 'https://a.example.com/', { strict: true, add_defaults: false });
    expect(l).toContain('strict=1');
    expect(l).toContain('add_defaults=0');
  });
  it('always carries the sing-box version for sing-box, and only for it', () => {
    const as = new URL(subLink('https://s.example.com', 'mihomo', 'https://a.example.com/', {}, '', '', ['mihomo', 'sfi']));
    expect(as.searchParams.getAll('client')).toEqual(['mihomo', 'sfi']);
    const sb = new URL(subLink('https://s.example.com', 'sing-box', 'https://a.example.com/', { sing_box_version: '1.12' }));
    expect(sb.searchParams.get('sing_box_version')).toBe('1.12');
    expect(subLink('https://s.example.com', 'mihomo', 'https://a.example.com/', { sing_box_version: '1.14' })).not.toContain('sing_box_version');
  });
  it('carries each kernel release option for its own target only', () => {
    const opts = { sing_box_version: '1.14', mihomo_version: '1.19.36', xray_version: '26.12.22' };
    const mh = new URL(subLink('https://s.example.com', 'mihomo', 'https://a.example.com/', opts));
    expect(mh.searchParams.get('mihomo_version')).toBe('1.19.36');
    expect(mh.searchParams.has('sing_box_version') || mh.searchParams.has('xray_version')).toBe(false);
    const xr = new URL(subLink('https://s.example.com', 'xray', 'https://a.example.com/', opts));
    expect(xr.searchParams.get('xray_version')).toBe('26.12.22');
    expect(xr.searchParams.has('mihomo_version')).toBe(false);
  });
  it('rejects bad input', () => {
    expect(() => subLink('s.example.com', 'surge', 'https://a.example.com/')).toThrow(ServerLinkError);
    expect(() => subLink('ftp://s.example.com', 'surge', 'https://a.example.com/')).toThrow(ServerLinkError);
    expect(() => subLink('https://s.example.com', 'surge', 'javascript:alert(1)')).toThrow(ServerLinkError);
  });
  it('merges several sources and carries the token when asked', () => {
    const l = new URL(subLink('https://s.example.com', 'uri', 'https://a.example.com/1\n https://b.example.com/2 |https://c.example.com/3', {}, ' tok '));
    expect(l.searchParams.getAll('url')).toEqual(['https://a.example.com/1', 'https://b.example.com/2', 'https://c.example.com/3']);
    expect(l.searchParams.get('token')).toBe('tok');
    expect(splitSources('\n\n')).toEqual([]);
    expect(() => subLink('https://s.example.com', 'uri', 'https://a.example.com/\nfile:///x')).toThrow(ServerLinkError);
  });
  it('derives the page base', () => {
    expect(pageBase({ href: 'https://h.example.com/sub/app/index.html?demo#x' })).toBe('https://h.example.com/sub/app/');
  });
});

describe('server API calls', () => {
  afterEach(() => vi.unstubAllGlobals());
  const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

  it('detects a submorph server and ignores static hosting', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => json(200, { ok: true, name: 'submorph', version: '0.1.0', auth: true, shortLinks: false, maxUrls: 8, web: true })));
    expect(await detectServer('https://s.example.com')).toMatchObject({ version: '0.1.0', auth: true, shortLinks: false });
    vi.stubGlobal('fetch', vi.fn(async () => json(200, { name: 'submorph', version: '0.1.1', clients: [{ id: 'sfa', name: 'sing-box for Android' }, { id: 1 }] })));
    expect((await detectServer('https://s.example.com'))?.clients).toEqual([{ id: 'sfa', name: 'sing-box for Android' }]);
    vi.stubGlobal('fetch', vi.fn(async () => new Response('<!doctype html>', { status: 200, headers: { 'content-type': 'text/html' } })));
    expect(await detectServer('https://s.example.com')).toBeNull();
    vi.stubGlobal('fetch', vi.fn(async () => json(404, {})));
    expect(await detectServer('https://s.example.com')).toBeNull();
    vi.stubGlobal('fetch', vi.fn(async () => Promise.reject(new TypeError('offline'))));
    expect(await detectServer('https://s.example.com')).toBeNull();
  });

  it('creates short links with the token and maps errors', async () => {
    const f = vi.fn(async () => json(200, { ok: true, path: '/s/abc' }));
    vi.stubGlobal('fetch', f);
    expect(await shortLink('https://s.example.com/app/', URL_, 'tok')).toBe('https://s.example.com/app/s/abc');
    const [url, init] = f.mock.calls[0] as unknown as [URL, RequestInit];
    expect(String(url)).toBe('https://s.example.com/app/api/short');
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer tok');
    expect(JSON.parse(String(init.body))).toEqual({ link: URL_ });
    vi.stubGlobal('fetch', vi.fn(async () => json(404, { ok: false })));
    await expect(shortLink('https://s.example.com', URL_)).rejects.toMatchObject({ code: 'unavailable' });
    vi.stubGlobal('fetch', vi.fn(async () => json(401, { ok: false })));
    await expect(shortLink('https://s.example.com', URL_)).rejects.toMatchObject({ code: 'auth' });
  });

  it('fetches through the server', async () => {
    const f = vi.fn(async () => new Response('trojan://x@a.example.com:443#A', { status: 200 }));
    vi.stubGlobal('fetch', f);
    expect(await fetchViaServer('https://s.example.com', 'https://p.example.com/sub?t=1')).toEqual({ text: 'trojan://x@a.example.com:443#A', skipped: [] });
    expect(String((f.mock.calls[0] as unknown as [URL])[0])).toBe('https://s.example.com/api/fetch?url=https%3A%2F%2Fp.example.com%2Fsub%3Ft%3D1');
    await fetchViaServer('https://s.example.com', 'https://p.example.com/s', '', ['mihomo', 'sfa']);
    expect(String((f.mock.calls[1] as unknown as [URL])[0])).toBe('https://s.example.com/api/fetch?url=https%3A%2F%2Fp.example.com%2Fs&client=mihomo&client=sfa');
    // a later client refused: its answer left out, the warning passed on
    const warned = 'subscription (as %22SFA (sing-box 1.14.10%3B language en_US)%22): could not be fetched (the server answered HTTP 429)%2C left out';
    vi.stubGlobal('fetch', vi.fn(async () => new Response('proxies: []', { status: 200, headers: { 'X-Submorph-Fetch-Warnings': `${warned}, subscription (as %22x%22): network error` } })));
    expect((await fetchViaServer('https://s.example.com', 'https://p.example.com/s', '', ['mihomo', 'sfa'])).skipped).toEqual([
      'subscription (as "SFA (sing-box 1.14.10; language en_US)"): could not be fetched (the server answered HTTP 429), left out',
      'subscription (as "x"): network error',
    ]);
    vi.stubGlobal('fetch', vi.fn(async () => new Response('subscription: blocked: private', { status: 403 })));
    await expect(fetchViaServer('https://s.example.com', 'http://10.0.0.1/')).rejects.toMatchObject({ code: 'failed', message: 'subscription: blocked: private' });
  });
});

describe('auto-update link building', () => {
  it('builds /sub for each client with options, file name and token', () => {
    for (const ti of TARGETS) {
      const l = new URL(subLink('https://s.example.com/app', ti.id, 'https://a.example.com/s?token=demo'));
      expect(l.origin + l.pathname).toBe('https://s.example.com/app/sub');
      expect(l.searchParams.get('target')).toBe(ti.id);
      expect(l.searchParams.getAll('url')).toEqual(['https://a.example.com/s?token=demo']);
      expect(l.searchParams.has('token')).toBe(false);
    }
    const l = new URL(subLink('https://s.example.com', 'sing-box', 'https://a.example.com/1\nhttps://b.example.com/2', { strict: true, add_defaults: false }, ' tok ', 'my-sub.json'));
    expect(l.searchParams.getAll('url')).toEqual(['https://a.example.com/1', 'https://b.example.com/2']);
    expect(l.searchParams.get('strict')).toBe('1');
    expect(l.searchParams.get('add_defaults')).toBe('0');
    expect(l.searchParams.get('filename')).toBe('my-sub');
    expect(l.searchParams.get('token')).toBe('tok');
    // defaults stay out of the link
    const d = new URL(subLink('https://s.example.com', 'surge', 'https://a.example.com/1', { strict: false, add_defaults: true }));
    expect([...d.searchParams.keys()]).toEqual(['target', 'url']);
  });
  it('rejects pasted content and bad server addresses', () => {
    expect(() => subLink('https://s.example.com', 'mihomo', 'trojan://x@a.example.com:443')).toThrow(ServerLinkError);
    expect(() => subLink('https://s.example.com', 'mihomo', '')).toThrow(ServerLinkError);
    expect(() => subLink('sub.example.com', 'mihomo', 'https://a.example.com/1')).toThrow(ServerLinkError);
  });
  it('hides the token on screen and names the host', () => {
    const l = subLink('https://s.example.com', 'mihomo', 'https://a.example.com/1', {}, 'secret');
    expect(redactToken(l)).not.toContain('secret');
    expect(redactToken(l)).toContain('token=••••••');
    expect(redactToken('https://s.example.com/s/abc')).toBe('https://s.example.com/s/abc');
    expect(hostOf('https://sub.example.com:8443/app/')).toBe('sub.example.com:8443');
  });
});

describe('access token storage', () => {
  const mem = () => {
    const m = new Map<string, string>();
    return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k), m };
  };
  it('keeps the token per server, in this tab unless remembered', () => {
    const local = mem();
    const session = mem();
    const s = { local, session };
    expect(loadToken('https://s.example.com', s)).toEqual({ token: '', remember: false });
    saveToken('https://s.example.com', ' tab-only ', false, s);
    expect(session.m.size).toBe(1);
    expect(local.m.size).toBe(0);
    expect(loadToken('https://s.example.com/', s)).toEqual({ token: 'tab-only', remember: false });
    saveToken('https://s.example.com', 'kept', true, s);
    expect(session.m.size).toBe(0);
    expect(loadToken('https://s.example.com', s)).toEqual({ token: 'kept', remember: true });
    expect(loadToken('https://other.example.com', s).token).toBe('');
    saveToken('https://s.example.com', '', true, s);
    expect(local.m.size + session.m.size).toBe(0);
  });
  it('survives blocked storage', () => {
    const bad = { getItem: () => null, setItem: () => { throw new Error('quota'); }, removeItem: () => undefined };
    expect(() => saveToken('https://s.example.com', 'x', true, { local: bad, session: bad })).not.toThrow();
    expect(loadToken('https://s.example.com', { local: null, session: null })).toEqual({ token: '', remember: false });
  });
});

describe('server answers', () => {
  afterEach(() => vi.unstubAllGlobals());
  it('tests a link and reads node counts', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('proxies: []', { status: 200, headers: { 'X-Submorph-Nodes': '12', 'X-Submorph-Diagnostics': 'error=2; warning=1; info=0' } })));
    expect(await testLink('https://s.example.com/s/abc')).toEqual({ nodes: 12, dropped: 2, bytes: 11 });
    vi.stubGlobal('fetch', vi.fn(async () => new Response('ok', { status: 200 })));
    expect(await testLink('https://s.example.com/s/abc')).toMatchObject({ nodes: null, dropped: 0 });
  });
  it('maps 401, 429 and upstream errors', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response('a valid token is required', { status: 401 })));
    await expect(testLink('https://s.example.com/sub')).rejects.toMatchObject({ code: 'auth' });
    vi.stubGlobal('fetch', vi.fn(async () => new Response('too many requests; slow down', { status: 429, headers: { 'Retry-After': '17' } })));
    await expect(testLink('https://s.example.com/sub')).rejects.toMatchObject({ code: 'rate', retryAfter: 17 });
    await expect(fetchViaServer('https://s.example.com', 'https://a.example.com/1')).rejects.toMatchObject({ code: 'rate', retryAfter: 17 });
    vi.stubGlobal('fetch', vi.fn(async () => new Response('slow', { status: 429 })));
    await expect(shortLink('https://s.example.com', 'https://s.example.com/sub?target=mihomo&url=x')).rejects.toMatchObject({ code: 'rate', retryAfter: 60 });
    vi.stubGlobal('fetch', vi.fn(async () => new Response('subscription: HTTP 404', { status: 502 })));
    await expect(testLink('https://s.example.com/sub')).rejects.toMatchObject({ code: 'failed', message: 'subscription: HTTP 404' });
    vi.stubGlobal('fetch', vi.fn(async () => Promise.reject(new TypeError('Failed to fetch'))));
    await expect(testLink('https://s.example.com/sub')).rejects.toMatchObject({ code: 'failed' });
  });
});

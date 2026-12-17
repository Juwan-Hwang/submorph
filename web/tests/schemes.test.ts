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
import { ServerLinkError, detectServer, fetchViaServer, pageBase, shortLink, splitSources, subLink } from '../src/serverClient';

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
    expect(await fetchViaServer('https://s.example.com', 'https://p.example.com/sub?t=1')).toContain('trojan://');
    expect(String((f.mock.calls[0] as unknown as [URL])[0])).toBe('https://s.example.com/api/fetch?url=https%3A%2F%2Fp.example.com%2Fsub%3Ft%3D1');
    vi.stubGlobal('fetch', vi.fn(async () => new Response('subscription: blocked: private', { status: 403 })));
    await expect(fetchViaServer('https://s.example.com', 'http://10.0.0.1/')).rejects.toMatchObject({ code: 'failed', message: 'subscription: blocked: private' });
  });
});

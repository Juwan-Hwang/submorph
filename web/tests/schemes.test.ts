import { describe, expect, it } from 'vitest';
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
import { ServerLinkError, shortLink, subLink } from '../src/serverClient';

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
  it('short link stub reports unavailable', async () => {
    await expect(shortLink('https://s.example.com', URL_)).rejects.toMatchObject({ code: 'unavailable' });
  });
});

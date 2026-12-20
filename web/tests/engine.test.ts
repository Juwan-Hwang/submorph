import { describe, expect, it } from 'vitest';
import { EngineError, TARGETS, resolveTarget, loadEngine } from '../src/engine';
import { CAPS, MockEngine, convertSync, dropReason } from '../src/mock/engine';
import { scan } from '../src/mock/parse';
import { SAMPLE_INPUT } from '../src/sample';

const LINKS = [
  'ss://YWVzLTEyOC1nY206ZGVtbw@hk1.example.com:8388#HK%2001',
  'ss://2022-blake3-aes-128-gcm:ZGVtbw%3D%3D@hk2.example.com:8389#HK%202022',
  'trojan://demo@sg1.example.com:443?type=grpc&sni=sg1.example.com#SG%20gRPC',
  'vless://11111111-2222-3333-4444-555555555555@jp1.example.com:443?type=tcp&security=reality#JP%20VLESS',
  'hysteria2://demo@us1.example.com:8443#US%20HY2',
].join('\n');

const b64 = (s: string) => btoa(String.fromCharCode(...new TextEncoder().encode(s)));

describe('engine contract', () => {
  it('lists thirteen targets with unique ids and aliases', () => {
    expect(TARGETS).toHaveLength(13);
    const keys = TARGETS.flatMap((t) => [t.id, ...t.aliases]);
    expect(new Set(keys).size).toBe(keys.length);
  });
  it('resolves aliases case-insensitively', () => {
    expect(resolveTarget(' QX ')?.id).toBe('quantumultx');
    expect(resolveTarget('clash-meta')?.id).toBe('mihomo');
    expect(resolveTarget('SingBox')?.id).toBe('sing-box');
    // `xray` is Xray-core JSON; share links stay under v2ray / v2rayn / base64
    expect(resolveTarget('Xray')?.id).toBe('xray');
    expect(resolveTarget('v2rayN')?.id).toBe('v2ray');
    expect(resolveTarget('nope')).toBeUndefined();
  });
  it('loadEngine returns the wasm engine, or the mock with a reason when wasm cannot load', async () => {
    const e = await loadEngine();
    // Node cannot fetch the file:// wasm URL, so this is the fallback path.
    if (e.kind === 'mock') expect(e.fallbackReason).toBeTruthy();
    else expect(e.kind).toBe('wasm');
    expect(e.targets()).toHaveLength(13);
    expect(e.options().map((o) => o.key)).toContain('strict');
  });
  it('has a capability row for every target', () => {
    for (const t of TARGETS) expect(CAPS[t.id]).toBeDefined();
  });
});

describe('mock conversion', () => {
  it('converts the demo to every target with the right extension and source', async () => {
    const e = new MockEngine();
    for (const t of TARGETS) {
      const r = await e.convert({ input: SAMPLE_INPUT, target: t.id });
      expect(r.fileExt).toBe(t.fileExt);
      expect(r.sourceFormat).toBe('clash');
      expect(r.nodes).toHaveLength(11);
      expect(r.ms).toBeGreaterThan(0);
      expect(r.output.length).toBeGreaterThan(0);
      expect(r.output).not.toContain('demo-only');
      const dropped = r.nodes.filter((n) => !n.keptByTarget);
      // every dropped node has an error diagnostic naming it
      for (const n of dropped) expect(r.diagnostics.some((d) => d.level === 'error' && d.node === n.name)).toBe(true);
    }
  });
  it('sing-box output is valid JSON', () => {
    expect(() => JSON.parse(convertSync({ input: SAMPLE_INPUT, target: 'sing-box' }).output)).not.toThrow();
  });
  it('xray output is valid JSON', () => {
    expect(() => JSON.parse(convertSync({ input: SAMPLE_INPUT, target: 'xray' }).output)).not.toThrow();
  });
  it('Clash Premium drops VLESS, Hysteria2, TUIC, AnyTLS and SS-2022', () => {
    const r = convertSync({ input: SAMPLE_INPUT, target: 'clash' });
    const dropped = r.nodes.filter((n) => !n.keptByTarget).map((n) => n.protocol);
    for (const p of ['vless', 'hysteria2', 'tuic', 'anytls', 'wireguard', 'ssh']) expect(dropped).toContain(p);
    expect(r.diagnostics.some((d) => /Shadowsocks 2022/.test(d.message))).toBe(true);
  });
  it('Quantumult X and Surge drop gRPC transports', () => {
    for (const target of ['quantumultx', 'surge']) {
      const r = convertSync({ input: SAMPLE_INPUT, target });
      expect(r.nodes.find((n) => n.name.includes('gRPC'))?.keptByTarget).toBe(false);
      expect(r.diagnostics.some((d) => /grpc transport/.test(d.message))).toBe(true);
    }
  });
  it('Shadowrocket explains that .conf has no SSR/SSH lines', () => {
    const r = convertSync({ input: SAMPLE_INPUT, target: 'sr' });
    const msgs = r.diagnostics.filter((d) => d.level === 'error').map((d) => d.message);
    expect(msgs.some((m) => m.includes('.conf') && m.includes('ShadowsocksR'))).toBe(true);
    expect(msgs.some((m) => m.includes('.conf') && m.includes('SSH'))).toBe(true);
  });
  it('reads share links and base64, reporting decoded layers and defaults', () => {
    const plain = convertSync({ input: LINKS, target: 'mihomo' });
    expect(plain.sourceFormat).toBe('uri');
    expect(plain.nodes.map((n) => n.name)).toEqual(['HK 01', 'HK 2022', 'SG gRPC', 'JP VLESS', 'US HY2']);
    expect(plain.diagnostics.some((d) => d.kind === 'repaired' && d.location?.startsWith('group'))).toBe(true);
    const enc = convertSync({ input: b64(LINKS), target: 'clash' });
    expect(enc.sourceFormat).toBe('base64');
    expect(enc.diagnostics.some((d) => /base64 layer/.test(d.message))).toBe(true);
    expect(enc.nodes.find((n) => n.name === 'HK 2022')?.keptByTarget).toBe(false);
  });
  it('renames duplicates', () => {
    const r = convertSync({ input: 'ss://YWVzLTEyOC1nY206ZGVtbw@a.example.com:1#X\nss://YWVzLTEyOC1nY206ZGVtbw@b.example.com:1#X', target: 'mihomo' });
    expect(r.nodes.map((n) => n.name)).toEqual(['X', 'X 2']);
    expect(r.diagnostics.some((d) => d.kind === 'renamed')).toBe(true);
  });
  it('reports bad lines as invalid', () => {
    const r = convertSync({ input: `${LINKS}\nfoo://bar\nnot a link`, target: 'mihomo' });
    expect(r.diagnostics.filter((d) => d.kind === 'invalid')).toHaveLength(2);
  });
  it('v2ray output is base64 of the URI output', () => {
    const uri = convertSync({ input: LINKS, target: 'uri' }).output.trim();
    const v2 = convertSync({ input: LINKS, target: 'v2ray' }).output;
    expect(new TextDecoder().decode(Uint8Array.from(atob(v2), (c) => c.charCodeAt(0)))).toBe(uri);
  });
});

describe('errors', () => {
  const code = (fn: () => unknown) => {
    try {
      fn();
    } catch (e) {
      return e instanceof EngineError ? e.code : 'other';
    }
    return null;
  };
  it('maps failures to EngineError codes', () => {
    expect(code(() => convertSync({ input: '', target: 'mihomo' }))).toBe('empty');
    expect(code(() => convertSync({ input: LINKS, target: 'nope' }))).toBe('unknown-target');
    expect(code(() => convertSync({ input: 'hello world', target: 'mihomo' }))).toBe('parse');
    expect(code(() => convertSync({ input: SAMPLE_INPUT, target: 'clash', options: { strict: true } }))).toBe('strict');
    expect(code(() => convertSync({ input: SAMPLE_INPUT, target: 'mihomo', options: { strict: true } }))).toBeNull();
  });
});

describe('scanner', () => {
  it('detects formats', () => {
    expect(scan('{"outbounds":[{"type":"shadowsocks","tag":"a","server":"x.example.com","server_port":1}]}').format).toBe('sing-box');
    expect(scan('[Proxy]\nA = ss, a.example.com, 1, encrypt-method=aes-128-gcm, password=x').format).toBe('surge');
    expect(scan('[Proxy]\nA = Shadowsocks,a.example.com,1,aes-128-gcm,"x"').format).toBe('loon');
    expect(scan('[server_local]\nshadowsocks=a.example.com:1, method=aes-128-gcm, password=x, tag=A').format).toBe('quantumultx');
  });
  it('dropReason is null for supported nodes', () => {
    expect(dropReason(TARGETS[0], { name: 'a', protocol: 'ss' })).toBeNull();
  });
});

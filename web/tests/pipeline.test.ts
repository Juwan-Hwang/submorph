import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { DEFAULT_OPS, activeOps, applyOps, categoriesFor, mergeConfigs, nodesOf, normaliseOps, parseRenames, type Ops, type SingBox } from '../src/ui/pipeline';
import { flagCode, flagOf, regionOf, stripFlags } from '../src/ui/regions';
import { decodeSetup, encodeSetup, parseConverterLink } from '../src/ui/subconv';
import { SAMPLE_INPUT } from '../src/sample';
import { WasmEngine, type WasmExports } from '../src/wasm/engine';

const ops = (o: Partial<Ops>): Ops => ({ ...DEFAULT_OPS, ...o });

const CFG: SingBox = {
  outbounds: [
    { type: 'selector', tag: 'Proxy', outbounds: ['HK 01', 'JP Tokyo', '剩余流量：10GB', 'US 02', 'HK dup'] },
    { type: 'shadowsocks', tag: 'HK 01', server: 'hk.example.com', server_port: 1, password: 'a' },
    { type: 'vmess', tag: 'JP Tokyo', server: 'jp.example.com', server_port: 2, uuid: 'u', tls: { enabled: true } },
    { type: 'shadowsocks', tag: '剩余流量：10GB', server: '127.0.0.1', server_port: 3, password: 'a' },
    { type: 'trojan', tag: 'US 02', server: 'us.example.com', server_port: 4, password: 'p', network: 'tcp' },
    { type: 'shadowsocks', tag: 'HK dup', server: 'hk.example.com', server_port: 1, password: 'a' },
    { type: 'direct', tag: 'DIRECT' },
  ],
  route: { rules: [{ domain_suffix: ['example.org'], outbound: 'HK 01' }], final: 'Proxy' },
};
const tags = (c: SingBox) => nodesOf(c).map((n) => n.tag);
const group = (c: SingBox, t: string) => c.outbounds!.find((o) => o.tag === t)!;

describe('regions', () => {
  it('reads flags and keywords', () => {
    expect(flagOf('HK')).toBe('🇭🇰');
    expect(flagCode('x 🇯🇵 y')).toBe('JP');
    expect(regionOf('🇸🇬 anything')?.code).toBe('SG');
    expect(regionOf('香港 IPLC 01')?.code).toBe('HK');
    expect(regionOf('Hong Kong 03')?.code).toBe('HK');
    expect(regionOf('US-LAX-01')?.code).toBe('US');
    expect(regionOf('Plus node')).toBeNull(); // "us" inside a word does not count
    expect(regionOf('日本 大阪')?.code).toBe('JP');
    expect(stripFlags('🇭🇰 HK 01')).toBe('HK 01');
  });
});

describe('applyOps', () => {
  it('is a no-op with default ops and leaves the input untouched', () => {
    const before = JSON.stringify(CFG);
    const r = applyOps(CFG, DEFAULT_OPS);
    expect(JSON.stringify(r.cfg)).toBe(before);
    expect(JSON.stringify(CFG)).toBe(before);
    expect(activeOps(DEFAULT_OPS)).toEqual([]);
  });
  it('filters by include, exclude, type, info entries and duplicates, and fixes references', () => {
    const r = applyOps(CFG, ops({ exclude: 'JP', dropInfo: true, dedupe: true, excludeTypes: ['trojan'] }));
    expect(tags(r.cfg)).toEqual(['HK 01']);
    expect(group(r.cfg, 'Proxy').outbounds).toEqual(['HK 01']);
    expect(r.removed.map((x) => x.name)).toEqual(['JP Tokyo', '剩余流量：10GB', 'US 02', 'HK dup']);
    const inc = applyOps(CFG, ops({ include: 'hk|jp' }));
    expect(tags(inc.cfg)).toEqual(['HK 01', 'JP Tokyo', 'HK dup']);
  });
  it('replaces groups emptied by filters with DIRECT and says so', () => {
    const r = applyOps(CFG, ops({ include: 'nothing-matches' }));
    expect(group(r.cfg, 'Proxy').outbounds).toEqual(['DIRECT']);
    expect(r.notes.some((n) => n.message.includes('lost all its members'))).toBe(true);
  });
  it('renames with regex rules, prefix, flags and type, keeping references and uniqueness', () => {
    const r = applyOps(CFG, ops({ rename: 'HK => Hong Kong\nTokyo@東京', flag: 'add', dropInfo: true }));
    expect(tags(r.cfg)).toEqual(['🇭🇰 Hong Kong 01', '🇯🇵 JP 東京', '🇺🇸 US 02', '🇭🇰 Hong Kong dup']);
    expect(r.cfg.route!.rules![0].outbound).toBe('🇭🇰 Hong Kong 01');
    const t = applyOps(CFG, ops({ appendType: true, prefix: '★ ', include: '01' }));
    expect(tags(t.cfg)).toEqual(['★ [SS] HK 01']);
    const clash = applyOps(CFG, ops({ rename: '.* => same' }));
    expect(new Set(tags(clash.cfg)).size).toBe(5);
  });
  it('never numbers a renamed node into a name another node ends up with', () => {
    const cfg: SingBox = {
      outbounds: [
        { type: 'selector', tag: 'Pick', outbounds: ['X', 'Y', 'A 2'] },
        { type: 'trojan', tag: 'X', server: 'x.example.com', server_port: 443, password: 'p' },
        { type: 'trojan', tag: 'Y', server: 'y.example.com', server_port: 443, password: 'p' },
        { type: 'trojan', tag: 'A 2', server: 'a.example.com', server_port: 443, password: 'p' },
      ],
    };
    const r = applyOps(cfg, ops({ rename: '^[XY]$ => A' }));
    expect(tags(r.cfg)).toEqual(['A', 'A 3', 'A 2']);
    expect(group(r.cfg, 'Pick').outbounds).toEqual(['A', 'A 3', 'A 2']);
  });
  it('treats an invalid regex as plain text with a warning', () => {
    const r = applyOps(CFG, ops({ exclude: '(' }));
    expect(tags(r.cfg)).toHaveLength(5);
    expect(r.notes[0].level).toBe('warning');
    expect(parseRenames('a(b => c').length).toBe(1);
  });
  it('sets udp, tfo and skip-cert-verify', () => {
    const r = applyOps(CFG, ops({ udp: 'on', tfo: 'on', scv: 'on' }));
    const us = nodesOf(r.cfg).find((n) => n.tag === 'US 02')!;
    expect(us.network).toBeUndefined();
    expect(us.tcp_fast_open).toBe(true);
    expect(nodesOf(r.cfg).find((n) => n.tag === 'JP Tokyo')!.tls).toEqual({ enabled: true, insecure: true });
    expect(nodesOf(r.cfg).find((n) => n.tag === 'HK 01')!.tls).toBeUndefined();
  });
  it('sorts by name and by region, in groups too', () => {
    const r = applyOps(CFG, ops({ sort: 'region', dropInfo: true }));
    expect(tags(r.cfg)).toEqual(['HK 01', 'HK dup', 'JP Tokyo', 'US 02']);
    expect(group(r.cfg, 'Proxy').outbounds).toEqual(['HK 01', 'JP Tokyo', 'HK dup', 'US 02'].sort((a, b) => tags(r.cfg).indexOf(a) - tags(r.cfg).indexOf(b)));
  });
  it('adds auto and region groups at the head of the main selector', () => {
    const r = applyOps(CFG, ops({ autoGroup: true, regionGroups: true, dropInfo: true }));
    const main = group(r.cfg, 'Proxy');
    expect(main.outbounds!.slice(0, 4)).toEqual(['♻️ Auto', '🇭🇰 HK', '🇯🇵 JP', '🇺🇸 US']);
    expect(group(r.cfg, '🇭🇰 HK').outbounds).toEqual(['HK 01', 'HK dup']);
  });
  it('writes a rule preset with category groups and custom rules first', () => {
    const r = applyOps(CFG, ops({ rules: 'balanced', customRules: 'DOMAIN-SUFFIX,corp.example,DIRECT\nDOMAIN,x.example,Nope\nBAD' }));
    const rules = r.cfg.route!.rules!;
    expect(rules[0]).toEqual({ domain_suffix: ['corp.example'], outbound: 'DIRECT' });
    expect(rules[1].outbound).toBe('Proxy');
    expect(rules.some((x) => x.action === 'reject')).toBe(true);
    expect(r.cfg.outbounds!.some((o) => o.tag === '🤖 AI' && o.type === 'selector')).toBe(true);
    expect(r.cfg.route!.rule_set!.every((s) => String(s.url).startsWith('https://raw.githubusercontent.com/SagerNet/'))).toBe(true);
    expect(r.notes.map((n) => n.level).sort()).toEqual(['error', 'warning']);
  });
  it('writes only the picked categories with the custom rules choice', () => {
    const r = applyOps(CFG, ops({ rules: 'custom', ruleSets: ['ai', 'cn'] }));
    const sets = r.cfg.route!.rule_set!.map((s) => s.tag).sort();
    expect(sets).toEqual(['geoip-cn', 'geosite-anthropic', 'geosite-cn', 'geosite-google-gemini', 'geosite-openai']);
    expect(r.cfg.outbounds!.some((o) => o.tag === '🤖 AI')).toBe(true);
    expect(r.cfg.outbounds!.some((o) => o.tag === '📹 YouTube')).toBe(false);
    expect(categoriesFor({ rules: 'custom', ruleSets: [] })).toEqual([]);
    expect(categoriesFor({ rules: 'minimal', ruleSets: ['ai'] }).map((c) => c.id)).toEqual(['private', 'cn']);
  });
  it('outputs nodes only', () => {
    const r = applyOps(CFG, ops({ nodesOnly: true }));
    expect(r.cfg.route).toBeUndefined();
    expect(r.cfg.outbounds!.every((o) => !['selector', 'direct'].includes(o.type))).toBe(true);
  });
  it('normalises stored ops', () => {
    expect(normaliseOps({ include: 'x', sort: 5, excludeTypes: ['ss', 3] })).toEqual({ ...DEFAULT_OPS, include: 'x', excludeTypes: ['ss'] });
  });
});

describe('mergeConfigs', () => {
  it('keeps the base groups, renames clashes and adds nodes to all-node groups', () => {
    const other: SingBox = {
      outbounds: [
        { type: 'selector', tag: 'G', outbounds: ['HK 01'] },
        { type: 'shadowsocks', tag: 'HK 01', server: 'b.example.com', server_port: 9, password: 'x' },
      ],
      route: { rules: [{ outbound: 'G' }] },
    };
    const { cfg, notes } = mergeConfigs([CFG, other]);
    expect(tags(cfg)).toContain('HK 01 2');
    expect(group(cfg, 'Proxy').outbounds).toContain('HK 01 2');
    expect(notes.map((n) => n.level)).toEqual(['warning', 'info']);
  });
  it('keeps chains inside their own source and adds a repeated node once', () => {
    const base: SingBox = {
      outbounds: [
        { type: 'selector', tag: 'All', outbounds: ['Relay', 'Hops'] },
        { type: 'selector', tag: 'Hops', outbounds: ['Relay'] },
        { type: 'trojan', tag: 'Relay', server: 'base.example.com', server_port: 443, password: 'p' },
      ],
    };
    const other: SingBox = {
      outbounds: [
        { type: 'trojan', tag: 'Relay', server: 'relay.example.com', server_port: 443, password: 'q' },
        { type: 'trojan', tag: 'Relay 2', server: 'relay2.example.com', server_port: 443, password: 'q' },
        { type: 'trojan', tag: 'Exit', server: 'exit.example.com', server_port: 443, password: 'q', detour: 'Relay' },
        { type: 'trojan', tag: 'Grouped', server: 'g.example.com', server_port: 443, password: 'q', detour: 'Hops' },
        { type: 'trojan', tag: 'Copy', password: 'p', server_port: 443, server: 'base.example.com' },
        { type: 'selector', tag: 'Hops', outbounds: ['Relay'] },
      ],
    };
    const { cfg, notes } = mergeConfigs([base, other]);
    const out = (tag: string) => cfg.outbounds!.find((o) => o.tag === tag)!;
    // the renamed relay skips "Relay 2", which the source itself uses
    expect(tags(cfg)).toEqual(['Relay', 'Relay 3', 'Relay 2', 'Exit', 'Grouped']);
    expect(out('Exit').detour).toBe('Relay 3');
    // not the base's group of the same name
    expect(out('Grouped').detour).toBeUndefined();
    expect(group(cfg, 'All').outbounds).toEqual(['Relay', 'Hops', 'Relay 3', 'Relay 2', 'Exit', 'Grouped']);
    expect(notes.find((n) => n.node === 'Copy')?.message).toContain('the same node as "Relay"');
    expect(notes.find((n) => n.node === 'Grouped')?.kind).toBe('field-dropped');
  });
});

describe('converter links', () => {
  it('imports a subconverter link', () => {
    const l = parseConverterLink(
      'https://api.example.com/sub?target=clash&url=https%3A%2F%2Fa.example.com%2Fs%7Chttps%3A%2F%2Fb.example.com%2Fs&include=HK%7CJP&emoji=true&udp=true&scv=false&sort=true&list=false&rename=%E9%A6%99%E6%B8%AF%40HK&filename=my&config=https%3A%2F%2Fx',
    )!;
    expect(l.kind).toBe('subconverter');
    expect(l.target).toBe('mihomo');
    expect(l.sources).toEqual(['https://a.example.com/s', 'https://b.example.com/s']);
    expect(l.ops).toMatchObject({ include: 'HK|JP', flag: 'add', udp: 'on', scv: 'off', sort: 'name', nodesOnly: false, rename: '香港 => HK' });
    expect(l.fileName).toBe('my');
    expect(l.ignored).toEqual(['config']);
  });
  it('imports a submorph link and maps targets', () => {
    const l = parseConverterLink('https://sub.example.com/sub?target=quantumultx&url=https%3A%2F%2Fa.example.com&url=https%3A%2F%2Fb.example.com&strict=1')!;
    expect(l.kind).toBe('submorph');
    expect(l.target).toBe('quantumultx');
    expect(l.options).toEqual({ strict: true });
    expect(parseConverterLink('https://sub.example.com/sub?target=quanx&url=https%3A%2F%2Fa.example.com')!.target).toBe('quantumultx');
    const sb = parseConverterLink('https://sub.example.com/sub?target=sing-box&url=https%3A%2F%2Fa.example.com&sing_box_version=1.14.10')!;
    expect(sb.kind).toBe('submorph');
    expect(sb.options).toEqual({ sing_box_version: '1.14' });
    expect(parseConverterLink('https://example.com/page?x=1')).toBeNull();
    expect(parseConverterLink('not a url')).toBeNull();
  });
  it('round-trips a setup permalink without subscription content', () => {
    const h = encodeSetup({ target: 'loon', ops: ops({ include: '香港', autoGroup: true }), options: { strict: true } });
    expect(h.length).toBeLessThan(160);
    const s = decodeSetup(`#${h}`)!;
    expect(s.target).toBe('loon');
    expect(s.ops).toMatchObject({ include: '香港', autoGroup: true, sort: 'none' });
    expect(decodeSetup('#setup=%%%')).toBeNull();
  });
});

const PKG = join(__dirname, '../src/wasm/pkg');
describe.skipIf(!existsSync(join(PKG, 'submorph_wasm_bg.wasm')))('pipeline on the real engine', () => {
  it('pivots through sing-box and the engine reads the edited JSON for every target', async () => {
    const mod = (await import('../src/wasm/pkg/submorph_wasm.js' as string)) as WasmExports;
    mod.initSync({ module: readFileSync(join(PKG, 'submorph_wasm_bg.wasm')) });
    const e = new WasmEngine(mod);
    const pivot = await e.convert({ input: SAMPLE_INPUT, target: 'sing-box', options: { add_defaults: false } });
    const { cfg } = applyOps(JSON.parse(pivot.output), ops({ exclude: 'Home', flag: 'remove', autoGroup: true, regionGroups: true, rules: 'balanced', udp: 'on', scv: 'on' }));
    for (const target of ['mihomo', 'surge', 'loon', 'quantumultx', 'stash', 'egern', 'shadowrocket', 'sing-box', 'xray']) {
      const r = await e.convert({ input: JSON.stringify(cfg), target });
      expect(r.output.length).toBeGreaterThan(100);
      expect(r.nodes.map((n) => n.name)).toContain('HK 01');
      expect(r.nodes.some((n) => n.name.includes('Home'))).toBe(false);
    }
    const mihomo = await e.convert({ input: JSON.stringify(cfg), target: 'mihomo' });
    expect(mihomo.output).toContain('url-test');
    expect(mihomo.output).toContain('skip-cert-verify: true');
    expect(mihomo.output).toContain('RULE-SET');
  });
});

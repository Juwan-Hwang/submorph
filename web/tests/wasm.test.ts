/**
 * The real engine, loaded from the wasm-bindgen output in src/wasm/pkg/.
 * Skipped when the module has not been built (run scripts/build-wasm.sh).
 * Set SUBMORPH_BIN to a CLI binary to also check byte-for-byte parity.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { DEFAULT_OPTION_SPECS, EngineError, TARGETS } from '../src/engine';
import { SAMPLE_INPUT } from '../src/sample';
import { WasmEngine, type WasmExports } from '../src/wasm/engine';

const PKG = join(__dirname, '../src/wasm/pkg');
const built = existsSync(join(PKG, 'submorph_wasm_bg.wasm'));
const SAMPLES = join(__dirname, '../../bench/samples');
const sampleFiles = readdirSync(SAMPLES).filter((f) => /\.(ya?ml|json|txt|b64)$/.test(f) && !f.includes('truth') && !f.includes('keywords'));

async function engine(): Promise<WasmEngine> {
  const mod = (await import('../src/wasm/pkg/submorph_wasm.js' as string)) as WasmExports;
  mod.initSync({ module: readFileSync(join(PKG, 'submorph_wasm_bg.wasm')) });
  return new WasmEngine(mod);
}

describe.skipIf(!built)('wasm engine', () => {
  it('converts the demo to every target', async () => {
    const e = await engine();
    expect(e.kind).toBe('wasm');
    for (const t of TARGETS) {
      const r = await e.convert({ input: SAMPLE_INPUT, target: t.id });
      expect(r.fileExt).toBe(t.fileExt);
      expect(r.sourceFormat).toBe('clash');
      expect(r.nodes.length).toBeGreaterThan(0);
      expect(r.output.length).toBeGreaterThan(0);
      for (const n of r.nodes.filter((n) => !n.keptByTarget))
        expect(r.diagnostics.some((d) => d.level === 'error' && d.node === n.name)).toBe(true);
    }
  });

  it('matrix matches per-target conversions', async () => {
    const e = await engine();
    for (const f of sampleFiles) {
      const input = readFileSync(join(SAMPLES, f), 'utf8');
      const m = await e.matrix({ input });
      expect(m.targets).toEqual(TARGETS.map((t) => t.id));
      for (const [ti, t] of m.targets.entries()) {
        const r = await e.convert({ input, target: t });
        expect(m.totals[ti]).toBe(r.nodes.filter((n) => n.keptByTarget).length);
      }
    }
  });

  it('maps errors to EngineError codes', async () => {
    const e = await engine();
    await expect(e.convert({ input: ' ', target: 'mihomo' })).rejects.toMatchObject({ code: 'empty' });
    await expect(e.convert({ input: 'x', target: 'nope' })).rejects.toMatchObject({ code: 'unknown-target' });
    await expect(e.convert({ input: 'hello', target: 'mihomo' })).rejects.toBeInstanceOf(EngineError);
    await expect(e.convert({ input: SAMPLE_INPUT, target: 'clash', options: { strict: true } })).rejects.toMatchObject({ code: 'strict' });
  });

  it('exposes the options the UI renders', async () => {
    const e = await engine();
    expect(e.options().map((o) => o.key)).toEqual(['add_defaults', 'strict', 'sing_box_version', 'mihomo_version', 'xray_version', 'providers']);
    // the fallback specs the UI starts with are the engine's own
    expect(e.options()).toEqual(DEFAULT_OPTION_SPECS);
    expect(e.version).toMatch(/^\d+\.\d+\.\d+/);
  });

  it('writes NaiveProxy and Snell only for a sing-box release that has them', async () => {
    const e = await engine();
    const input = 'proxies:\n  - {name: N, type: naive, server: n.example.com, port: 443, username: u, password: p}\n  - {name: S, type: snell, server: s.example.com, port: 443, psk: a-long-enough-psk, version: 6}\n';
    const kept = async (v?: string) => {
      const r = await e.convert({ input, target: 'sing-box', options: v ? { sing_box_version: v } : {} });
      return r.nodes.filter((n) => n.keptByTarget).map((n) => n.name);
    };
    expect(await kept()).toEqual([]);
    expect(await kept('1.13')).toEqual(['N']);
    expect(await kept('1.14')).toEqual(['N', 'S']);
    await expect(e.convert({ input, target: 'sing-box', options: { sing_box_version: '1.11' } })).rejects.toBeInstanceOf(EngineError);
  });

  it('writes NaiveProxy for mihomo only from 1.19.36', async () => {
    const e = await engine();
    const input = 'proxies:\n  - {name: N, type: naive, server: n.example.com, port: 443, username: u, password: p}\n';
    const kept = async (v?: string) => {
      const r = await e.convert({ input, target: 'mihomo', options: v ? { mihomo_version: v } : {} });
      return r.nodes.filter((n) => n.keptByTarget).map((n) => n.name);
    };
    expect(await kept()).toEqual([]);
    expect(await kept('1.19.36')).toEqual(['N']);
    await expect(e.convert({ input, target: 'mihomo', options: { mihomo_version: '1.19.20' } })).rejects.toBeInstanceOf(EngineError);
  });

  it.skipIf(!process.env.SUBMORPH_BIN)('matches the CLI byte for byte on every sample and target', async () => {
    const e = await engine();
    for (const f of sampleFiles) {
      const input = readFileSync(join(SAMPLES, f), 'utf8');
      for (const t of TARGETS) {
        const cli = execFileSync(process.env.SUBMORPH_BIN!, ['-t', t.id, '--diagnostics', 'none', join(SAMPLES, f)], { encoding: 'utf8', maxBuffer: 1 << 28 });
        const r = await e.convert({ input, target: t.id });
        expect(r.output, `${f} -> ${t.id}`).toBe(cli);
      }
    }
  });
});

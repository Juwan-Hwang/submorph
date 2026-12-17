/**
 * The real engine: submorph compiled to WebAssembly (crates/submorph-wasm),
 * built into ./pkg by scripts/build-wasm.sh. Runs inside the conversion
 * worker. The Rust side returns JSON strings; this file only decodes them.
 */
import {
  EngineError,
  TARGETS,
  type ConvertRequest,
  type ConvertResult,
  type Engine,
  type EngineErrorCode,
  type MatrixResult,
  type OptionSpec,
  type TargetInfo,
} from '../engine';

/** The functions wasm-bindgen generates in pkg/submorph_wasm.js. */
export interface WasmExports {
  default(init?: { module_or_path?: RequestInfo | URL | Response | BufferSource | WebAssembly.Module }): Promise<unknown>;
  initSync(init: { module: BufferSource | WebAssembly.Module }): unknown;
  convert(input: string, target: string, optionsJson: string): string;
  matrix(input: string, optionsJson: string): string;
  targets(): string;
  options(): string;
  version(): string;
}

type Reply<T> = { ok: true; result: T } | { ok: false; code: EngineErrorCode; message: string };

/** A trap inside the module (a Rust panic): the instance must not be reused. */
export class EngineCrashed extends EngineError {
  constructor(message: string) {
    super('internal', `engine crashed: ${message}`);
  }
}

export class WasmEngine implements Engine {
  readonly kind = 'wasm' as const;
  readonly version: string;
  private readonly specs: OptionSpec[];
  private crashed = false;

  /** `mod` must already be initialised (default() or initSync() called). */
  constructor(private readonly mod: WasmExports) {
    this.version = mod.version();
    this.specs = JSON.parse(mod.options()) as OptionSpec[];
    const ids = (JSON.parse(mod.targets()) as { id: string; fileExt: string }[]).map((t) => `${t.id}.${t.fileExt}`);
    const want = TARGETS.map((t) => `${t.id}.${t.fileExt}`);
    if (ids.join() !== want.join()) throw new Error(`wasm targets ${ids.join()} differ from the UI's ${want.join()}`);
  }

  private call<T>(f: () => string): T {
    if (this.crashed) throw new EngineCrashed('a previous conversion crashed the engine');
    let raw: string;
    try {
      raw = f();
    } catch (e) {
      this.crashed = true;
      throw new EngineCrashed(e instanceof Error ? e.message : String(e));
    }
    const r = JSON.parse(raw) as Reply<T>;
    if (!r.ok) throw new EngineError(r.code, r.message);
    return r.result;
  }

  async convert(req: ConvertRequest): Promise<ConvertResult> {
    const opts = JSON.stringify(req.options ?? {});
    return this.call<ConvertResult>(() => this.mod.convert(req.input, req.target, opts));
  }

  async matrix(req: Omit<ConvertRequest, 'target'>): Promise<MatrixResult> {
    const opts = JSON.stringify({ ...req.options, strict: false });
    return this.call<MatrixResult>(() => this.mod.matrix(req.input, opts));
  }

  targets(): TargetInfo[] {
    return [...TARGETS];
  }

  options(): OptionSpec[] {
    return this.specs;
  }
}

/** The generated module, or undefined when the page was built without it. */
const modules = import.meta.glob<WasmExports>('./pkg/submorph_wasm.js');

/** Loads and instantiates the wasm engine; throws when it is missing or fails. */
export async function loadWasmEngine(): Promise<WasmEngine> {
  const load = modules['./pkg/submorph_wasm.js'];
  if (!load) throw new Error('this build does not include the WebAssembly engine');
  const mod = await load();
  await mod.default();
  return new WasmEngine(mod);
}

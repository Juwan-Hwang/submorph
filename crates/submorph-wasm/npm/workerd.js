// Cloudflare Workers (workerd): Wrangler bundles the .wasm import as a
// compiled module, instantiated on import; init() is a no-op.
import wasmModule from './wasm/submorph_wasm_bg.wasm';
import { initSync } from './wasm/submorph_wasm.js';
import { markReady } from './core.js';

export { SubmorphError, convert, matrix, targets, version } from './core.js';

initSync({ module: wasmModule });
markReady();

export function init() {
  return Promise.resolve();
}

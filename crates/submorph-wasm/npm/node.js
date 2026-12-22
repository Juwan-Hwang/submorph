// Node.js, Bun and Deno: the module is read from disk and instantiated on
// import, so the functions work right away; init() is a no-op.
import { readFileSync } from 'node:fs';
import { initSync } from './wasm/submorph_wasm.js';
import { markReady } from './core.js';

export { SubmorphError, convert, matrix, targets, version } from './core.js';

initSync({ module: readFileSync(new URL('./wasm/submorph_wasm_bg.wasm', import.meta.url)) });
markReady();

export function init() {
  return Promise.resolve();
}

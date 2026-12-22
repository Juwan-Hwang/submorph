// Browsers, bundlers and Deno: the module is fetched next to this file
// (or from `source`) when init() is called.
import load from './wasm/submorph_wasm.js';
import { markReady } from './core.js';

export { SubmorphError, convert, matrix, targets, version } from './core.js';

let pending;

export function init(source) {
  pending ??= load(source === undefined ? undefined : { module_or_path: source }).then(() => {
    markReady();
  });
  return pending;
}

// The JavaScript API of submorph, shared by every entry point. The entry
// points (index.js, node.js, workerd.js) only differ in how they load the
// WebAssembly module; this file turns its JSON strings into objects.
import * as raw from './wasm/submorph_wasm.js';

let state = 'loading';

/** Called by an entry point once the module is instantiated. */
export function markReady() {
  if (state === 'loading') state = 'ready';
}

/** Thrown when a call produced nothing at all. */
export class SubmorphError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SubmorphError';
    this.code = code;
  }
}

function call(f) {
  if (state === 'loading') {
    throw new SubmorphError('not-initialized', 'submorph is not initialized yet: await init() first');
  }
  if (state === 'crashed') {
    throw new SubmorphError('internal', 'a previous call crashed the WebAssembly module; load submorph again');
  }
  let text;
  try {
    text = f();
  } catch (e) {
    // A trap (a Rust panic): the instance must not be used again.
    state = 'crashed';
    throw new SubmorphError('internal', `submorph crashed: ${e instanceof Error ? e.message : String(e)}`);
  }
  return text;
}

function reply(text) {
  const r = JSON.parse(text);
  if (!r.ok) throw new SubmorphError(r.code, r.message);
  return r.result;
}

function optionsJson(options) {
  if (options == null) return '';
  if (typeof options !== 'object') throw new TypeError('options must be an object');
  const o = {};
  if (options.addDefaults !== undefined) o.add_defaults = options.addDefaults;
  if (options.strict !== undefined) o.strict = options.strict;
  if (options.singBoxVersion !== undefined) o.sing_box_version = String(options.singBoxVersion);
  if (options.mihomoVersion !== undefined) o.mihomo_version = String(options.mihomoVersion);
  if (options.xrayVersion !== undefined) o.xray_version = String(options.xrayVersion);
  if (options.ruleProviders !== undefined) o.providers = options.ruleProviders;
  if (options.proxyProviders !== undefined) o.proxy_providers = options.proxyProviders;
  return JSON.stringify(o);
}

export function convert(input, target, options) {
  if (typeof input !== 'string') throw new TypeError('input must be a string');
  if (typeof target !== 'string') throw new TypeError('target must be a string');
  const opts = optionsJson(options);
  return reply(call(() => raw.convert(input, target, opts)));
}

export function matrix(input, options) {
  if (typeof input !== 'string') throw new TypeError('input must be a string');
  const opts = optionsJson({ ...options, strict: false });
  return reply(call(() => raw.matrix(input, opts)));
}

export function targets() {
  return JSON.parse(call(() => raw.targets()));
}

export function version() {
  return call(() => raw.version());
}

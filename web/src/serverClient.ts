/**
 * Server mode: links to a self-hosted `submorph serve` instance.
 * The browser never fetches remote subscriptions itself (CORS); a server you
 * run does, and clients subscribe to its /sub endpoint.
 */
import type { Options, TargetId } from './engine';

export class ServerLinkError extends Error {
  constructor(
    public readonly code: 'bad-base' | 'bad-source' | 'unavailable',
    message: string,
  ) {
    super(message);
    this.name = 'ServerLinkError';
  }
}

function normaliseBase(base: string): URL {
  let u: URL;
  try {
    u = new URL(base.trim());
  } catch {
    throw new ServerLinkError('bad-base', 'server address must be a full http(s) URL');
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new ServerLinkError('bad-base', 'server address must use http or https');
  u.search = '';
  u.hash = '';
  if (!u.pathname.endsWith('/')) u.pathname += '/';
  return u;
}

export function isHttpUrl(s: string): boolean {
  try {
    const u = new URL(s.trim());
    return u.protocol === 'https:' || u.protocol === 'http:';
  } catch {
    return false;
  }
}

/** `<base>/sub?target=<id>&url=<source>` plus boolean options that differ from defaults. */
export function subLink(base: string, target: TargetId, source: string, options: Options = {}): string {
  if (!isHttpUrl(source)) throw new ServerLinkError('bad-source', 'subscription must be an http(s) URL');
  const u = new URL('sub', normaliseBase(base));
  u.searchParams.set('target', target);
  u.searchParams.set('url', source.trim());
  if (options.strict === true) u.searchParams.set('strict', '1');
  if (options.add_defaults === false) u.searchParams.set('add_defaults', '0');
  return u.toString();
}

/**
 * SHORT-LINK STUB. The server has no short-link endpoint yet; this keeps the
 * call site stable and reports unavailability until it does.
 */
export async function shortLink(_base: string, _long: string): Promise<string> {
  throw new ServerLinkError('unavailable', 'short links are not available on this server yet');
}

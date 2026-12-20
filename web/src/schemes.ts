/**
 * One-tap import links ("URL schemes") for each client.
 * Every builder takes the remote config URL the client should download and a
 * display name. Sources for each scheme are listed in docs/web.md.
 */
import type { TargetId } from './engine';

export interface ImportLink {
  target: TargetId;
  /** Client name shown on the button. */
  client: string;
  href: string;
  /** True when the scheme is community-documented rather than by the vendor. */
  unofficial?: boolean;
}

const enc = encodeURIComponent;

/** URL-safe base64 of UTF-8 text without padding. */
export function b64urlNoPad(s: string): string {
  let bin = '';
  for (const b of new TextEncoder().encode(s)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export const singBoxLink = (url: string, name: string) => `sing-box://import-remote-profile?url=${enc(url)}#${enc(name)}`;
export const surgeLink = (url: string) => `surge:///install-config?url=${enc(url)}`;
export const stashLink = (url: string) => `stash://install-config?url=${enc(url)}`;
export const loonLink = (url: string) => `loon://import?sub=${enc(url)}`;
export const clashLink = (url: string) => `clash://install-config?url=${enc(url)}`;
export const egernLink = (url: string, name: string) => `egern:/profiles/new?name=${enc(name)}&url=${enc(url)}`;

export function quantumultXLink(url: string, name: string): string {
  const resource = JSON.stringify({ server_remote: [`${url}, tag=${name}`] });
  return `quantumult-x:///add-resource?remote-resource=${enc(resource)}`;
}

/** Community-documented; Shadowrocket has no official scheme reference. */
export const shadowrocketLink = (url: string, name: string) => `shadowrocket://add/sub://${b64urlNoPad(url)}?remark=${enc(name)}`;

/**
 * The import link for a target, or null when the client has no scheme
 * (Surfboard, Xray JSON, V2Ray-style lists and plain URI lists are copied or scanned instead).
 */
export function importLink(target: TargetId, url: string, name: string): ImportLink | null {
  switch (target) {
    case 'mihomo':
      return { target, client: 'Clash Verge / mihomo', href: clashLink(url) };
    case 'clash':
      return { target, client: 'Clash', href: clashLink(url) };
    case 'sing-box':
      return { target, client: 'sing-box', href: singBoxLink(url, name) };
    case 'stash':
      return { target, client: 'Stash', href: stashLink(url) };
    case 'surge':
      return { target, client: 'Surge', href: surgeLink(url) };
    case 'quantumultx':
      return { target, client: 'Quantumult X', href: quantumultXLink(url, name) };
    case 'loon':
      return { target, client: 'Loon', href: loonLink(url) };
    case 'shadowrocket':
      return { target, client: 'Shadowrocket', href: shadowrocketLink(url, name), unofficial: true };
    case 'egern':
      return { target, client: 'Egern', href: egernLink(url, name) };
    default:
      return null;
  }
}

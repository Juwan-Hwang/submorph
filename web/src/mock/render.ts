/**
 * MOCK RENDERER — plausible output in each target's syntax.
 * Credentials are never known to the mock scanner and are written as
 * `<elided>`; the real engine writes the user's actual fields.
 */
import type { TargetInfo } from '../engine';
import type { RawNode } from './parse';

const E = '<elided>';
const UUID = '00000000-0000-0000-0000-000000000000';

export interface RenderOpts {
  addDefaults: boolean;
}

const hostOf = (n: RawNode) => n.server ?? 'example.com';
const portOf = (n: RawNode) => n.port ?? 443;
const yq = (s: string) => (/^[\w.-]+$/.test(s) ? s : JSON.stringify(s));

function header(t: TargetInfo, comment: string): string {
  return `${comment} MOCK OUTPUT for ${t.name} — produced by the UI mock engine, not by submorph.\n${comment} Credentials are elided.\n`;
}

const SB_TYPE: Record<string, string> = { ss: 'shadowsocks', socks: 'socks' };

/* ---------- Clash family (mihomo, Clash, Stash) ---------- */
function clashProxy(n: RawNode): string {
  const f: string[] = [`name: ${yq(n.name)}`, `type: ${n.protocol}`, `server: ${yq(hostOf(n))}`, `port: ${portOf(n)}`];
  switch (n.protocol) {
    case 'ss':
      f.push(`cipher: ${n.cipher ?? 'aes-128-gcm'}`, `password: "${E}"`);
      break;
    case 'ssr':
      f.push('cipher: aes-256-cfb', `password: "${E}"`, 'obfs: plain', 'protocol: origin');
      break;
    case 'vmess':
    case 'vless':
      f.push(`uuid: ${UUID}`, ...(n.protocol === 'vmess' ? ['alterId: 0', 'cipher: auto'] : []), 'tls: true');
      break;
    case 'socks':
    case 'http':
      f.push(`username: ${E}`, `password: "${E}"`);
      break;
    case 'tuic':
      f.push(`uuid: ${UUID}`, `password: "${E}"`);
      break;
    case 'wireguard':
      f.push(`private-key: "${E}"`, `public-key: "${E}"`, 'ip: 10.0.0.2');
      break;
    default:
      f.push(`password: "${E}"`);
  }
  if (n.network) f.push(`network: ${n.network}`);
  return `  - { ${f.join(', ')} }`;
}

function clash(t: TargetInfo, nodes: RawNode[]): string {
  const names = nodes.map((n) => `      - ${yq(n.name)}`).join('\n');
  return `${header(t, '#')}mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
proxies:
${nodes.map(clashProxy).join('\n')}
proxy-groups:
  - name: Proxy
    type: select
    proxies:
${names || '      - DIRECT'}
rules:
  - DOMAIN-SUFFIX,local,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
`;
}

/* ---------- sing-box ---------- */
function singbox(nodes: RawNode[]): string {
  const outbounds: Record<string, unknown>[] = nodes.map((n) => {
    const o: Record<string, unknown> = { type: SB_TYPE[n.protocol] ?? n.protocol, tag: n.name, server: hostOf(n), server_port: portOf(n) };
    if (n.protocol === 'vmess' || n.protocol === 'vless' || n.protocol === 'tuic') o.uuid = UUID;
    if (n.protocol === 'ss') o.method = n.cipher ?? 'aes-128-gcm';
    if (!['vmess', 'vless'].includes(n.protocol)) o.password = E;
    if (n.network && n.network !== 'tcp') o.transport = { type: n.network };
    return o;
  });
  const cfg = {
    log: { level: 'info' },
    inbounds: [{ type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: 2080 }],
    outbounds: [
      { type: 'selector', tag: 'Proxy', outbounds: nodes.length ? nodes.map((n) => n.name) : ['direct'] },
      ...outbounds,
      { type: 'direct', tag: 'direct' },
    ],
    route: { rules: [{ action: 'sniff' }, { ip_is_private: true, outbound: 'direct' }], final: 'Proxy' },
    _comment: 'MOCK OUTPUT — produced by the UI mock engine, not by submorph. Credentials are elided.',
  };
  return JSON.stringify(cfg, null, 2) + '\n';
}

/* ---------- Xray-core ---------- */
const XRAY_TYPE: Record<string, string> = { ss: 'shadowsocks', hysteria2: 'hysteria' };

function xray(nodes: RawNode[]): string {
  const outbounds: Record<string, unknown>[] = nodes.map((n) => {
    const settings: Record<string, unknown> = { address: hostOf(n), port: portOf(n) };
    if (n.protocol === 'vmess' || n.protocol === 'vless') settings.id = UUID;
    else if (n.protocol === 'ss') Object.assign(settings, { method: n.cipher ?? 'aes-128-gcm', password: E });
    else settings.password = E;
    const o: Record<string, unknown> = { tag: n.name, protocol: XRAY_TYPE[n.protocol] ?? n.protocol, settings };
    if (n.network && n.network !== 'tcp') o.streamSettings = { network: n.network };
    return o;
  });
  const cfg = {
    log: { loglevel: 'warning' },
    inbounds: [{ tag: 'mixed-in', protocol: 'mixed', listen: '127.0.0.1', port: 7890, settings: { udp: true } }],
    outbounds: [...outbounds, { protocol: 'freedom', tag: 'DIRECT' }],
    routing: {
      domainStrategy: 'IPOnDemand',
      rules: [
        { ip: ['geoip:private'], outboundTag: 'DIRECT' },
        nodes.length ? { network: 'tcp,udp', outboundTag: nodes[0].name } : { network: 'tcp,udp', outboundTag: 'DIRECT' },
      ],
    },
    _comment: 'MOCK OUTPUT — produced by the UI mock engine, not by submorph. Credentials are elided.',
  };
  return JSON.stringify(cfg, null, 2) + '\n';
}

/* ---------- Surge-like INI (Surge, Surfboard, Shadowrocket) ---------- */
const SURGE_TYPE: Record<string, string> = { socks: 'socks5', ss: 'ss' };

function surgeLine(n: RawNode): string {
  const parts = [SURGE_TYPE[n.protocol] ?? n.protocol, hostOf(n), String(portOf(n))];
  if (n.protocol === 'ss') parts.push(`encrypt-method=${n.cipher ?? 'aes-128-gcm'}`, `password=${E}`);
  else if (n.protocol === 'vmess' || n.protocol === 'vless') parts.push(`username=${UUID}`, 'tls=true');
  else parts.push(`password=${E}`);
  if (n.network === 'ws') parts.push('ws=true');
  return `${n.name} = ${parts.join(', ')}`;
}

function surgeLike(t: TargetInfo, nodes: RawNode[]): string {
  const names = nodes.map((n) => n.name).join(', ') || 'DIRECT';
  return `${header(t, '#')}[General]
loglevel = notify
dns-server = system
skip-proxy = 127.0.0.1, 192.168.0.0/16, localhost, *.local

[Proxy]
${nodes.map(surgeLine).join('\n')}

[Proxy Group]
Proxy = select, ${names}

[Rule]
GEOIP,CN,DIRECT
FINAL,Proxy
`;
}

/* ---------- Quantumult X ---------- */
const QX_TYPE: Record<string, string> = { ss: 'shadowsocks', socks: 'socks5' };

function qx(t: TargetInfo, nodes: RawNode[]): string {
  const lines = nodes.map((n) => {
    const kv = [`${QX_TYPE[n.protocol] ?? n.protocol}=${hostOf(n)}:${portOf(n)}`];
    if (n.protocol === 'ss' || n.protocol === 'ssr') kv.push(`method=${n.cipher ?? 'aes-128-gcm'}`, `password=${E}`);
    else if (n.protocol === 'vmess' || n.protocol === 'vless') kv.push('method=none', `password=${UUID}`);
    else kv.push(`password=${E}`);
    if (n.network === 'ws') kv.push('obfs=wss');
    kv.push(`tag=${n.name}`);
    return kv.join(', ');
  });
  return `${header(t, ';')}[general]
network_check_url=http://www.gstatic.com/generate_204

[policy]
static=Proxy, ${nodes.map((n) => n.name).join(', ') || 'direct'}

[server_local]
${lines.join('\n')}

[filter_local]
geoip, cn, direct
final, Proxy
`;
}

/* ---------- Loon ---------- */
const LOON_TYPE: Record<string, string> = { ss: 'Shadowsocks', ssr: 'ShadowsocksR', vmess: 'vmess', vless: 'VLESS', trojan: 'trojan', hysteria2: 'Hysteria2', wireguard: 'WireGuard', http: 'http', socks: 'socks5' };

function loon(t: TargetInfo, nodes: RawNode[]): string {
  const lines = nodes.map((n) => {
    const p = [LOON_TYPE[n.protocol] ?? n.protocol, hostOf(n), String(portOf(n))];
    if (n.protocol === 'ss' || n.protocol === 'ssr') p.push(n.cipher ?? 'aes-128-gcm', `"${E}"`);
    else if (n.protocol === 'vmess' || n.protocol === 'vless') p.push(...(n.protocol === 'vmess' ? ['auto'] : []), `"${UUID}"`);
    else p.push(`"${E}"`);
    return `${n.name} = ${p.join(',')}`;
  });
  return `${header(t, '#')}[General]
skip-proxy = 192.168.0.0/16,localhost,*.local

[Proxy]
${lines.join('\n')}

[Proxy Group]
Proxy = select,${nodes.map((n) => n.name).join(',') || 'DIRECT'}

[Rule]
GEOIP,CN,DIRECT
FINAL,Proxy
`;
}

/* ---------- Egern ---------- */
function egern(t: TargetInfo, nodes: RawNode[]): string {
  const items = nodes.map((n) => {
    const kind = n.protocol === 'ss' ? 'shadowsocks' : n.protocol;
    const extra = n.protocol === 'vmess' || n.protocol === 'vless' ? `user_id: ${UUID}` : `password: "${E}"`;
    return `  - ${kind}:\n      name: ${yq(n.name)}\n      server: ${yq(hostOf(n))}\n      port: ${portOf(n)}\n      ${extra}`;
  });
  return `${header(t, '#')}proxies:
${items.join('\n')}
policy_groups:
  - select:
      name: Proxy
      policies:
${nodes.map((n) => `        - ${yq(n.name)}`).join('\n') || '        - DIRECT'}
rules:
  - geoip:
      match: CN
      policy: DIRECT
  - default:
      policy: Proxy
`;
}

/* ---------- Links ---------- */
function linkOf(n: RawNode): string {
  if (n.uri) return n.uri.replace(/\/\/[^@/]*@/, `//${encodeURIComponent(E)}@`);
  const scheme = n.protocol === 'socks' ? 'socks5' : n.protocol;
  return `${scheme}://${encodeURIComponent(E)}@${hostOf(n)}:${portOf(n)}#${encodeURIComponent(n.name)}`;
}

function utf8b64(s: string): string {
  let bin = '';
  for (const b of new TextEncoder().encode(s)) bin += String.fromCharCode(b);
  return btoa(bin);
}

export function render(t: TargetInfo, nodes: RawNode[], _opts: RenderOpts): string {
  switch (t.id) {
    case 'mihomo':
    case 'clash':
    case 'stash':
      return clash(t, nodes);
    case 'sing-box':
      return singbox(nodes);
    case 'xray':
      return xray(nodes);
    case 'surge':
    case 'surfboard':
    case 'shadowrocket':
      return surgeLike(t, nodes);
    case 'quantumultx':
      return qx(t, nodes);
    case 'loon':
      return loon(t, nodes);
    case 'egern':
      return egern(t, nodes);
    case 'v2ray':
      return utf8b64(nodes.map(linkOf).join('\n'));
    case 'uri':
      return nodes.map(linkOf).join('\n') + (nodes.length ? '\n' : '');
  }
}

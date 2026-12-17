#!/usr/bin/env python3
"""Probes Clash Premium 2023.08.17 (and Clash v1.18.0) with minimal configs.

Each probe is one small config that uses a single proxy type, cipher,
plugin, transport, rule type, DNS server form, TUN stack, group setting or
rule-provider setting. It is loaded with `-t` in both cores, and converted
with `submorph -t clash` to see whether submorph keeps the item or drops it
with a diagnostic. A probe is a gap when Premium loads it and submorph drops
it, or when submorph keeps it and Premium refuses it.

Note: both cores ignore keys they do not know and check some values (keys,
certificates) only when a proxy dials, so `-t` proves that a type, an enum
value or a rule type is accepted, not that a field is used. Field names were
taken from Premium's struct tags (`proxy:"..."`) instead. The `control`
probes show which kinds of value `-t` does not check at all (SS plugin
names, transport names, TUN stack, DNS host names): a "yes" for such a
value says nothing.

Uses clash_load.py for the cores, the mmdb and the loopback provider server.
  python3 bench/clash_probe.py         (reruns itself offline in `unshare -rn`)
Writes bench/out/clash_probe.json and bench/out/clash_probe.md.
"""
import json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run  # noqa: E402
import clash_load as cl  # noqa: E402

SUBMORPH = os.environ.get('SUBMORPH') or os.path.join(
    os.environ.get('CARGO_TARGET_DIR') or os.path.join(os.path.dirname(HERE), 'target'), 'debug', 'submorph')

S = 'a.example.com'
UUID = '11111111-2222-3333-4444-555555555555'
WG_KEY = 'eCtXsJZ27+4PbhDkHnB923tkUn2Gj59wZw5wFA75MnU='
P1 = {'name': 'p1', 'type': 'trojan', 'server': S, 'port': 443, 'password': 'p'}


def ss(cipher='aes-128-gcm', **kw):
    return {'name': 'x', 'type': 'ss', 'server': S, 'port': 1, 'cipher': cipher, 'password': 'p', **kw}


def vmess(**kw):
    return {'name': 'x', 'type': 'vmess', 'server': S, 'port': 443, 'uuid': UUID, 'alterId': 0, 'cipher': 'auto', **kw}


def trojan(**kw):
    return {'name': 'x', 'type': 'trojan', 'server': S, 'port': 443, 'password': 'p', **kw}


PROXIES = {
    'type hysteria': {'name': 'x', 'type': 'hysteria', 'server': S, 'port': 1, 'auth-str': 'a', 'up': '10 Mbps', 'down': '50 Mbps'},
    'type hysteria2': {'name': 'x', 'type': 'hysteria2', 'server': S, 'port': 1, 'password': 'p'},
    'type tuic': {'name': 'x', 'type': 'tuic', 'server': S, 'port': 1, 'uuid': UUID, 'password': 'p'},
    'type vless': {'name': 'x', 'type': 'vless', 'server': S, 'port': 1, 'uuid': UUID},
    'type ssh': {'name': 'x', 'type': 'ssh', 'server': S, 'port': 22, 'username': 'u', 'password': 'p'},
    'type mieru': {'name': 'x', 'type': 'mieru', 'server': S, 'port': 1, 'transport': 'TCP', 'username': 'u', 'password': 'p'},
    'type anytls': {'name': 'x', 'type': 'anytls', 'server': S, 'port': 1, 'password': 'p'},
    'type wireguard': {'name': 'x', 'type': 'wireguard', 'server': S, 'port': 1, 'ip': '172.16.0.2', 'private-key': WG_KEY, 'public-key': WG_KEY},
    'snell v1': {'name': 'x', 'type': 'snell', 'server': S, 'port': 1, 'psk': 'p', 'version': 1},
    'snell v2': {'name': 'x', 'type': 'snell', 'server': S, 'port': 1, 'psk': 'p', 'version': 2},
    'snell v3': {'name': 'x', 'type': 'snell', 'server': S, 'port': 1, 'psk': 'p', 'version': 3},
    'snell v4': {'name': 'x', 'type': 'snell', 'server': S, 'port': 1, 'psk': 'p', 'version': 4},
    'snell obfs tls': {'name': 'x', 'type': 'snell', 'server': S, 'port': 1, 'psk': 'p', 'version': 3, 'obfs-opts': {'mode': 'tls', 'host': 'b.com'}},
    'socks5 tls': {'name': 'x', 'type': 'socks5', 'server': S, 'port': 1, 'tls': True},
    'http tls': {'name': 'x', 'type': 'http', 'server': S, 'port': 1, 'tls': True},
}
for c in ['chacha20', 'chacha20-ietf', 'xchacha20', 'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305',
          'dummy', 'none', 'plain', 'rc4-md5', 'aes-128-ctr', 'aes-256-cfb', 'aead_aes_128_gcm',
          '2022-blake3-aes-128-gcm', '2022-blake3-chacha20-poly1305']:
    PROXIES[f'ss cipher {c}'] = ss(c, **({'password': 'AAAAAAAAAAAAAAAAAAAAAA=='} if c.startswith('2022') else {}))
PROXIES.update({
    'ss plugin obfs http': ss(plugin='obfs', **{'plugin-opts': {'mode': 'http', 'host': 'b.com'}}),
    'ss plugin obfs tls': ss(plugin='obfs', **{'plugin-opts': {'mode': 'tls', 'host': 'b.com'}}),
    'ss plugin v2ray-plugin ws tls mux': ss(plugin='v2ray-plugin', **{'plugin-opts': {'mode': 'websocket', 'tls': True, 'mux': True, 'host': 'b.com', 'path': '/'}}),
    'ss plugin v2ray-plugin quic': ss(plugin='v2ray-plugin', **{'plugin-opts': {'mode': 'quic'}}),
    'ss plugin shadow-tls': ss(plugin='shadow-tls', **{'plugin-opts': {'host': 'b.com', 'password': 'q', 'version': 3}}),
    'ss plugin restls': ss(plugin='restls', **{'plugin-opts': {'host': 'b.com', 'password': 'q', 'version-hint': 'tls13'}}),
    'ss plugin gost-plugin': ss(plugin='gost-plugin', **{'plugin-opts': {'mode': 'websocket'}}),
    'vmess cipher zero': vmess(cipher='zero'),
    'vmess cipher none': vmess(cipher='none'),
    'vmess cipher chacha20-poly1305': vmess(cipher='chacha20-poly1305'),
    'vmess ws': vmess(network='ws', **{'ws-opts': {'path': '/', 'headers': {'Host': 'b.com'}}}),
    'vmess h2 tls': vmess(network='h2', tls=True, **{'h2-opts': {'host': ['b.com'], 'path': '/'}}),
    'vmess grpc tls': vmess(network='grpc', tls=True, servername='b.com', **{'grpc-opts': {'grpc-service-name': 'g'}}),
    'vmess http': vmess(network='http', **{'http-opts': {'method': 'GET', 'path': ['/'], 'headers': {'Host': ['b.com']}}}),
    'vmess httpupgrade': vmess(network='httpupgrade'),
    'trojan ws': trojan(network='ws', **{'ws-opts': {'path': '/'}}),
    'trojan grpc': trojan(network='grpc', **{'grpc-opts': {'grpc-service-name': 'g'}}),
    'trojan h2': trojan(network='h2', **{'h2-opts': {'host': ['b.com']}}),
    'ssr tls1.2_ticket_auth auth_chain_a': {'name': 'x', 'type': 'ssr', 'server': S, 'port': 1, 'cipher': 'aes-256-cfb', 'password': 'p', 'obfs': 'tls1.2_ticket_auth', 'protocol': 'auth_chain_a'},
    'ssr cipher chacha20-ietf': {'name': 'x', 'type': 'ssr', 'server': S, 'port': 1, 'cipher': 'chacha20-ietf', 'password': 'p', 'obfs': 'plain', 'protocol': 'origin'},
})

RULES = ['DOMAIN,b.com', 'DOMAIN-SUFFIX,b.com', 'DOMAIN-KEYWORD,b', 'GEOIP,CN', 'IP-CIDR,1.0.0.0/8,no-resolve',
         'IP-CIDR6,2001:db8::/32', 'SRC-IP-CIDR,192.168.0.0/16', 'SRC-PORT,80', 'DST-PORT,443', 'DST-PORT,80-90',
         'DST-PORT,80/443', 'PROCESS-NAME,curl', 'PROCESS-PATH,/usr/bin/curl', 'IP-ASN,13335', 'NETWORK,udp',
         'UID,1000', 'IN-TYPE,HTTP', 'IN-PORT,7890', 'IN-USER,u', 'IN-NAME,in', 'INBOUND-PORT,7890', 'GEOSITE,cn',
         'DOMAIN-REGEX,^b\\.com$', 'DOMAIN-WILDCARD,*.b.com', 'PROCESS-NAME-REGEX,cur.*', 'SRC-GEOIP,CN', 'IP-SUFFIX,1.0.0.1/8',
         'SRC-IP-ASN,13335', 'DSCP,4', 'AND,((DOMAIN,b.com),(NETWORK,UDP))', 'OR,((DOMAIN,b.com),(DOMAIN,c.com))',
         'NOT,((DOMAIN,b.com))', 'RULE-SET,rs', 'SCRIPT,quic']

DNS_SERVERS = ['223.5.5.5', 'udp://223.5.5.5', 'tcp://223.5.5.5', 'tls://1.1.1.1:853', 'https://1.1.1.1/dns-query',
               'https://1.1.1.1/dns-query#h3=true', 'dhcp://en0', '8.8.8.8#en0', 'quic://1.1.1.1', 'system',
               'rcode://success', 'https://1.1.1.1/dns-query#p1']
DNS_OTHER = {
    'enhanced-mode fake-ip': {'enhanced-mode': 'fake-ip'},
    'enhanced-mode redir-host': {'enhanced-mode': 'redir-host'},
    'enhanced-mode normal': {'enhanced-mode': 'normal'},
    'nameserver-policy one': {'nameserver-policy': {'+.b.com': '1.1.1.1'}},
    'nameserver-policy list': {'nameserver-policy': {'+.b.com': ['1.1.1.1', '8.8.8.8']}},
    'nameserver-policy geosite': {'nameserver-policy': {'geosite:cn': '1.1.1.1'}},
    'fake-ip-filter geosite': {'enhanced-mode': 'fake-ip', 'fake-ip-filter': ['geosite:cn']},
    'fallback-filter': {'fallback': ['tls://1.1.1.1'], 'fallback-filter': {'geoip': True, 'geoip-code': 'CN', 'ipcidr': ['240.0.0.0/4'], 'domain': ['+.google.com']}},
}
TUN = ['system', 'gvisor', 'lwip', 'mixed']
# Probes whose value `-t` does not check (see the control probes): Premium's
# "yes" for them is not evidence, so they are never flagged as gaps.
UNCHECKED = {
    'ss plugin shadow-tls': 'plugin names are not checked',
    'ss plugin restls': 'plugin names are not checked',
    'ss plugin gost-plugin': 'plugin names are not checked',
    'vmess httpupgrade': 'transport names are not checked',
    'trojan h2': 'transport names are not checked',
    'stack lwip': 'TUN stacks are not checked',
    'stack mixed': 'TUN stacks are not checked',
    'nameserver system': 'read as a host name called "system"',
    'nameserver-policy geosite': 'read as a literal domain "geosite:cn"',
    'fake-ip-filter geosite': 'read as a literal domain "geosite:cn"',
}


def probes():
    """(category, name, config dict)"""
    base = {'proxies': [P1], 'rules': ['MATCH,DIRECT']}
    for n, p in PROXIES.items():
        yield 'proxy', n, {'proxies': [p], 'proxy-groups': [{'name': 'g', 'type': 'select', 'proxies': ['x']}], 'rules': ['MATCH,g']}
    for r in RULES:
        parts = r.split(',')
        if parts[-1] == 'no-resolve':
            line = ','.join(parts[:-1] + ['p1', 'no-resolve'])
        else:
            line = r + ',p1'
        c = {'proxies': [P1], 'rules': [line, 'MATCH,DIRECT']}
        if r.startswith('RULE-SET'):
            c['rule-providers'] = {'rs': {'type': 'http', 'behavior': 'domain', 'url': 'https://example.com/rs.yaml', 'path': './rs.yaml', 'interval': 86400}}
        if r.startswith('SCRIPT'):
            c['mode'] = 'script'
            c['script'] = {'shortcuts': {'quic': "network == 'udp' and dst_port == 443"}}
        yield 'rule', r, c
    for s in DNS_SERVERS:
        yield 'dns', f'nameserver {s}', {**base, 'dns': {'enable': True, 'nameserver': [s]}}
    for n, extra in DNS_OTHER.items():
        yield 'dns', n, {**base, 'dns': {'enable': True, 'nameserver': ['223.5.5.5'], **extra}}
    for st in TUN:
        yield 'tun', f'stack {st}', {**base, 'tun': {'enable': True, 'stack': st}}
    g = lambda **kw: {'proxies': [P1, {**P1, 'name': 'p2'}], 'proxy-groups': [{'name': 'g', 'proxies': ['p1', 'p2'], **kw}], 'rules': ['MATCH,g']}  # noqa: E731
    hc = {'url': 'https://www.gstatic.com/generate_204', 'interval': 300}
    yield 'group', 'relay', g(type='relay')
    yield 'group', 'load-balance consistent-hashing', g(type='load-balance', strategy='consistent-hashing', **hc)
    yield 'group', 'load-balance round-robin', g(type='load-balance', strategy='round-robin', **hc)
    yield 'group', 'load-balance sticky-sessions', g(type='load-balance', strategy='sticky-sessions', **hc)
    yield 'group', 'url-test tolerance', g(type='url-test', tolerance=50, lazy=True, **hc)
    yield 'group', 'select disable-udp', g(type='select', **{'disable-udp': True})
    pp = {'pp': {'type': 'http', 'url': 'https://example.com/pp.yaml', 'path': './pp.yaml', 'interval': 3600, 'filter': 'p'}}
    yield 'group', 'select use + filter', {'proxies': [P1], 'proxy-providers': pp, 'proxy-groups': [{'name': 'g', 'type': 'select', 'use': ['pp'], 'filter': 'pp'}], 'rules': ['MATCH,g']}
    rp = lambda **kw: {'proxies': [P1], 'rule-providers': {'rs': {'type': 'http', 'url': 'https://example.com/rs', 'path': './rs', 'interval': 86400, **kw}}, 'rules': ['RULE-SET,rs,p1', 'MATCH,DIRECT']}  # noqa: E731
    yield 'rule-provider', 'format yaml domain', rp(behavior='domain', format='yaml')
    yield 'rule-provider', 'format text classical', rp(behavior='classical', format='text')
    yield 'rule-provider', 'format mrs domain', rp(behavior='domain', format='mrs')
    yield 'rule-provider', 'type inline', {'proxies': [P1], 'rule-providers': {'rs': {'type': 'inline', 'behavior': 'domain', 'payload': ['+.b.com']}}, 'rules': ['RULE-SET,rs,p1', 'MATCH,DIRECT']}
    # controls: values `-t` does not check, so a "yes" above for the same
    # kind of value proves nothing
    yield 'control', 'ss plugin bogus', {'proxies': [ss(plugin='bogus')], 'rules': ['MATCH,x']}
    yield 'control', 'vmess network bogus', {'proxies': [vmess(network='bogus')], 'rules': ['MATCH,x']}
    yield 'control', 'trojan network bogus', {'proxies': [trojan(network='bogus')], 'rules': ['MATCH,x']}
    yield 'control', 'tun stack bogus', {**base, 'tun': {'enable': True, 'stack': 'bogus'}}
    yield 'control', 'dns nameserver bogus-host', {**base, 'dns': {'enable': True, 'nameserver': ['bogus-host']}}
    yield 'control', 'ss cipher bogus', {'proxies': [ss('bogus')], 'rules': ['MATCH,x']}
    yield 'control', 'rule type BOGUS', {'proxies': [P1], 'rules': ['BOGUS,x,p1', 'MATCH,DIRECT']}
    for m in ['rule', 'global', 'direct', 'script']:
        c = {**base, 'mode': m}
        if m == 'script':
            c['script'] = {'code': 'def main(ctx, metadata):\n  return "DIRECT"\n'}
        yield 'general', f'mode {m}', c


def submorph(cfg):
    """(status, note, output): status is 'dropped' when submorph drops the
    item with an Unsupported/FieldDropped error or warning, 'approx' when it
    keeps it changed with an Approximated warning, else 'kept'."""
    r = subprocess.run([SUBMORPH, '-t', 'clash', '--diagnostics', 'json'], input=json.dumps(cfg, ensure_ascii=False),
                       capture_output=True, text=True, timeout=60)
    try:
        diags = json.loads(r.stderr or '[]')
    except ValueError:
        return 'dropped', (r.stderr.strip().splitlines() or ['?'])[-1][:160], ''
    if r.returncode not in (0, 2) or not r.stdout.strip():
        return 'dropped', (r.stderr.strip().splitlines() or ['no output'])[-1][:160], ''
    loud = [d for d in diags if d.get('severity') in ('error', 'warning')]
    fmt = lambda d: f"{d.get('location')} {d.get('field') or ''}: {d.get('message')}"[:200]  # noqa: E731
    for d in loud:
        if str(d.get('kind')).lower() in ('unsupported', 'fielddropped', 'invalid'):
            return 'dropped', fmt(d), r.stdout
    for d in loud:
        return 'approx', fmt(d), r.stdout
    return 'kept', '', r.stdout


def main():
    rows = []
    for cat, name, cfg in probes():
        text = json.dumps(cfg, ensure_ascii=False)
        row = {'category': cat, 'probe': name}
        for core in cl.CORES:
            row[core], row[core + '_error'] = cl.check(core, text)
        row['submorph'], row['submorph_note'], out = submorph(cfg)
        # does submorph's own output load in Premium?
        row['submorph_out_premium'] = cl.check('premium', out)[0] if out.strip() else None
        rows.append(row)
        print(cat, name, row['premium'], row['clash'], row['submorph'], row['submorph_out_premium'], flush=True)
    json.dump(rows, open(os.path.join(HERE, 'out', 'clash_probe.json'), 'w'), indent=1, ensure_ascii=False)
    report(rows)


def report(rows):
    yn = lambda v: '—' if v is None else ('yes' if v else 'no')  # noqa: E731
    lines = ['# Clash Premium 2023.08.17 probes', '',
             'premium / clash 1.18: the minimal config loads with `-t`. submorph: kept, approx (kept with an Approximated warning) or dropped (with a diagnostic).',
             'out→premium: submorph\'s output for the probe loads in Premium. gap: Premium loads it but submorph drops it, or submorph\'s output fails in Premium; unchecked: `-t` does not check that kind of value, so Premium\'s yes is no evidence.', '',
             '| category | probe | premium | clash 1.18 | submorph keeps | out→premium | gap | Premium error / submorph note |',
             '|---|---|---|---|---|---|---|---|']
    for r in rows:
        gap = '' if r['category'] == 'control' else f"unchecked: {UNCHECKED[r['probe']]}" if r['probe'] in UNCHECKED else 'GAP' if (r['premium'] and r['submorph'] == 'dropped') or r['submorph_out_premium'] is False else ''
        note = r['premium_error'] or ''
        if r['submorph_note']:
            note = (note + ' / ' if note else '') + r['submorph_note']
        note = note.replace('|', '\\|')
        lines.append(f"| {r['category']} | `{r['probe']}` | {yn(r['premium'])} | {yn(r['clash'])} | {r['submorph']} | "
                     f"{yn(r['submorph_out_premium'])} | {gap} | {note} |")
    open(os.path.join(HERE, 'out', 'clash_probe.md'), 'w').write('\n'.join(lines) + '\n')
    print('wrote bench/out/clash_probe.md')


if __name__ == '__main__':
    if '--report' in sys.argv:
        report(json.load(open(os.path.join(HERE, 'out', 'clash_probe.json'))))
    elif '--lo-up' in sys.argv:
        run.lo_up()
        main()
    else:
        cl.ensure_mmdb()
        sys.exit(subprocess.run(['unshare', '-rn', '--', sys.executable, os.path.abspath(__file__), '--lo-up']).returncode)

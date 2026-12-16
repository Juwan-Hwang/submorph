#!/usr/bin/env python3
"""Scores the outputs bench/run.py left in bench/out/.

  python3 bench/score.py                  score bench/out/{offline,online}
  python3 bench/run.py --phase score      same

Writes bench/out/score.md (one markdown table per dimension) and
bench/out/score.json (every number behind them).

Dimensions (see docs/benchmark.md):
  load      every output loaded by sing-box 1.12.12 and 1.14.x (`check -c`)
            or mihomo (`-t -d <tmp> -f`); when a whole config fails, each node
            is also loaded on its own, so "usable nodes" is still meaningful.
  nodes     node and field retention against links.truth.json (links.*),
            full.yaml (full.*), singbox.json's own outbounds (singbox.json).
            Both targets are compared through one canonical field set, so a
            sing-box output is held to the same fields as a mihomo one.
  messy     messy.truth.json: valid nodes kept, invalid ones dropped.
  structure groups, rules and DNS servers of full.yaml / full.json /
            singbox.json kept, and how many were added (a template).
  errors    errors/*: refused (non-zero exit or no output) and the message
            mentions a keyword from errors.keywords.json.
  speed     large.* (5000 nodes): median seconds and peak RSS from speed.json,
            plus how many nodes the output holds.
  offline   runs that succeeded online but failed in the loopback-only run.

Content dimensions use the online run (each tool gets its network); speed and
offline use the offline run. Kernels come from $KERNELS (default
$CONVERTERS/bin): sing-box-1.12.12, sing-box, mihomo; mihomo's geodata
(GeoSite.dat, geoip.metadb) from $KERNELS/mihomo-geo, fetched once if missing.
"""
import base64, concurrent.futures as cf, hashlib, json, os, re, shutil, statistics, subprocess, sys, tempfile, urllib.parse
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, 'samples')
OUT = os.path.join(HERE, 'out')
CONV = os.environ.get('CONVERTERS') or os.path.join(os.path.dirname(os.path.dirname(HERE)), 'converters')
KERNELS = os.environ.get('KERNELS') or os.path.join(CONV, 'bin')
SB = {'sing-box 1.12': os.path.join(KERNELS, 'sing-box-1.12.12'), 'sing-box 1.14': os.path.join(KERNELS, 'sing-box')}
MIHOMO = os.path.join(KERNELS, 'mihomo')
GEO = os.environ.get('MIHOMO_GEO') or os.path.join(KERNELS, 'mihomo-geo')

sys.path.insert(0, HERE)
from run import TOOLS, CONTENT_SAMPLES, LARGE_SAMPLES  # noqa: E402

TOOL_ORDER = list(TOOLS)
NODE_ONLY = {'sub-store': 'converts nodes only (by design)',
             'configflow': 'runner wraps its nodes in one PROXY group; ConfigFlow itself converts nodes only'}

# ------------------------------------------------------------------ helpers


def load_doc(text):
    text = text.lstrip('\ufeff')
    try:
        return json.loads(text)
    except Exception:  # noqa: BLE001
        pass
    try:
        return yaml.safe_load(text)
    except Exception:  # noqa: BLE001
        return None


def lower(v):
    return str(v).strip().lower() if v is not None else None


def first(v):
    if isinstance(v, list):
        return v[0] if v else None
    return v


def host_of(v):
    v = first(v)
    return lower(v) if v else None


def split_ed(path):
    """'/ws?ed=2048' -> ('/ws', 2048)."""
    if not path:
        return path, None
    m = re.search(r'[?&]ed=(\d+)', path)
    if not m:
        return path, None
    p = re.sub(r'[?&]ed=\d+', '', path)
    return p or '/', int(m.group(1))


def mbps(v):
    if v is None:
        return None
    m = re.match(r'\s*([\d.]+)', str(v))
    return float(m.group(1)) if m else None


def ports_norm(v):
    if v is None:
        return None
    items = v if isinstance(v, list) else re.split(r'[,/]', str(v))
    return ','.join(sorted(str(i).strip().replace(':', '-') for i in items if str(i).strip()))


TYPE_MAP = {'ss': 'ss', 'shadowsocks': 'ss', 'ssr': 'ssr', 'shadowsocksr': 'ssr', 'vmess': 'vmess', 'vless': 'vless',
            'trojan': 'trojan', 'hysteria': 'hysteria', 'hysteria2': 'hysteria2', 'hy2': 'hysteria2', 'tuic': 'tuic',
            'anytls': 'anytls', 'wireguard': 'wireguard', 'wg': 'wireguard', 'socks5': 'socks', 'socks': 'socks',
            'http': 'http', 'https': 'http', 'ssh': 'ssh', 'mieru': 'mieru'}
GROUP_TYPES_SB = {'selector', 'urltest'}
NON_NODE_SB = {'selector', 'urltest', 'direct', 'block', 'dns'}
INHERENT_TLS = {'trojan', 'hysteria', 'hysteria2', 'tuic', 'anytls'}
SINGBOX_LACKS = {'ssr', 'mieru'}


def plugin_opts_str(s):
    d = {}
    for part in str(s or '').split(';'):
        if not part:
            continue
        k, _, v = part.partition('=')
        d[k.strip()] = v.strip() if v else True
    return d


def canon_clash(p):
    """Canonical fields of a Clash/Mihomo proxy."""
    t = TYPE_MAP.get(lower(p.get('type')), lower(p.get('type')))
    c = {'type': t, 'server': lower(p.get('server')), 'port': _int(p.get('port'))}
    for k_src, k in (('password', 'password'), ('uuid', 'uuid'), ('username', 'username'), ('flow', 'flow'),
                     ('private-key', 'private_key'), ('auth-str', 'auth'), ('auth_str', 'auth')):
        if p.get(k_src) not in (None, ''):
            c[k] = str(p[k_src])
    if t == 'wireguard':
        if p.get('public-key'):
            c['public_key'] = p['public-key']
        if p.get('ip'):
            c['ip'] = str(p['ip']).split('/')[0]
        if p.get('ipv6'):
            c['ipv6'] = lower(str(p['ipv6']).split('/')[0])
        if p.get('mtu'):
            c['mtu'] = _int(p['mtu'])
    if t in ('ss', 'ssr') and p.get('cipher'):
        c['cipher'] = lower(p['cipher'])
    if t == 'ssr':
        for k in ('protocol', 'protocol-param', 'obfs', 'obfs-param'):
            if p.get(k):
                c['ssr_' + k] = str(p[k])
    if p.get('ports'):
        c['ports'] = ports_norm(p['ports'])
    if t in ('hysteria', 'hysteria2'):
        if p.get('up'):
            c['up'] = mbps(p['up'])
        if p.get('down'):
            c['down'] = mbps(p['down'])
        if p.get('obfs'):
            c['obfs'] = lower(p['obfs'])
        if p.get('obfs-password'):
            c['obfs_password'] = p['obfs-password']
    if t == 'tuic':
        if p.get('congestion-controller'):
            c['congestion'] = lower(p['congestion-controller'])
        if p.get('udp-relay-mode'):
            c['udp_relay'] = lower(p['udp-relay-mode'])
    if t == 'ss' and p.get('plugin'):
        po = p.get('plugin-opts') or {}
        name = 'obfs' if lower(p['plugin']) in ('obfs', 'obfs-local', 'simple-obfs') else lower(p['plugin'])
        c['plugin'] = name
        if po.get('mode'):
            c['plugin_mode'] = lower(po['mode'])
        if po.get('host'):
            c['plugin_host'] = lower(po['host'])
        if po.get('path'):
            c['path'] = po['path']
    # transport
    net = lower(p.get('network')) or 'tcp'
    if net == 'ws' and (p.get('ws-opts') or {}).get('v2ray-http-upgrade'):
        net = 'httpupgrade'  # mihomo spells HTTPUpgrade as ws + v2ray-http-upgrade
    if net == 'h2':
        net = 'http'
    if net not in ('tcp', 'none'):
        c['network'] = net
    if net == 'ws':
        wo = p.get('ws-opts') or {}
        path = wo.get('path') or p.get('ws-path')
        hdr = wo.get('headers') or p.get('ws-headers') or {}
        path, ed = split_ed(path)
        if wo.get('max-early-data'):
            ed = _int(wo['max-early-data'])
        if path:
            c['path'] = path
        if ed:
            c['early_data'] = ed
        if hdr.get('Host') or hdr.get('host'):
            c['host'] = host_of(hdr.get('Host') or hdr.get('host'))
    elif net == 'grpc':
        go = p.get('grpc-opts') or {}
        if go.get('grpc-service-name'):
            c['service'] = go['grpc-service-name']
    elif net == 'http':
        if lower(p.get('network')) == 'h2':
            o = p.get('h2-opts') or {}
            if o.get('path'):
                c['path'] = first(o['path'])
            if o.get('host'):
                c['host'] = host_of(o['host'])
        else:
            o = p.get('http-opts') or {}
            if o.get('path'):
                c['path'] = first(o['path'])
            h = (o.get('headers') or {}).get('Host')
            if h:
                c['host'] = host_of(h)
    elif net == 'httpupgrade':
        o = p.get('http-upgrade-opts') or p.get('ws-opts') or {}
        if o.get('headers', {}).get('Host') and not o.get('host'):
            o = dict(o, host=o['headers']['Host'])
        if o.get('path'):
            c['path'] = o['path']
        h = o.get('host') or (o.get('headers') or {}).get('Host')
        if h:
            c['host'] = host_of(h)
    # tls
    if t in ('vmess', 'vless', 'http', 'socks'):
        c['tls'] = bool(p.get('tls')) or (t == 'http' and lower(p.get('type')) == 'https')
    sni = p.get('servername') or p.get('sni') or p.get('peer')
    if sni:
        c['sni'] = lower(sni)
    if p.get('skip-cert-verify') or p.get('insecure'):
        c['insecure'] = True
    if p.get('alpn'):
        a = p['alpn']
        c['alpn'] = ','.join(sorted(a if isinstance(a, list) else str(a).split(',')))
    if p.get('client-fingerprint'):
        c['fingerprint'] = lower(p['client-fingerprint'])
    ro = p.get('reality-opts') or {}
    if ro.get('public-key'):
        c['reality_pk'] = ro['public-key']
    if ro.get('short-id') not in (None, ''):
        c['reality_sid'] = str(ro['short-id'])
    return c


def canon_singbox(o):
    """Canonical fields of a sing-box outbound or endpoint."""
    t = TYPE_MAP.get(lower(o.get('type')), lower(o.get('type')))
    c = {'type': t, 'server': lower(o.get('server')), 'port': _int(o.get('server_port'))}
    if t == 'wireguard':
        peer = (o.get('peers') or [{}])[0]
        c['server'] = lower(peer.get('address') or peer.get('server') or o.get('server'))
        c['port'] = _int(peer.get('port') or peer.get('server_port') or o.get('server_port'))
        pk = peer.get('public_key') or o.get('peer_public_key')
        if pk:
            c['public_key'] = pk
        if o.get('private_key'):
            c['private_key'] = o['private_key']
        for a in (o.get('address') or o.get('local_address') or []):
            a = str(a).split('/')[0]
            c['ipv6' if ':' in a else 'ip'] = lower(a) if ':' in a else a
        if o.get('mtu'):
            c['mtu'] = _int(o['mtu'])
    for k_src, k in (('password', 'password'), ('uuid', 'uuid'), ('username', 'username'), ('flow', 'flow'),
                     ('auth_str', 'auth'), ('user', 'username')):
        if o.get(k_src) not in (None, ''):
            c[k] = str(o[k_src])
    if t in ('ss', 'ssr') and o.get('method'):
        c['cipher'] = lower(o['method'])
    if o.get('server_ports'):
        c['ports'] = ports_norm(o['server_ports'])
    if t in ('hysteria', 'hysteria2'):
        if o.get('up_mbps'):
            c['up'] = mbps(o['up_mbps'])
        if o.get('down_mbps'):
            c['down'] = mbps(o['down_mbps'])
        ob = o.get('obfs')
        if isinstance(ob, dict):
            if ob.get('type'):
                c['obfs'] = lower(ob['type'])
            if ob.get('password'):
                c['obfs_password'] = ob['password']
        elif ob:
            c['obfs'] = 'xplus'
            c['obfs_password'] = ob
    if t == 'tuic':
        if o.get('congestion_control'):
            c['congestion'] = lower(o['congestion_control'])
        if o.get('udp_relay_mode'):
            c['udp_relay'] = lower(o['udp_relay_mode'])
    if t == 'ss' and o.get('plugin'):
        po = plugin_opts_str(o.get('plugin_opts'))
        name = 'obfs' if lower(o['plugin']) in ('obfs-local', 'obfs', 'simple-obfs') else lower(o['plugin'])
        c['plugin'] = name
        mode = po.get('obfs') or po.get('mode')
        if mode:
            c['plugin_mode'] = lower(mode)
        host = po.get('obfs-host') or po.get('host')
        if host:
            c['plugin_host'] = lower(host)
        if po.get('path'):
            c['path'] = po['path']
    tr = o.get('transport') or {}
    tt = lower(tr.get('type'))
    if tt:
        c['network'] = tt
        if tr.get('path'):
            path, ed = split_ed(first(tr['path']))
            c['path'] = path
            if ed:
                c['early_data'] = ed
        if tr.get('max_early_data'):
            c['early_data'] = _int(tr['max_early_data'])
        h = (tr.get('headers') or {}).get('Host') or (tr.get('headers') or {}).get('host') or tr.get('host')
        if h:
            c['host'] = host_of(h)
        if tr.get('service_name'):
            c['service'] = tr['service_name']
    tls = o.get('tls') or {}
    if t in ('vmess', 'vless', 'http', 'socks'):
        c['tls'] = bool(tls.get('enabled'))
    if tls.get('server_name'):
        c['sni'] = lower(tls['server_name'])
    if tls.get('insecure'):
        c['insecure'] = True
    if tls.get('alpn'):
        a = tls['alpn']
        c['alpn'] = ','.join(sorted(a if isinstance(a, list) else str(a).split(',')))
    fp = (tls.get('utls') or {}).get('fingerprint')
    if fp and (tls.get('utls') or {}).get('enabled', True):
        c['fingerprint'] = lower(fp)
    re_ = tls.get('reality') or {}
    if re_.get('public_key'):
        c['reality_pk'] = re_['public_key']
    if re_.get('short_id') not in (None, ''):
        c['reality_sid'] = str(re_['short_id'])
    return c


def _int(v):
    try:
        return int(str(v).strip())
    except Exception:  # noqa: BLE001
        return None


def extract(doc):
    """-> dict(kind, nodes=[(name, raw, canon)], groups={name: members}, rules=atoms, dns=hosts, fakeip)."""
    r = {'kind': None, 'nodes': [], 'groups': {}, 'rules': [], 'dns': set(), 'fakeip': False, 'final': None}
    if not isinstance(doc, dict):
        return r
    if 'outbounds' in doc or 'endpoints' in doc:
        r['kind'] = 'sing-box'
        obs = (doc.get('outbounds') or []) + (doc.get('endpoints') or [])
        special = {}
        for o in obs:
            if not isinstance(o, dict):
                continue
            ty = lower(o.get('type'))
            if ty in GROUP_TYPES_SB:
                r['groups'][o.get('tag')] = list(o.get('outbounds') or [])
            elif ty == 'direct':
                special[o.get('tag')] = 'DIRECT'
            elif ty == 'block':
                special[o.get('tag')] = 'REJECT'
            elif ty not in NON_NODE_SB:
                r['nodes'].append((o.get('tag'), o, canon_singbox(o)))
        route = doc.get('route') or {}
        tgt = lambda tag: special.get(tag, tag)  # noqa: E731
        for rule in route.get('rules') or []:
            r['rules'] += sb_rule_atoms(rule, tgt)
        if route.get('final'):
            r['final'] = tgt(route['final'])
            r['rules'].append(('final', '', r['final']))
        dns = doc.get('dns') or {}
        for s in dns.get('servers') or []:
            if lower(s.get('type')) == 'fakeip' or 'fakeip' in str(s.get('address', '')):
                r['fakeip'] = True
                continue
            h = dns_host(s.get('server') or s.get('address'))
            if h:
                r['dns'].add(h)
        if (dns.get('fakeip') or {}).get('enabled'):
            r['fakeip'] = True
        return r
    if 'proxies' in doc or 'proxy-groups' in doc or 'rules' in doc:
        r['kind'] = 'clash'
        for p in doc.get('proxies') or []:
            if isinstance(p, dict):
                r['nodes'].append((p.get('name'), p, canon_clash(p)))
        for g in doc.get('proxy-groups') or []:
            if isinstance(g, dict):
                r['groups'][g.get('name')] = list(g.get('proxies') or [])
        for line in doc.get('rules') or []:
            a = clash_rule_atom(str(line))
            if a:
                r['rules'].append(a)
                if a[0] == 'final':
                    r['final'] = a[2]
        dns = doc.get('dns') or {}
        if isinstance(dns, dict):
            for k in ('default-nameserver', 'nameserver', 'fallback', 'proxy-server-nameserver', 'direct-nameserver'):
                for s in dns.get(k) or []:
                    h = dns_host(s)
                    if h:
                        r['dns'].add(h)
            for v in (dns.get('nameserver-policy') or {}).values():
                for s in (v if isinstance(v, list) else [v]):
                    h = dns_host(s)
                    if h:
                        r['dns'].add(h)
            r['fakeip'] = lower(dns.get('enhanced-mode')) == 'fake-ip'
    return r


def dns_host(s):
    if not s:
        return None
    s = str(s).split('#')[0].strip()
    if '://' in s:
        u = urllib.parse.urlsplit(s)
        h = u.hostname
    else:
        h = s.split(':')[0] if s.count(':') == 1 else s
    return lower(h) if h else None


CLASH_KIND = {'DOMAIN': 'domain', 'DOMAIN-SUFFIX': 'domain_suffix', 'DOMAIN-KEYWORD': 'domain_keyword',
              'DOMAIN-REGEX': 'domain_regex', 'IP-CIDR': 'ip_cidr', 'IP-CIDR6': 'ip_cidr', 'DST-PORT': 'port',
              'PROCESS-NAME': 'process_name', 'GEOSITE': 'geosite', 'GEOIP': 'geoip', 'RULE-SET': 'rule_set',
              'NETWORK': 'network', 'SRC-IP-CIDR': 'source_ip_cidr'}


def norm_target(t):
    t = str(t).strip()
    u = t.upper()
    if u == 'DIRECT':
        return 'DIRECT'
    if u in ('REJECT', 'REJECT-DROP', 'REJECT-TINYGIF'):
        return 'REJECT'
    return t


def split_rule(line):
    parts, depth, cur = [], 0, ''
    for ch in line:
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        if ch == ',' and depth == 0:
            parts.append(cur)
            cur = ''
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts]


def clash_cond(typ, val):
    k = CLASH_KIND.get(typ.upper())
    if not k:
        return None
    v = lower(val)
    if k == 'geoip' and v == 'lan':
        return ('ip_private', 'true')
    if k == 'ip_cidr' and v:
        v = v.split(',')[0]
    if k == 'rule_set':
        return rs_tag(v)  # RULE-SET,geosite-cn == sing-box rule_set geosite-cn
    return (k, v)


def clash_rule_atom(line):
    parts = split_rule(line)
    typ = parts[0].upper()
    if typ == 'MATCH' and len(parts) >= 2:
        return ('final', '', norm_target(parts[1]))
    if typ in ('AND', 'OR', 'NOT') and len(parts) >= 3:
        inner = parts[1].strip()[1:-1]
        subs = []
        for m in re.findall(r'\(([^()]*)\)', inner):
            sp = split_rule(m)
            if len(sp) >= 2:
                cnd = clash_cond(sp[0], sp[1])
                if cnd:
                    subs.append(cnd)
        return ('logical_' + typ.lower(), json.dumps(sorted(subs)), norm_target(parts[2]))
    if len(parts) < 3:
        return None
    cnd = clash_cond(parts[0], parts[1])
    if not cnd:
        return (typ.lower(), lower(parts[1]), norm_target(parts[2]))
    return (cnd[0], cnd[1], norm_target(parts[2]))


SB_KEYS = ['domain', 'domain_suffix', 'domain_keyword', 'domain_regex', 'ip_cidr', 'port', 'process_name', 'geosite',
           'geoip', 'rule_set', 'network', 'source_ip_cidr']


def rs_tag(tag):
    t = lower(tag)
    m = re.match(r'(geosite|geoip)[-_:](.+)$', t)
    if m:
        if m.group(1) == 'geoip' and m.group(2) in ('lan', 'private'):
            return ('ip_private', 'true')
        return (m.group(1), m.group(2))
    return ('rule_set', t)


def sb_conds(rule):
    conds = []
    for k in SB_KEYS:
        v = rule.get(k)
        if v is None:
            continue
        for x in (v if isinstance(v, list) else [v]):
            if k == 'rule_set':
                conds.append(rs_tag(x))
            else:
                conds.append((k, lower(x).lstrip('.') if k == 'domain_suffix' else lower(x)))
    if rule.get('ip_is_private'):
        conds.append(('ip_private', 'true'))
    return conds


def sb_rule_atoms(rule, tgt):
    action = rule.get('action', 'route')
    if action == 'reject':
        target = 'REJECT'
    elif action == 'route' or 'outbound' in rule:
        target = tgt(rule.get('outbound'))
    else:
        return []  # sniff, hijack-dns, resolve...
    if rule.get('type') == 'logical':
        subs = []
        for sr in rule.get('rules') or []:
            subs += sb_conds(sr)
        return [('logical_' + lower(rule.get('mode', 'and')), json.dumps(sorted(subs)), target)]
    return [(k, v, target) for k, v in sb_conds(rule)]


def clash_atoms_expand(atoms):
    # Clash keeps one value per rule; sing-box may group them. Atoms are
    # already one value each on both sides; strip the leading dot sing-box
    # rules sometimes carry on domain_suffix.
    out = []
    for k, v, t in atoms:
        if k == 'domain_suffix' and v:
            v = v.lstrip('.')
        out.append((k, v, t))
    return out


# ------------------------------------------------------------------ kernels

def ensure_geo():
    need = ['GeoSite.dat', 'geoip.metadb']
    if all(os.path.exists(os.path.join(GEO, n)) for n in need):
        return
    os.makedirs(GEO, exist_ok=True)
    cfg = os.path.join(GEO, '_fetch.yaml')
    open(cfg, 'w').write('proxies: []\nrules:\n  - GEOSITE,cn,DIRECT\n  - GEOIP,CN,DIRECT\n  - MATCH,DIRECT\n')
    subprocess.run([MIHOMO, '-t', '-d', GEO, '-f', cfg], capture_output=True, timeout=300)
    os.remove(cfg)


_cache = {}


def kernel_check(kernel, text):
    key = (kernel, hashlib.sha256(text.encode()).hexdigest())
    if key in _cache:
        return _cache[key]
    d = tempfile.mkdtemp(prefix='bk-')
    try:
        if kernel == 'mihomo':
            for n in os.listdir(GEO):
                os.symlink(os.path.join(GEO, n), os.path.join(d, n))
            f = os.path.join(d, 'config.yaml')
            open(f, 'w').write(text)
            r = subprocess.run([MIHOMO, '-t', '-d', d, '-f', f], capture_output=True, text=True, timeout=120)
            msg = '\n'.join(l for l in (r.stdout + r.stderr).splitlines() if 'level=error' in l or 'failed' in l or 'fatal' in l.lower())
            ok = r.returncode == 0 and 'test is successful' in (r.stdout + r.stderr)
        else:
            f = os.path.join(d, 'config.json')
            open(f, 'w').write(text)
            r = subprocess.run([SB[kernel], 'check', '-c', f], capture_output=True, text=True, timeout=120, cwd=d)
            msg = (r.stdout + r.stderr).strip()
            ok = r.returncode == 0
    except subprocess.TimeoutExpired:
        ok, msg = False, 'timeout'
    finally:
        shutil.rmtree(d, ignore_errors=True)
    msg = re.sub(r'\x1b\[[0-9;]*m', '', msg)
    _cache[key] = (ok, msg[-400:])
    return _cache[key]


def kernels_for(target):
    return ['mihomo'] if target == 'mihomo' else list(SB)


def single_node_text(target, raw, kind):
    if target == 'mihomo':
        return yaml.safe_dump({'proxies': [raw]}, allow_unicode=True, sort_keys=False)
    if lower(raw.get('type')) == 'wireguard' and 'peers' in raw:
        return json.dumps({'endpoints': [raw]})
    o = dict(raw)
    o.pop('detour', None)
    return json.dumps({'outbounds': [o]})


# ------------------------------------------------------------------ truth

def truth_nodes(sample):
    if sample.startswith('links'):
        return [(n['name'], canon_clash(n)) for n in json.load(open(os.path.join(SAMPLES, 'links.truth.json')))]
    if sample.startswith('full'):
        doc = yaml.safe_load(open(os.path.join(SAMPLES, 'full.yaml')))
        return [(p['name'], canon_clash(p)) for p in doc['proxies']]
    if sample == 'singbox.json':
        doc = json.load(open(os.path.join(SAMPLES, 'singbox.json')))
        return [(n, c) for n, _, c in extract(doc)['nodes']]
    return []


def source_structure(sample):
    if sample.startswith('full'):
        return extract(yaml.safe_load(open(os.path.join(SAMPLES, 'full.yaml'))))
    if sample == 'singbox.json':
        return extract(json.load(open(os.path.join(SAMPLES, 'singbox.json'))))
    return None


def match_nodes(truth, got):
    """-> list of (truth_name, truth_canon, got_canon or None)."""
    by_name = {}
    for n, _, c in got:
        by_name.setdefault(n, c)
    by_sp = {}
    for n, _, c in got:
        by_sp.setdefault((c.get('server'), c.get('port'), c.get('type')), []).append(c)
    used, res = set(), []
    for tn, tc in truth:
        g = by_name.get(tn)
        if g is None:
            cands = by_sp.get((tc.get('server'), tc.get('port'), tc.get('type'))) or []
            g = next((c for c in cands if id(c) not in used), None)
        if g is not None:
            used.add(id(g))
        res.append((tn, tc, g))
    return res


DEFAULTS = {'udp_relay': 'native', 'congestion': 'cubic'}


def field_score(tc, gc):
    # A truth field that is None (e.g. no server_port when sing-box hops
    # over server_ports) cannot be lost.
    keys = [k for k in tc if k not in ('type',) and tc[k] is not None]
    lost = [k for k in keys if gc.get(k) != tc[k]]
    # A field that is only a default on one side is not a loss.
    lost = [k for k in lost if not (k == 'insecure' and not tc[k]) and not (k == 'tls' and not tc[k] and not gc.get(k))]
    # Leaving out a value that is the client's default is not a loss.
    lost = [k for k in lost if not (gc.get(k) is None and DEFAULTS.get(k) == tc[k])]
    return len(keys) - len(lost), len(keys), lost


# ------------------------------------------------------------------ scoring

def read_run(mode, tool, sample, target):
    stem = os.path.join(OUT, mode, tool, f'{sample}.{target}')
    if not os.path.exists(stem + '.meta.json'):
        return None
    meta = json.load(open(stem + '.meta.json'))
    out = open(stem + '.out', encoding='utf-8', errors='replace').read() if os.path.exists(stem + '.out') else ''
    err = open(stem + '.err', encoding='utf-8', errors='replace').read() if os.path.exists(stem + '.err') else ''
    if meta['rc'] != 0:
        out = out if tool == 'submorph' else ''
    return {'meta': meta, 'out': out, 'err': err}


def score_content(mode, pool):
    res = {}
    jobs = []
    for tool in TOOL_ORDER:
        for sample in CONTENT_SAMPLES:
            for target, arg in TOOLS[tool].items():
                if arg is None:
                    continue
                run = read_run(mode, tool, sample, target)
                if run is None:
                    continue
                doc = load_doc(run['out']) if run['out'].strip() else None
                ex = extract(doc)
                ok_out = run['meta']['rc'] == 0 and ex['kind'] is not None
                rec = {'rc': run['meta']['rc'], 'produced': ok_out, 'kind': ex['kind'], 'nodes_out': len(ex['nodes']),
                       'err_tail': run['err'].strip()[-300:]}
                res[(tool, sample, target)] = (rec, ex, run)
                if ok_out:
                    for k in kernels_for(target):
                        jobs.append((tool, sample, target, k, run['out']))
    futs = {pool.submit(kernel_check, k, text): (tool, sample, target, k) for tool, sample, target, k, text in jobs}
    for f, key in futs.items():
        tool, sample, target, k = key
        ok, msg = f.result()
        res[(tool, sample, target)][0].setdefault('load', {})[k] = {'ok': ok, 'msg': '' if ok else msg}
    # per-node load where the whole config failed
    node_jobs = []
    for (tool, sample, target), (rec, ex, run) in res.items():
        if not rec['produced']:
            continue
        for k in kernels_for(target):
            if rec['load'][k]['ok']:
                rec.setdefault('usable', {})[k] = len(ex['nodes'])
            else:
                rec.setdefault('usable', {})[k] = 0
                for n, raw, _ in ex['nodes']:
                    node_jobs.append(((tool, sample, target), k, single_node_text(target, raw, ex['kind'])))
    futs = [(pool.submit(kernel_check, k, text), key, k) for key, k, text in node_jobs]
    for f, key, k in futs:
        if f.result()[0]:
            res[key][0]['usable'][k] += 1
    return res


def nodes_dimension(content):
    rows = {}
    for (tool, sample, target), (rec, ex, run) in content.items():
        truth = truth_nodes(sample)
        if not truth:
            continue
        if target == 'sing-box':
            truth = [(n, c) for n, c in truth if c['type'] not in SINGBOX_LACKS]
        m = match_nodes(truth, ex['nodes']) if rec['produced'] else [(n, c, None) for n, c in truth]
        kept = sum(1 for _, _, g in m if g is not None)
        fk = ft = 0
        lost = {}
        for tn, tc, g in m:
            if g is None:
                continue
            a, b, l = field_score(tc, g)
            fk += a
            ft += b
            if l:
                lost[tn] = l
        rows[(tool, sample, target)] = {'kept': kept, 'total': len(truth), 'fields_ok': fk, 'fields_total': ft,
                                        'missing': [tn for tn, _, g in m if g is None], 'field_losses': lost}
    return rows


def messy_dimension(content):
    truth = json.load(open(os.path.join(SAMPLES, 'messy.truth.json')))
    src = {p['name']: p for p in yaml.safe_load(open(os.path.join(SAMPLES, 'messy.yaml'), encoding='utf-8-sig'))['proxies']}
    rows = {}
    for (tool, sample, target), (rec, ex, run) in content.items():
        if sample != 'messy.yaml':
            continue
        got = ex['nodes'] if rec['produced'] else []
        names = [n for n, _, _ in got]
        servers = [(c.get('server')) for _, _, c in got]
        valid_kept, valid_missing = 0, []
        seen_dup = 0
        for v in truth['valid']:
            base = 'M6 duplicate' if v.startswith('M6 duplicate') else v
            if base == 'M6 duplicate':
                # two nodes with this name in the source, different servers
                srv = '203.0.113.75' if v == 'M6 duplicate' else '203.0.113.76'
                ok = srv in servers
            else:
                ok = v in names or lower(src[v]['server']) in servers
            if ok:
                valid_kept += 1
            else:
                valid_missing.append(v)
        inv_ok, inv_bad = 0, []
        for v in truth['invalid']:
            present = v in names or lower(src[v]['server']) in servers
            if not present:
                inv_ok += 1
            elif v == 'M5 unknown type' and target == 'mihomo' and rec.get('load', {}).get('mihomo', {}).get('ok'):
                inv_ok += 1  # mieru is a real mihomo type; keeping it in a config that loads is fine
            else:
                inv_bad.append(v)
        load_ok = rec['produced'] and all(x['ok'] for x in rec.get('load', {}).values())
        rows[(tool, target)] = {'valid_kept': valid_kept, 'valid_total': len(truth['valid']), 'valid_missing': valid_missing,
                                'invalid_handled': inv_ok, 'invalid_total': len(truth['invalid']), 'invalid_kept': inv_bad,
                                'loads': load_ok, 'produced': rec['produced']}
    return rows


def structure_dimension(content):
    rows = {}
    for (tool, sample, target), (rec, ex, run) in content.items():
        src = source_structure(sample)
        if src is None:
            continue
        r = {'produced': rec['produced']}
        sg = {g: m for g, m in src['groups'].items()}
        og = ex['groups'] if rec['produced'] else {}
        r['groups_kept'] = sum(1 for g in sg if g in og)
        r['groups_total'] = len(sg)
        mem_ok = 0
        for g, mem in sg.items():
            if g in og and set(mem) <= set(og[g]):
                mem_ok += 1
        r['groups_members_ok'] = mem_ok
        r['groups_added'] = sorted(g for g in og if g not in sg)
        sa = set(clash_atoms_expand(src['rules']))
        oa = set(clash_atoms_expand(ex['rules'])) if rec['produced'] else set()
        r['rules_kept'] = len(sa & oa)
        r['rules_total'] = len(sa)
        r['rules_missing'] = sorted(':'.join(x) for x in sa - oa)
        r['rules_added'] = len(oa - sa)
        sd, od = src['dns'], (ex['dns'] if rec['produced'] else set())
        r['dns_kept'] = len(sd & od)
        r['dns_total'] = len(sd)
        r['dns_added'] = sorted(od - sd)
        r['fakeip_kept'] = (not src['fakeip']) or ex['fakeip']
        r['note'] = NODE_ONLY.get(tool, '')
        rows[(tool, sample, target)] = r
    return rows


def errors_dimension(mode):
    kw = json.load(open(os.path.join(SAMPLES, 'errors.keywords.json')))
    rows = {}
    for tool in TOOL_ORDER:
        for target in ('mihomo', 'sing-box'):
            if TOOLS[tool].get(target) is None or (target == 'sing-box' and tool != 'submorph'):
                continue
            per = {}
            for name, words in kw.items():
                run = read_run(mode, tool, 'errors/' + name, target)
                if run is None:
                    continue
                produced = run['meta']['rc'] == 0 and bool(extract(load_doc(run['out']) or {})['kind'])
                refused = not produced
                text = run['err'].lower()
                if tool.startswith('subconverter'):
                    text = text  # HTTP status and body
                hit = [w for w in words if w in text]
                per[name] = {'refused': refused, 'keyword': bool(hit), 'rc': run['meta']['rc'],
                             'message': re.sub(r'\s+', ' ', run['err'].strip())[:160]}
            rows[(tool, target)] = per
    return rows


def dns_key_of(sample):
    """host -> the Clash dns keys that hold it, for full.* samples."""
    if not sample.startswith('full'):
        return {}
    dns = yaml.safe_load(open(os.path.join(SAMPLES, 'full.yaml'))).get('dns') or {}
    m = {}
    for k, v in dns.items():
        for s in (v if isinstance(v, list) else []):
            h = dns_host(s)
            if h:
                m.setdefault(h, set()).add(k)
    return m


def diag_dimension(content, nd, sd):
    """For every item a tool lost (node, node with changed fields, group, rule,
    DNS server), does its stderr name it? Heuristic: the node/group name, the
    rule value or the DNS host appears in the tool's messages."""
    rows = {}
    for (tool, sample, target), (rec, ex, run) in content.items():
        n, s = nd.get((tool, sample, target)), sd.get((tool, sample, target))
        if n is None and s is None:
            continue
        err = run['err'].lower()
        lost = []
        if n:
            lost += [('node', x) for x in n['missing']]
            lost += [('field', x) for x in n['field_losses']]
        if s and rec['produced'] and tool not in NODE_ONLY:
            src = source_structure(sample)
            lost += [('group', g) for g in src['groups'] if g not in ex['groups']]
            lost += [('rule', m.split(':', 2)[1] or m) for m in s['rules_missing']]
            lost += [('dns', h) for h in sorted(src['dns'] - ex['dns'])]
        dns_keys = dns_key_of(sample)
        named = [x for x in lost if str(x[1]).lower() in err
                 or (x[0] == 'dns' and any(f'dns `{k}`' in err for k in dns_keys.get(x[1], ())))]
        rows[(tool, sample, target)] = {'lost': len(lost), 'named': len(named),
                                        'unnamed': [f'{k}:{v}' for k, v in lost if (k, v) not in named]}
    return rows


def count_nodes_file(path):
    if not os.path.exists(path):
        return None
    ex = extract(load_doc(open(path, encoding='utf-8', errors='replace').read()))
    return len(ex['nodes'])


def speed_dimension():
    p = os.path.join(OUT, 'offline', 'speed.json')
    if not os.path.exists(p):
        return {}
    sp = json.load(open(p))
    for key, v in sp.items():
        tool, sample, target = key.split('|')
        v['nodes_out'] = count_nodes_file(os.path.join(OUT, 'offline', tool, f'{sample}.{target}.out')) if v['ok'] else 0
    return sp


def offline_dimension():
    rows = {}
    for tool in TOOL_ORDER:
        on = off = 0
        broke = []
        d_on, d_off = os.path.join(OUT, 'online', tool), os.path.join(OUT, 'offline', tool)
        if not os.path.isdir(d_on):
            continue
        for root, _, files in os.walk(d_on):
            for f in files:
                if not f.endswith('.meta.json') or '/errors' in root:
                    continue
                rel = os.path.relpath(os.path.join(root, f), d_on)
                m_on = json.load(open(os.path.join(d_on, rel)))
                if m_on['rc'] != 0:
                    continue
                on += 1
                p_off = os.path.join(d_off, rel)
                m_off = json.load(open(p_off)) if os.path.exists(p_off) else {'rc': -1}
                s_on = os.path.getsize(os.path.join(d_on, rel.replace('.meta.json', '.out')))
                s_off = os.path.getsize(os.path.join(d_off, rel.replace('.meta.json', '.out'))) if m_off['rc'] == 0 else 0
                if m_off['rc'] == 0:
                    off += 1
                    if s_off < 0.5 * s_on:
                        broke.append(rel.replace('.meta.json', '') + ' (output shrank offline)')
                else:
                    broke.append(rel.replace('.meta.json', ''))
        rows[tool] = {'online_ok': on, 'offline_ok': off, 'broke_offline': sorted(broke)}
    return rows


# ------------------------------------------------------------------ report

def pct(a, b):
    return f'{a}/{b}' if b else '-'


def md_table(header, rows):
    s = '| ' + ' | '.join(header) + ' |\n|' + '|'.join('---' for _ in header) + '|\n'
    for r in rows:
        s += '| ' + ' | '.join(str(x).replace('|', '\\|').replace('\n', ' ') for x in r) + ' |\n'
    return s


def versions():
    v = {}
    for name, path in list(SB.items()) + [('mihomo', MIHOMO)]:
        try:
            o = subprocess.run([path, 'version' if 'sing' in name else '-v'], capture_output=True, text=True, timeout=10).stdout
            v[name] = o.splitlines()[0].strip()
        except Exception as e:  # noqa: BLE001
            v[name] = f'unavailable: {e}'
    return v


def main():
    ensure_geo()
    report, data = [], {'kernels': versions()}
    mode = 'online' if os.path.isdir(os.path.join(OUT, 'online')) else 'offline'
    with cf.ThreadPoolExecutor(max_workers=1) as pool:  # 2-core box: kernels run one at a time
        content = score_content(mode, pool)
    report.append(f'# Benchmark scores\n\nContent dimensions from the `{mode}` run; speed and offline from the `offline` run.\n'
                  f'Kernels: {", ".join(data["kernels"].values())}.\n')

    # load
    rows, jl = [], {}
    for tool in TOOL_ORDER:
        for target in ('mihomo', 'sing-box'):
            if TOOLS[tool].get(target) is None:
                continue
            cells = [tool, target]
            for sample in CONTENT_SAMPLES:
                rec = content.get((tool, sample, target), (None,))[0]
                if rec is None:
                    cells.append('-')
                    continue
                if not rec['produced']:
                    cells.append('no output')
                    continue
                parts = []
                for k in kernels_for(target):
                    ok = rec['load'][k]['ok']
                    parts.append(('ok' if ok else 'FAIL') + (f' ({rec["usable"][k]}/{rec["nodes_out"]})' if not ok else ''))
                cells.append(' / '.join(parts))
                jl[f'{tool}|{sample}|{target}'] = {k: rec[k] for k in ('rc', 'produced', 'nodes_out', 'load', 'usable', 'err_tail') if k in rec}
            rows.append(cells)
    data['load'] = jl
    report.append('## Kernel load\n\nmihomo target: mihomo -t. sing-box target: 1.12.12 / 1.14.x `check`. '
                  'FAIL (n/m): the whole config fails; n of its m nodes load on their own.\n\n' +
                  md_table(['tool', 'target'] + CONTENT_SAMPLES, rows))

    # nodes
    nd = nodes_dimension(content)
    rows, jn = [], {}
    for tool in TOOL_ORDER:
        for target in ('mihomo', 'sing-box'):
            if TOOLS[tool].get(target) is None:
                continue
            cells = [tool, target]
            tk = tt = fk = ft = 0
            for sample in ['full.yaml', 'full.json', 'links.txt', 'links.b64', 'singbox.json']:
                r = nd.get((tool, sample, target))
                if r is None:
                    cells.append('-')
                    continue
                cells.append(f'{r["kept"]}/{r["total"]} · {100 * r["fields_ok"] / r["fields_total"]:.0f}%' if r['fields_total'] else f'{r["kept"]}/{r["total"]}')
                tk, tt, fk, ft = tk + r['kept'], tt + r['total'], fk + r['fields_ok'], ft + r['fields_total']
                jn[f'{tool}|{sample}|{target}'] = r
            cells.append(f'{tk}/{tt} · {100 * fk / ft:.0f}%' if ft else f'{tk}/{tt}')
            rows.append(cells)
    data['nodes'] = jn
    report.append('## Node and field retention\n\nEach cell: nodes kept / nodes expected · share of the kept nodes\' canonical fields '
                  'that match the truth (server, port, credentials, cipher, transport, path, host, TLS, SNI, ALPN, fingerprint, Reality, '
                  'obfs, port hopping, ...). For sing-box, SSR is not expected (removed from sing-box).\n\n' +
                  md_table(['tool', 'target', 'full.yaml', 'full.json', 'links.txt', 'links.b64', 'singbox.json', 'total'], rows))

    # messy
    md = messy_dimension(content)
    rows = []
    for (tool, target), r in md.items():
        rows.append([tool, target, pct(r['valid_kept'], r['valid_total']), pct(r['invalid_handled'], r['invalid_total']),
                     'yes' if r['loads'] else ('no output' if not r['produced'] else 'no'),
                     ', '.join(r['valid_missing'] + [f'kept {x}' for x in r['invalid_kept']]) or '-'])
    data['messy'] = {f'{t}|{g}': r for (t, g), r in md.items()}
    report.append('## Input tolerance (messy.yaml)\n\n' + md_table(['tool', 'target', 'valid kept', 'invalid handled', 'output loads', 'problems'], rows))

    # structure
    sd = structure_dimension(content)
    rows = []
    for (tool, sample, target), r in sd.items():
        rows.append([tool, sample, target, pct(r['groups_kept'], r['groups_total']) + f' (+{len(r["groups_added"])})',
                     pct(r['rules_kept'], r['rules_total']) + f' (+{r["rules_added"]})',
                     pct(r['dns_kept'], r['dns_total']) + f' (+{len(r["dns_added"])})', 'yes' if r['fakeip_kept'] else 'no',
                     r['note'] or ('no output' if not r['produced'] else '')])
    data['structure'] = {f'{t}|{s}|{g}': r for (t, s, g), r in sd.items()}
    report.append('## Groups, rules, DNS kept\n\nkept/source (+added). "Added" groups/rules/DNS servers come from the tool\'s own '
                  'template, i.e. the source ones were replaced or padded.\n\n' +
                  md_table(['tool', 'sample', 'target', 'groups', 'rules', 'DNS servers', 'fake-ip kept', 'note'], rows))

    # diagnostics
    dd = diag_dimension(content, nd, sd)
    rows, agg = [], {}
    for (tool, sample, target), r in dd.items():
        a = agg.setdefault((tool, target), [0, 0, []])
        a[0] += r['lost']
        a[1] += r['named']
        a[2] += [f'{sample}:{u}' for u in r['unnamed']]
    for (tool, target), (l, n, u) in agg.items():
        rows.append([tool, target, l, n, ', '.join(u[:8]) + (' …' if len(u) > 8 else '') or '-'])
    data['diagnostics'] = {f'{t}|{s}|{g}': r for (t, s, g), r in dd.items()}
    report.append('## Diagnostics for lost items\n\nItems lost (nodes, nodes with changed fields, groups, rules, DNS servers; '
                  'not counted for node-only tools) and how many of them the tool names in its messages.\n\n' +
                  md_table(['tool', 'target', 'lost', 'named in messages', 'unnamed (first 8)'], rows))

    # errors
    ed = errors_dimension(mode)
    kwnames = list(json.load(open(os.path.join(SAMPLES, 'errors.keywords.json'))))
    rows = []
    for (tool, target), per in ed.items():
        cells = [tool, target]
        for n in kwnames:
            p = per.get(n)
            cells.append('-' if p is None else ('refused+clear' if p['refused'] and p['keyword'] else 'refused' if p['refused'] else 'OUTPUT'))
        cells.append(sum(1 for p in per.values() if p['refused'] and p['keyword']))
        rows.append(cells)
    data['errors'] = {f'{t}|{g}': p for (t, g), p in ed.items()}
    report.append('## Error messages\n\nrefused+clear: rejected and the message names the problem (errors.keywords.json); '
                  'refused: rejected with an unrelated or no message; OUTPUT: produced a config anyway.\n\n' +
                  md_table(['tool', 'target'] + kwnames + ['clear'], rows))

    # speed
    sp = speed_dimension()
    rows = []
    for key, v in sp.items():
        tool, sample, target = key.split('|')
        rows.append([tool, sample, target, f'{v["seconds"]:.2f}' if v['ok'] else 'fail', f'{v["rss_kib"] / 1024:.0f}' if v['ok'] else '-',
                     v.get('nodes_out', 0), v['how'] if v['ok'] else v['error'][-80:]])
    data['speed'] = sp
    report.append('## Speed and memory (large.*, 5000 nodes, median of 3, offline run)\n\n' +
                  md_table(['tool', 'sample', 'target', 'seconds', 'peak MB', 'nodes out', 'how / error'], rows))

    # offline
    od = offline_dimension() if os.path.isdir(os.path.join(OUT, 'online')) else {}
    if not od:
        report.append('## Fully local\n\nOnly the offline (loopback-only namespace) run was made; every result above comes from it.\n')
    rows = [] if not od else [[t, r['online_ok'], r['offline_ok'], ', '.join(r['broke_offline'][:6]) + (' …' if len(r['broke_offline']) > 6 else '') or '-']
            for t, r in od.items()]
    data['offline'] = od
    if od:
        report.append('## Fully local\n\nContent runs that succeeded online, and how many of them also succeeded in the loopback-only namespace.\n\n' +
                  md_table(['tool', 'ok online', 'ok offline', 'broke offline'], rows))

    open(os.path.join(OUT, 'score.md'), 'w').write('\n'.join(report))
    json.dump(data, open(os.path.join(OUT, 'score.json'), 'w'), indent=1, ensure_ascii=False, default=list)
    print(f'wrote {os.path.join(OUT, "score.md")} and score.json')


if __name__ == '__main__':
    main()

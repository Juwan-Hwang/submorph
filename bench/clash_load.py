#!/usr/bin/env python3
"""Loads every converter's original-Clash output in the original cores.

Cores: Clash Premium 2023.08.17 and open-source Clash v1.18.0 (the last
releases of both), run with `-t`. Paths come from the environment:
  CLASHBIN        dir with `premium` and `clash` (default: next to CONVERTERS)
  CLASH_PREMIUM   Premium binary (default $CLASHBIN/premium)
  CLASH_OSS       Clash 1.18 binary (default $CLASHBIN/clash)
  CLASH_MMDB      a Country.mmdb (default $CLASHBIN/Country.mmdb; fetched
                  once from the core's own default URL when missing; both
                  cores download one at start when the file is absent or
                  invalid, which fails offline)

Premium downloads every http rule provider and proxy provider while testing,
so an offline run would fail on the network instead of on the config. Each
provider URL is therefore rewritten to a loopback server that answers with
what such a URL really serves: a small list in the format its extension
says (`.yaml`/`.yml` YAML payload, `.txt`/`.list` plain lines, `.mrs`
binary), falling back to the provider's declared `format`, with entries
that fit its `behavior`. The list contents are dummies, so a real list
holding rule types Premium lacks (GEOSITE, AND...) is not tested.

For each sample and tool: generate the original-Clash output, count its
proxies, load it in both cores, keep the first error line, and count the
proxies that load in Premium one at a time (a config that fails as a whole
can still hold usable nodes). CLASH_TOOLS=a,b reruns only those tools and
keeps the other rows of bench/out/clash.json.

  python3 bench/clash_load.py           (fetches the mmdb, then reruns itself
                                         offline in `unshare -rn`)
  python3 bench/clash_load.py --report  (tables from bench/out/clash.json)
Writes bench/out/clash/{tool}/{sample}.clash.{out,err} and
bench/out/clash.json, bench/out/clash.md.
"""
import http.server, json, os, re, shutil, subprocess, sys, tempfile, threading
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run  # noqa: E402

BIN = os.environ.get('CLASHBIN') or os.path.join(os.path.dirname(run.CONV), 'clashbin')
CORES = {
    'premium': os.environ.get('CLASH_PREMIUM') or os.path.join(BIN, 'premium'),
    'clash': os.environ.get('CLASH_OSS') or os.path.join(BIN, 'clash'),
}
MMDB = os.environ.get('CLASH_MMDB') or os.path.join(BIN, 'Country.mmdb')
MMDB_URL = 'https://cdn.jsdelivr.net/gh/Dreamacro/maxmind-geoip@release/Country.mmdb'
OUT = os.path.join(HERE, 'out', 'clash')
PORT = 18081
# tool -> how it is asked for original Clash
TOOLS = {
    'submorph': 'clash',
    'sub-store': 'Clash',
    'subconverter-tindy': 'clash',
    'subconverter-asd': 'clash',
    'subconverter-mcx': 'clash',
    'subconverter-ext': 'clash',
    # Sublink Worker has one Clash builder (mihomo fields); a `clash/` user
    # agent only switches its rule sets from MRS to YAML.
    'sublink-worker': 'clash/v1.18.0',
}

_files = {}


class _Loader(yaml.SafeLoader):
    """SafeLoader that reads local tags such as subconverter's `!<str>`."""


def _any_tag(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_mapping(node, deep=True)


_Loader.add_multi_constructor('!', _any_tag)
_Loader.add_multi_constructor('', _any_tag)


def load_yaml(text):
    try:
        return yaml.load(text, Loader=_Loader)
    except Exception:  # noqa: BLE001
        return None


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = _files.get(self.path)
        self.send_response(200 if body is not None else 404)
        self.end_headers()
        self.wfile.write(body or b'not found')

    def log_message(self, *a):
        pass


_server = None


def _serve():
    global _server
    if _server is None:
        _server = http.server.ThreadingHTTPServer(('127.0.0.1', PORT), _Handler)
        threading.Thread(target=_server.serve_forever, daemon=True).start()


ITEMS = {'domain': ['+.example.org'], 'ipcidr': ['91.108.4.0/22'],
         'classical': ['DOMAIN-SUFFIX,example.org', 'IP-CIDR,91.108.4.0/22,no-resolve']}


def _rule_body(url, prov):
    path = url.split('?')[0].lower()
    if path.endswith('.mrs'):
        return b'\x00\x00MRS-binary-list'
    if path.endswith(('.txt', '.list')):
        fmt = 'text'
    elif path.endswith(('.yaml', '.yml')):
        fmt = 'yaml'
    else:
        fmt = str(prov.get('format') or 'yaml').lower()
        if fmt == 'mrs':
            return b'\x00\x00MRS-binary-list'
    items = ITEMS.get(str(prov.get('behavior') or 'classical').lower(), ITEMS['classical'])
    if fmt == 'text':
        return ('\n'.join(items) + '\n').encode()
    return ('payload:\n' + ''.join(f"  - '{i}'\n" for i in items)).encode()


PROXY_LIST = b"proxies:\n  - {name: pp1, type: trojan, server: a.example.com, port: 443, password: p}\n"


def localize(text):
    """Points every http provider at the loopback server; returns new text."""
    d = load_yaml(text)
    if not isinstance(d, dict):
        return text
    n = 0
    for key, body in (('rule-providers', _rule_body), ('proxy-providers', lambda u, p: PROXY_LIST)):
        for _, prov in (d.get(key) or {}).items():
            if not isinstance(prov, dict) or not isinstance(prov.get('url'), str):
                continue
            url = prov['url']
            n += 1
            local = f'http://127.0.0.1:{PORT}/p{n}'
            _files[f'/p{n}'] = body(url, prov)
            text = text.replace(url, local)
    return text


def first_error(core, out):
    out = re.sub(r'\x1b\[[0-9;]*m', '', out)
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if core == 'premium' and (' ERR ' in line or ' FTL ' in line):
            m = re.sub(r'^\S+ (ERR|FTL) ', '', line).strip()
            m = re.sub(r'^\[Config\] configuration file test failed error=', '', m)
            m = re.sub(r' path=\S+$', '', m)
            if m.endswith('errors:') and i + 1 < len(lines):
                m += ' ' + lines[i + 1].strip()
            return m
        if core == 'clash' and ('level=error' in line or 'level=fatal' in line):
            m = re.search(r'msg="(.*)"', line)
            return (m.group(1) if m else line).replace('\\n', ' ').replace('\\"', '"')
    lines = [l for l in out.splitlines() if l.strip()]
    return lines[-1] if lines else 'no output'


def ensure_mmdb():
    if not os.path.exists(MMDB):
        import urllib.request
        urllib.request.urlretrieve(MMDB_URL, MMDB)


def check(core, text):
    """(loads, first error) for one config in one core."""
    _serve()
    d = tempfile.mkdtemp(prefix='cl-')
    try:
        os.symlink(MMDB, os.path.join(d, 'Country.mmdb'))
        f = os.path.join(d, 'config.yaml')
        open(f, 'w').write(localize(text))
        r = subprocess.run([CORES[core], '-d', d, '-t', '-f', f], capture_output=True, text=True, timeout=120)
        out = r.stdout + r.stderr
        ok = 'test is successful' in out
        return ok, '' if ok else first_error(core, out)[:200]
    except subprocess.TimeoutExpired:
        return False, 'timeout'
    finally:
        shutil.rmtree(d, ignore_errors=True)


def count_proxies(text):
    d = load_yaml(text)
    return len(d.get('proxies') or []) if isinstance(d, dict) else None


def nodes_accepted(core, text):
    """How many of the output's proxies load in the core one at a time
    (each alone in a config with `MATCH,DIRECT`), and the first error of
    each one that does not."""
    from concurrent.futures import ThreadPoolExecutor
    d = load_yaml(text)
    if not isinstance(d, dict):
        return 0, []
    ps = [p for p in d.get('proxies') or []]
    cfgs = [json.dumps({'proxies': [p], 'rules': ['MATCH,DIRECT']}, ensure_ascii=False) for p in ps]
    with ThreadPoolExecutor(int(os.environ.get('CLASH_JOBS') or 3)) as ex:
        res = list(ex.map(lambda c: check(core, c), cfgs))
    ok, bad = 0, []
    for p, (good, msg) in zip(ps, res):
        if good:
            ok += 1
        else:
            bad.append(f"{p.get('name') if isinstance(p, dict) else p}: {msg}")
    return ok, bad


def convert(tool, arg, path, out_path, servers):
    if tool == 'sublink-worker':
        rc, _, err, _, _ = run.timed(['node', os.path.join(HERE, 'runners', 'sublink.mjs'), path, 'clash', out_path, arg], env=run.node_env())
        return rc, err.decode('utf-8', 'replace')
    res = run.run_one(tool, arg, path, out_path, servers)
    return res['rc'], res['stderr']


def main():
    os.makedirs(run.SCRATCH, exist_ok=True)
    servers = run.SubconverterServers()
    for t in run.SC_PORTS:
        servers.start(t)
    path = os.path.join(HERE, 'out', 'clash.json')
    only = [t for t in (os.environ.get('CLASH_TOOLS') or '').split(',') if t]
    # CLASH_TOOLS=a,b reruns those tools only and keeps the other rows
    rows = json.load(open(path)) if only and os.path.exists(path) else {}
    try:
        for tool, arg in TOOLS.items():
            if only and tool not in only:
                continue
            d = os.path.join(OUT, tool)
            os.makedirs(d, exist_ok=True)
            for sample in run.CONTENT_SAMPLES:
                stem = os.path.join(d, f'{sample}.clash')
                if os.path.exists(stem + '.out'):
                    os.remove(stem + '.out')
                rc, err = convert(tool, arg, os.path.join(run.SAMPLES, sample), stem + '.out', servers)
                open(stem + '.err', 'w').write(err)
                text = open(stem + '.out', encoding='utf-8', errors='replace').read() if rc == 0 and os.path.exists(stem + '.out') else ''
                r = {'rc': rc, 'nodes': count_proxies(text) if text else 0}
                if not text:
                    r['error'] = err.strip()[-200:]
                else:
                    for core in CORES:
                        r[core], r[core + '_error'] = check(core, text)
                    r['premium_nodes_ok'], r['premium_nodes_bad'] = nodes_accepted('premium', text)
                rows[f'{tool}|{sample}'] = r
                print(tool, sample, r, flush=True)
    finally:
        servers.stop_all()
    json.dump(rows, open(path, 'w'), indent=1, ensure_ascii=False)
    report(rows)


def cell(r, core):
    if r['rc'] != 0 or not r.get('nodes') and core not in r:
        return 'no output'
    c = f"{r['nodes']} · {'ok' if r[core] else 'FAIL'}"
    if core == 'premium' and 'premium_nodes_ok' in r:
        c += f" · {r['premium_nodes_ok']}"
    return c


def report(rows):
    lines = ['# Original Clash target in the original cores', '',
             'Cell: proxies in the output · loads in the core (`-t`, providers served locally)'
             ' · (Premium only) proxies that load alone in Premium.', '']
    for core, title in (('premium', 'Clash Premium 2023.08.17'), ('clash', 'Clash v1.18.0')):
        lines += [f'## {title}', '', '| tool | ' + ' | '.join(run.CONTENT_SAMPLES) + ' |', '|---' * (len(run.CONTENT_SAMPLES) + 1) + '|']
        for tool in TOOLS:
            lines.append(f'| {tool} | ' + ' | '.join(cell(rows[f"{tool}|{s}"], core) for s in run.CONTENT_SAMPLES) + ' |')
        lines.append('')
    lines += ['## First errors', '']
    for k, r in rows.items():
        for core in CORES:
            if r.get(core + '_error'):
                lines.append(f'- {k} {core}: `{r[core + "_error"]}`')
        if r.get('error'):
            lines.append(f'- {k}: no output: `{r["error"][:160]}`')
    lines += ['', '## Proxies Premium refuses one at a time', '']
    for k, r in rows.items():
        for b in r.get('premium_nodes_bad') or []:
            lines.append(f'- {k}: `{b[:200]}`')
    open(os.path.join(HERE, 'out', 'clash.md'), 'w').write('\n'.join(lines) + '\n')
    print('wrote bench/out/clash.md')


if __name__ == '__main__':
    if '--report' in sys.argv:
        report(json.load(open(os.path.join(HERE, 'out', 'clash.json'))))
    elif '--lo-up' in sys.argv:
        run.lo_up()
        main()
    else:
        ensure_mmdb()
        sys.exit(subprocess.run(['unshare', '-rn', '--', sys.executable, os.path.abspath(__file__), '--lo-up']).returncode)

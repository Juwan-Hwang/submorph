#!/usr/bin/env python3
"""Converts every bench sample to every target and loads the results in real
proxy kernels, so a kernel release that changes its config format shows up
as a failing check instead of as a broken profile on a user's device.

The samples in tests/data/kernel are converted and loaded too: node types
only newer kernels have, kept out of the benchmark. sing-box, mihomo and Xray
output is written for the release of the kernel under test
(`--sing-box-version`, `--mihomo-version`, `--xray-version`), so the oldest
release checks what such a client gets and the latest stable checks every
type submorph writes; a pre-release gets the newest release line submorph
knows.

Kernels come from the environment; each one that is set is checked:

  SUBMORPH_KERNEL_SINGBOX        sing-box binary   <- -t sing-box   (`check -c`)
  SUBMORPH_KERNEL_XRAY           Xray-core binary  <- -t xray       (`run -test -c`),
                                 with the geoip.dat / geosite.dat of its
                                 release next to it
  SUBMORPH_KERNEL_MIHOMO         mihomo binary     <- -t mihomo, clash  (`-t`)
  SUBMORPH_KERNEL_CLASH_PREMIUM  Clash Premium     <- -t clash      (`-t`)
  SUBMORPH_CLASH_MMDB            Country.mmdb for Premium (default: next to
                                 the Premium binary); Premium downloads one
                                 when it is missing

Targets no kernel here loads (stash, surge, surfboard, quantumultx, loon,
v2ray, uri)
are read back through submorph and must come back with nodes and no errors;
shadowrocket and egern, which submorph does not read, are checked for shape
only. Skip that part with --no-roundtrip.

  SUBMORPH_BIN   submorph CLI (default target/release/submorph, built with
                 `cargo build --release` when missing)

Clash Premium downloads every http rule provider and proxy provider while
testing, so for Premium each provider URL is pointed at a loopback server
answering with a small list in the format and behavior the provider declares
(this needs PyYAML). mihomo, sing-box and Xray do not fetch providers in
their test modes; mihomo downloads its geodata once into a shared home directory.

Writes every output and kernel log under --out (default
target/kernel-check), prints a table and appends it as Markdown to
$GITHUB_STEP_SUMMARY when that is set. Exits 1 when any check fails.

  python3 scripts/kernel-check.py
  SUBMORPH_KERNEL_MIHOMO=~/bin/mihomo python3 scripts/kernel-check.py --no-roundtrip
"""
import argparse
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, 'bench', 'samples')
KERNEL_SAMPLES = os.path.join(ROOT, 'tests', 'data', 'kernel')
# The newest release line each version option takes; a newer kernel (a
# pre-release) gets this one.
SINGBOX_NEWEST = (1, 14)
MIHOMO_NEWEST = '1.19.36'
# Sample files that are not subscriptions.
NOT_INPUTS = re.compile(r'\.(truth|keywords)\.json$')

# target -> kernels that load it
KERNEL_TARGETS = {
    'sing-box': ['sing-box'],
    'xray': ['xray'],
    'mihomo': ['mihomo'],
    'clash': ['mihomo', 'clash-premium'],
}
# Targets submorph reads back (no kernel here). Stash YAML is not loaded in
# mihomo: Stash spells some keys its own way (`user`, `up-speed`) and leaves
# out the rule-provider `type`, which mihomo rejects.
ROUNDTRIP_TARGETS = ['stash', 'surge', 'surfboard', 'quantumultx', 'loon', 'v2ray', 'uri']
# targets submorph does not read: shape checks only
SHAPE_TARGETS = ['shadowrocket', 'egern']
KERNEL_ENV = {
    'sing-box': 'SUBMORPH_KERNEL_SINGBOX',
    'xray': 'SUBMORPH_KERNEL_XRAY',
    'mihomo': 'SUBMORPH_KERNEL_MIHOMO',
    'clash-premium': 'SUBMORPH_KERNEL_CLASH_PREMIUM',
}
EXT = {'sing-box': 'json', 'xray': 'json', 'mihomo': 'yaml', 'stash': 'yaml', 'clash': 'yaml',
       'egern': 'yaml', 'v2ray': 'txt', 'uri': 'txt'}
TIMEOUT = 180


def run(cmd, **kw):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT, **kw)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 124, '', f'timeout after {TIMEOUT}s'


def strip_ansi(s):
    return re.sub(r'\x1b\[[0-9;]*m', '', s)


def short(s, n=300):
    s = ' '.join(strip_ansi(s).split())
    return s if len(s) <= n else s[:n] + '...'


def kernel_error(out):
    """The most telling line of a failed kernel run."""
    lines = [l.strip() for l in strip_ansi(out).splitlines() if l.strip()]
    for l in lines:
        if re.search(r'level=(error|fatal)| (ERR|FTL) |FATAL|ERROR|decode config|Failed to start', l):
            return short(l)
    return short(lines[-1]) if lines else 'no output'


# ---------- kernels ----------

def version(kind, path):
    if kind in ('sing-box', 'xray'):
        _, out, err = run([path, 'version'])
    else:
        _, out, err = run([path, '-v'])
    first = (out or err).strip().splitlines()
    return first[0].strip() if first else 'unknown'


class Kernel:
    def __init__(self, kind, path, work):
        self.kind, self.path = kind, path
        self.version = version(kind, path)
        self.home = os.path.join(work, f'home-{kind}')
        os.makedirs(self.home, exist_ok=True)
        if kind == 'clash-premium':
            mmdb = os.environ.get('SUBMORPH_CLASH_MMDB') or \
                os.path.join(os.path.dirname(os.path.abspath(path)), 'Country.mmdb')
            if os.path.exists(mmdb):
                shutil.copy(mmdb, os.path.join(self.home, 'Country.mmdb'))

    def check(self, conf):
        """(ok, log) for one config file."""
        if self.kind == 'sing-box':
            rc, out, err = run([self.path, 'check', '-c', conf])
            return rc == 0, out + err
        if self.kind == 'xray':
            rc, out, err = run([self.path, 'run', '-test', '-c', conf])
            log = out + err
            return rc == 0 and 'Configuration OK' in log, log
        if self.kind == 'clash-premium':
            local = conf + '.premium.yaml'
            with open(conf, encoding='utf-8') as f:
                text = f.read()
            with open(local, 'w', encoding='utf-8') as f:
                f.write(Providers.localize(text))
            conf = local
        rc, out, err = run([self.path, '-d', self.home, '-t', '-f', conf])
        log = out + err
        return rc == 0 and 'test is successful' in log, log


# ---------- loopback provider server (Clash Premium) ----------

class Providers:
    """Serves a small list for every http provider a config names."""
    files = {}
    server = None
    ITEMS = {'domain': ['+.example.org'], 'ipcidr': ['91.108.4.0/22'],
             'classical': ['DOMAIN-SUFFIX,example.org', 'IP-CIDR,91.108.4.0/22,no-resolve']}
    PROXIES = b'proxies:\n  - {name: p1, type: trojan, server: a.example.com, port: 443, password: p}\n'

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = Providers.files.get(self.path)
            self.send_response(200 if body is not None else 404)
            self.end_headers()
            self.wfile.write(body if body is not None else b'not found')

        def log_message(self, *a):
            pass

    @classmethod
    def start(cls):
        if cls.server is None:
            cls.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), cls.Handler)
            threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        return cls.server.server_address[1]

    @classmethod
    def rule_list(cls, url, prov):
        path = url.split('?')[0].lower()
        fmt = str(prov.get('format') or '').lower()
        if path.endswith(('.txt', '.list')):
            fmt = 'text'
        elif path.endswith(('.yaml', '.yml')):
            fmt = 'yaml'
        items = cls.ITEMS.get(str(prov.get('behavior') or 'classical').lower(), cls.ITEMS['classical'])
        if fmt == 'text':
            return ('\n'.join(items) + '\n').encode()
        return ('payload:\n' + ''.join(f"  - '{i}'\n" for i in items)).encode()

    @classmethod
    def localize(cls, text):
        try:
            import yaml
        except ImportError:
            sys.exit('kernel-check: Clash Premium needs PyYAML (pip install pyyaml)')
        try:
            d = yaml.safe_load(text)
        except yaml.YAMLError:
            return text  # the kernel reports the YAML error itself
        if not isinstance(d, dict):
            return text
        port = cls.start()
        for key, body in (('rule-providers', cls.rule_list),
                          ('proxy-providers', lambda u, p: cls.PROXIES)):
            for _, prov in (d.get(key) or {}).items():
                url = prov.get('url') if isinstance(prov, dict) else None
                if not isinstance(url, str) or not url.startswith('http'):
                    continue
                n = len(cls.files) + 1
                cls.files[f'/p{n}'] = body(url, prov)
                text = text.replace(url, f'http://127.0.0.1:{port}/p{n}')
        return text


# ---------- submorph ----------

def submorph_bin():
    b = os.environ.get('SUBMORPH_BIN')
    if b:
        return b
    target_dir = os.environ.get('CARGO_TARGET_DIR') or os.path.join(ROOT, 'target')
    b = os.path.join(target_dir, 'release', 'submorph')
    if not os.path.exists(b):
        subprocess.run(['cargo', 'build', '--release', '--quiet'], cwd=ROOT, check=True)
    return b


def sing_box_release(version):
    """`--sing-box-version` for a sing-box kernel's `version` line."""
    m = re.search(r'\b(\d+)\.(\d+)\.', version)
    if m:
        major, minor = min((int(m.group(1)), int(m.group(2))), SINGBOX_NEWEST)
        return f'{major}.{minor}'
    return None


def mihomo_release(version):
    """`--mihomo-version` for a mihomo kernel's `-v` line (`Mihomo Meta
    v1.19.36 ...`; an Alpha build says `alpha-<commit>`)."""
    m = re.search(r'\bv?(\d+\.\d+\.\d+)\b', version)
    if m and not re.search(r'\balpha-', version):
        return m.group(1)
    return MIHOMO_NEWEST


def xray_release(version):
    """`--xray-version` for an Xray kernel's `version` line (`Xray 26.12.22 ...`);
    submorph maps a release after its newest line to that line."""
    m = re.search(r'\bXray\s+v?(\d+\.\d+\.\d+)', version)
    return m.group(1) if m else None


# target -> (kernel, option, release of that kernel's version line)
VERSION_OPTION = {
    'sing-box': ('sing-box', '--sing-box-version', sing_box_release),
    'mihomo': ('mihomo', '--mihomo-version', mihomo_release),
    'xray': ('xray', '--xray-version', xray_release),
}


def releases(kernels):
    """target -> (option, value) for each kernel under test that has one."""
    out = {}
    for target, (kind, flag, fn) in VERSION_OPTION.items():
        for k in kernels:
            if k.kind == kind and fn(k.version):
                out[target] = (flag, fn(k.version))
    return out


def convert(sub, sample, target, out, extra=()):
    rc, _, err = run([sub, '-t', target, '--diagnostics', 'none', *extra, '-o', out, sample])
    return rc == 0, short(err)


def roundtrip(sub, path):
    """(ok, detail): read a submorph output back (rendered as mihomo)."""
    rc, out, err = run([sub, '-t', 'mihomo', '--diagnostics', 'json', path])
    if rc != 0:
        return False, 'not read back: ' + short(err)
    try:
        diags = json.loads(err or '[]')
    except ValueError:
        return False, 'diagnostics are not JSON: ' + short(err)
    # A node mihomo has no outbound for (Unsupported) was read back fine;
    # it is the mihomo target that drops it.
    errors = [d for d in diags if d.get('severity') == 'error' and d.get('kind') != 'Unsupported']
    nodes = proxy_count(out)
    if errors:
        e = errors[0]
        return False, f'{len(errors)} error(s) reading it back, first: {e.get("location")}: {e.get("message")}'
    if not nodes:
        return False, 'read back with no nodes'
    return True, f'{nodes} nodes'


def proxy_count(mihomo_yaml):
    try:
        import yaml
        d = yaml.safe_load(mihomo_yaml)
        return len(d.get('proxies') or []) if isinstance(d, dict) else 0
    except ImportError:
        return len(re.findall(r'^  - (?:\{)?name: ', mihomo_yaml, re.M))


def shape(target, path):
    with open(path, encoding='utf-8') as f:
        text = f.read()
    if target == 'shadowrocket':
        m = re.search(r'^\[Proxy\]\s*$(.*?)(?=^\[|\Z)', text, re.M | re.S)
        n = len([l for l in (m.group(1) if m else '').splitlines()
                 if '=' in l and not l.lstrip().startswith(('#', ';', '//'))])
        return (n > 0, f'{n} nodes in [Proxy]') if n else (False, 'no [Proxy] nodes')
    try:
        import yaml
    except ImportError:
        return True, 'skipped (no PyYAML)'
    try:
        d = yaml.safe_load(text)
    except yaml.YAMLError as e:
        return False, 'invalid YAML: ' + short(str(e))
    nodes = d.get('proxies') if isinstance(d, dict) else None
    n = len([p for p in nodes or [] if isinstance(p, dict) and len(p) == 1])
    return (True, f'{n} proxies') if n else (False, 'no proxies')


# ---------- main ----------

def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--samples', default=SAMPLES,
                    help=f'benchmark samples (default {SAMPLES}); {KERNEL_SAMPLES} is always added')
    ap.add_argument('--out', default=os.path.join(ROOT, 'target', 'kernel-check'))
    ap.add_argument('--no-roundtrip', action='store_true', help='only the kernel checks')
    ap.add_argument('--summary', help='also write the Markdown table here')
    args = ap.parse_args()

    kernels = []
    work = os.path.abspath(args.out)
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    for kind, env in KERNEL_ENV.items():
        p = os.environ.get(env)
        if p:
            if not os.access(p, os.X_OK):
                sys.exit(f'kernel-check: {env}={p} is not an executable')
            kernels.append(Kernel(kind, p, work))
    if not kernels and args.no_roundtrip:
        sys.exit('kernel-check: no kernel given (set ' + ', '.join(KERNEL_ENV.values()) + ')')

    sub = submorph_bin()
    paths = {}  # sample name -> file
    for d in (args.samples, KERNEL_SAMPLES):
        for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if os.path.isfile(os.path.join(d, f)) and not NOT_INPUTS.search(f):
                paths.setdefault(f, os.path.join(d, f))
    samples = list(paths)
    if not samples:
        sys.exit(f'kernel-check: no samples in {args.samples}')
    rel = releases(kernels)

    rows = []  # (check, target, sample, ok, detail)
    kinds = {k.kind for k in kernels}
    targets = [t for t, ks in KERNEL_TARGETS.items() if kinds & set(ks)]
    if not args.no_roundtrip:
        targets += ROUNDTRIP_TARGETS + SHAPE_TARGETS
    for sample in samples:
        src = paths[sample]
        stem = sample.replace('.', '_')
        for t in targets:
            out = os.path.join(work, f'{stem}.{t}.{EXT.get(t, "conf")}')
            extra = rel.get(t, ())
            ok, err = convert(sub, src, t, out, extra)
            if not ok:
                rows.append(('convert', t, sample, False, err))
                continue
            for k in kernels:
                if k.kind not in KERNEL_TARGETS.get(t, []):
                    continue
                ok, log = k.check(out)
                with open(f'{out}.{k.kind}.log', 'w', encoding='utf-8') as f:
                    f.write(log)
                rows.append((k.kind, t, sample, ok, '' if ok else kernel_error(log)))
            if t in ROUNDTRIP_TARGETS:
                rows.append(('round-trip', t, sample, *roundtrip(sub, out)))
            elif t in SHAPE_TARGETS:
                rows.append(('shape', t, sample, *shape(t, out)))

    report(kernels, samples, rows, args.summary, work, rel)
    return 0 if all(r[3] for r in rows) else 1


def report(kernels, samples, rows, summary_path, work, rel=None):
    failed = [r for r in rows if not r[3]]
    print(f'samples: {", ".join(samples)}')
    for k in kernels:
        print(f'{k.kind}: {k.version}  ({k.path})')
    for t, (_, v) in (rel or {}).items():
        print(f'{t} output written for {v}')
    for check, target, sample, ok, detail in rows:
        if not ok or os.environ.get('KERNEL_CHECK_VERBOSE'):
            print(f'{"ok  " if ok else "FAIL"} {check:13} {target:12} {sample:14} {detail}')
    print(f'{len(rows) - len(failed)}/{len(rows)} checks passed; outputs and logs in {work}')

    # Markdown: one row per check, one column per sample.
    md = ['## submorph kernel compatibility', '']
    if kernels:
        md += [f'- **{k.kind}**: `{k.version}`' for k in kernels]
        md += [f'- {t} output written for `{v}`' for t, (_, v) in (rel or {}).items()]
        md += ['']
    pairs = []
    for r in rows:
        if (r[0], r[1]) not in pairs:
            pairs.append((r[0], r[1]))
    cell = {(r[0], r[1], r[2]): r for r in rows}
    md.append('| check | target | ' + ' | '.join(samples) + ' |')
    md.append('|---|---|' + '---|' * len(samples))
    for check, target in pairs:
        cells = []
        for s in samples:
            r = cell.get((check, target, s)) or cell.get(('convert', target, s))
            cells.append('' if r is None else ('✅' if r[3] else '❌'))
        md.append(f'| {check} | {target} | ' + ' | '.join(cells) + ' |')
    md.append('')
    md.append(f'**{len(rows) - len(failed)}/{len(rows)} checks passed.**')
    if failed:
        md += ['', '| check | target | sample | error |', '|---|---|---|---|']
        md += ['| %s | %s | %s | %s |' % (c, t, s, d.replace('|', '\\|')) for c, t, s, _, d in failed]
    text = '\n'.join(md) + '\n'
    for p in (summary_path, os.environ.get('GITHUB_STEP_SUMMARY')):
        if p:
            with open(p, 'a', encoding='utf-8') as f:
                f.write(text)


if __name__ == '__main__':
    sys.exit(main())

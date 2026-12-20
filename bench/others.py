#!/usr/bin/env python3
"""Smaller comparison for the targets other than mihomo / sing-box.

For each target a competitor offers (subconverter: surge, surfboard, quanx,
loon, clash; Sub-Store: surge, surfboard, loon, qx, stash, shadowrocket,
egern, clash) and for submorph, converts full.yaml and links.txt, then:

  nodes     how many nodes the output holds, counted from the text itself
            (Surge-style `[Proxy]` lines without direct/reject, Quantumult X
            `[server_local]` lines, YAML `proxies:` entries).
  reparse   the output read back by submorph's own Surge / Loon / Quantumult X
            / Clash parsers (`submorph -t mihomo --no-defaults`), how many
            nodes survive, and whether that mihomo config loads in mihomo -t.
            Shadowrocket and Egern have no parser in submorph: count only.
  direct    Clash YAML outputs are also loaded by mihomo as they are (Stash
            spells some fields differently, e.g. hysteria up-speed, so a
            direct mihomo load says nothing about Stash).

The client apps themselves (Surge, Loon, Quantumult X, Stash, Shadowrocket,
Egern, Surfboard) were NOT run: they are iOS/macOS/Android apps.

Sub-Store's producers emit node lines only (no sections); they are wrapped in
`[Proxy]` (Surge-style) or `[server_local]` (Quantumult X) before re-parsing.

  python3 bench/others.py            (run inside `unshare -rn` for offline)
Writes bench/out/others/{tool}/{sample}.{target}.{out,err} and
bench/out/others.json, bench/out/others.md.
"""
import json, os, re, subprocess, sys, tempfile, time, urllib.error, urllib.parse
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run  # noqa: E402
import score  # noqa: E402

OUT = os.path.join(HERE, 'out', 'others')
SAMPLES = ['full.yaml', 'links.txt']
# tool -> target -> how the tool is asked for it
TOOLS = {
    'submorph': {t: t for t in ['surge', 'surfboard', 'quantumultx', 'loon', 'clash', 'stash', 'shadowrocket', 'egern']},
    'sub-store': {'surge': 'Surge', 'surfboard': 'Surfboard', 'quantumultx': 'QX', 'loon': 'Loon', 'clash': 'Clash',
                  'stash': 'Stash', 'shadowrocket': 'Shadowrocket', 'egern': 'Egern'},
    'subconverter-tindy': {'surge': 'surge&ver=4', 'surfboard': 'surfboard', 'quantumultx': 'quanx', 'loon': 'loon', 'clash': 'clash'},
    'subconverter-asd': {'surge': 'surge&ver=4', 'surfboard': 'surfboard', 'quantumultx': 'quanx', 'loon': 'loon', 'clash': 'clash'},
    'subconverter-mcx': {'surge': 'surge&ver=4', 'surfboard': 'surfboard', 'quantumultx': 'quanx', 'loon': 'loon', 'clash': 'clash'},
    'subconverter-ext': {'surge': 'surge&ver=4', 'surfboard': 'surfboard', 'quantumultx': 'quanx', 'loon': 'loon', 'clash': 'clash'},
}
SURGE_LIKE = {'surge', 'surfboard', 'loon', 'shadowrocket'}
REPARSE = {'surge', 'surfboard', 'loon', 'quantumultx', 'clash', 'stash'}
NON_NODE = {'direct', 'reject', 'reject-tinygif', 'reject-drop', 'reject-no-drop', 'block'}


def section(text, names):
    cur, out = None, []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith('[') and s.endswith(']'):
            cur = s[1:-1].strip().lower()
            continue
        if cur in names and s and not s.startswith(('#', ';', '//')):
            out.append(s)
    return out


def has_sections(text):
    return bool(re.search(r'^\s*\[[A-Za-z _]+\]\s*$', text, re.M))


def count_nodes(target, text):
    if target in ('clash', 'stash', 'egern') or (target == 'shadowrocket' and not has_sections(text)):
        try:
            d = yaml.safe_load(text)
        except Exception:  # noqa: BLE001
            return None
        return len((d or {}).get('proxies') or []) if isinstance(d, dict) else None
    if target == 'quantumultx':
        lines = section(text, {'server_local'}) if has_sections(text) else [l.strip() for l in text.splitlines() if l.strip() and not l.startswith('#')]
        return sum(1 for l in lines if '=' in l)
    lines = section(text, {'proxy'}) if has_sections(text) else [l.strip() for l in text.splitlines() if l.strip() and not l.startswith('#')]
    n = 0
    for l in lines:
        if '=' not in l:
            continue
        typ = l.split('=', 1)[1].split(',')[0].strip().lower()
        if typ not in NON_NODE:
            n += 1
    return n


def wrap(target, text):
    if has_sections(text) or target in ('clash', 'stash', 'egern'):
        return text
    return ('[server_local]\n' if target == 'quantumultx' else '[Proxy]\n') + text


def sc_call(tool, arg, path):
    tgt, _, extra = arg.partition('&')
    q = run.sc_query(tool, tgt, path)
    if extra:
        k, _, v = extra.partition('=')
        q[k] = v
    url = f'http://127.0.0.1:{run.SC_PORTS[tool]}/sub?{urllib.parse.urlencode(q)}'
    try:
        with run.LOCAL.open(url, timeout=120) as r:
            return 0, r.read().decode('utf-8', 'replace'), ''
    except urllib.error.HTTPError as e:
        return e.code, '', f'HTTP {e.code}: ' + e.read()[:500].decode('utf-8', 'replace')
    except Exception as e:  # noqa: BLE001
        return 1, '', str(e)


def convert(tool, arg, path, out_path):
    if tool.startswith('subconverter'):
        rc, out, err = sc_call(tool, arg, path)
        if rc == 0:
            open(out_path, 'w').write(out)
        return rc, err
    res = run.run_one(tool, arg, path, out_path, None)
    return res['rc'], res['stderr']


def reparse(target, text):
    with tempfile.NamedTemporaryFile('w', suffix='.conf', delete=False) as f:
        f.write(wrap(target, text))
    try:
        r = subprocess.run([run.SUBMORPH, '-t', 'mihomo', '--no-defaults', '--diagnostics', 'none', f.name],
                           capture_output=True, text=True, timeout=60)
    finally:
        os.unlink(f.name)
    if r.returncode != 0:
        return 0, False, (r.stderr.strip().splitlines() or [''])[0][:120]
    d = yaml.safe_load(r.stdout) or {}
    n = len(d.get('proxies') or [])
    ok, msg = score.kernel_check('mihomo', r.stdout) if n else (False, 'no proxies')
    return n, ok, '' if ok else msg[-160:]


def main():
    os.makedirs(run.SCRATCH, exist_ok=True)
    score.ensure_geo()
    servers = run.SubconverterServers()
    for t in run.SC_PORTS:
        servers.start(t)
    rows = {}
    try:
        for tool, targets in TOOLS.items():
            d = os.path.join(OUT, tool)
            os.makedirs(d, exist_ok=True)
            for sample in SAMPLES:
                path = os.path.join(run.SAMPLES, sample)
                for target, arg in targets.items():
                    stem = os.path.join(d, f'{sample}.{target}')
                    rc, err = convert(tool, arg, path, stem + '.out')
                    open(stem + '.err', 'w').write(err)
                    text = open(stem + '.out', encoding='utf-8', errors='replace').read() if rc == 0 and os.path.exists(stem + '.out') else ''
                    r = {'rc': rc, 'nodes': count_nodes(target, text) if text else 0}
                    if not text:
                        r['error'] = err.strip()[-200:]
                    if text and target in REPARSE:
                        r['reparsed'], r['reparse_loads'], r['reparse_msg'] = reparse(target, text)
                    if text and target == 'clash':
                        r['direct_loads'], m = score.kernel_check('mihomo', text)
                        r['direct_msg'] = '' if r['direct_loads'] else m[-160:]
                    if tool == 'submorph':
                        r['diagnostics'] = sum(1 for l in err.splitlines() if re.match(r'(error|warning)\[', l))
                    rows[f'{tool}|{sample}|{target}'] = r
                    print(tool, sample, target, r, flush=True)
    finally:
        servers.stop_all()
    json.dump(rows, open(os.path.join(HERE, 'out', 'others.json'), 'w'), indent=1, ensure_ascii=False)
    report(rows)


def report(rows):
    src = {'full.yaml': len(score.truth_nodes('full.yaml')), 'links.txt': len(score.truth_nodes('links.txt'))}
    lines = ['# Other targets', '', f'Source nodes: full.yaml {src["full.yaml"]}, links.txt {src["links.txt"]}. '
             'Cell: nodes in output / nodes after re-parse by submorph · mihomo load of the re-parsed config '
             '(· direct mihomo load for Clash YAML). Client apps were not run.', '']
    targets = ['surge', 'surfboard', 'quantumultx', 'loon', 'clash', 'stash', 'shadowrocket', 'egern']
    for sample in SAMPLES:
        lines += [f'## {sample}', '', '| tool | ' + ' | '.join(targets) + ' |', '|---' * (len(targets) + 1) + '|']
        for tool in TOOLS:
            cells = []
            for t in targets:
                r = rows.get(f'{tool}|{sample}|{t}')
                if r is None:
                    cells.append('-')
                    continue
                if r['rc'] != 0 or not r['nodes']:
                    cells.append('no output' if r['rc'] != 0 else '0')
                    continue
                c = str(r['nodes'])
                if 'reparsed' in r:
                    c += f' / {r["reparsed"]} · {"ok" if r["reparse_loads"] else "FAIL"}'
                if 'direct_loads' in r and t == 'clash':
                    c += f' · direct {"ok" if r["direct_loads"] else "FAIL"}'
                cells.append(c)
            lines.append(f'| {tool} | ' + ' | '.join(cells) + ' |')
        lines.append('')
    open(os.path.join(HERE, 'out', 'others.md'), 'w').write('\n'.join(lines))
    print('wrote bench/out/others.md')


if __name__ == '__main__':
    if '--lo-up' in sys.argv:
        run.lo_up()
    if '--report' in sys.argv:
        report(json.load(open(os.path.join(HERE, 'out', 'others.json'))))
    else:
        main()

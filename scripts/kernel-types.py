#!/usr/bin/env python3
"""Lists the proxy and listener types a kernel release defines, read from its
source, and compares them with the types submorph has been reviewed against
(.github/kernel-types/<kernel>.txt), so a release that adds a protocol shows
up as a failing check instead of as nodes users find dropped.

  mihomo    adapter/parser.go     `case "<type>"` of `switch proxyType`  -> outbound
            listener/parse.go     `case "<type>"` of `switch proxyType`  -> inbound
  sing-box  every package         `inbound.Register[...](registry, C.TypeX`,
                                  likewise `outbound.` and `endpoint.`, with
                                  TypeX looked up in constant/proxy.go
  xray      infra/conf/xray.go    the keys of `inboundConfigLoader` and
                                  `outboundConfigLoader`

  python3 scripts/kernel-types.py list mihomo SRC
  python3 scripts/kernel-types.py check mihomo SRC [--known FILE] [--report FILE]

`check` exits 1 when the source has a type the known list lacks and writes a
Markdown report (new types first, then types the release no longer has).
A known list has one `<kind> <type>` per line (kind: inbound, outbound or
endpoint); `#` starts a comment.
"""
import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNELS = ('mihomo', 'sing-box', 'xray')


def read(src, rel):
    path = os.path.join(src, rel)
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except OSError as e:
        sys.exit(f'kernel-types: cannot read {path}: {e}')


def switch_cases(text, subject, where):
    """The string cases of the (only) `switch <subject> {` in a Go file."""
    m = re.search(r'\bswitch\s+' + re.escape(subject) + r'\s*\{', text)
    if not m:
        sys.exit(f'kernel-types: no `switch {subject}` in {where}; the source layout changed')
    depth, i = 1, m.end()
    while depth and i < len(text):
        depth += {'{': 1, '}': -1}.get(text[i], 0)
        i += 1
    body = text[m.end():i]
    found = set()
    for case in re.finditer(r'^\s*case\s+([^:\n]+):', body, re.M):
        found.update(re.findall(r'"([^"]+)"', case.group(1)))
    if not found:
        sys.exit(f'kernel-types: no string cases in `switch {subject}` in {where}')
    return found


def mihomo(src):
    types = {('outbound', t) for t in switch_cases(read(src, 'adapter/parser.go'), 'proxyType', 'adapter/parser.go')}
    types |= {('inbound', t) for t in switch_cases(read(src, 'listener/parse.go'), 'proxyType', 'listener/parse.go')}
    return types


def sing_box(src):
    consts = dict(re.findall(r'^\s*(Type\w+)\s*=\s*"([^"]+)"', read(src, 'constant/proxy.go'), re.M))
    if not consts:
        sys.exit('kernel-types: no Type constants in constant/proxy.go; the source layout changed')
    reg = re.compile(r'\b(inbound|outbound|endpoint)\.Register\[[^\]]*\]\(\s*\w+\s*,\s*C\.(Type\w+)')
    types = set()
    for d, dirs, files in os.walk(src):
        dirs[:] = [x for x in dirs if not x.startswith('.') and x not in ('test', 'docs')]
        for f in files:
            if not f.endswith('.go') or f.endswith('_test.go'):
                continue
            with open(os.path.join(d, f), encoding='utf-8', errors='replace') as fh:
                for kind, const in reg.findall(fh.read()):
                    if const not in consts:
                        sys.exit(f'kernel-types: {os.path.relpath(os.path.join(d, f), src)} registers C.{const}, which constant/proxy.go does not define')
                    types.add((kind, consts[const]))
    if not any(k == 'outbound' for k, _ in types):
        sys.exit('kernel-types: no outbound registrations found; the source layout changed')
    return types


def xray(src):
    text = read(src, 'infra/conf/xray.go')
    types = set()
    for var, kind in (('inboundConfigLoader', 'inbound'), ('outboundConfigLoader', 'outbound')):
        m = re.search(re.escape(var) + r'\s*=\s*NewJSONConfigLoader\(\s*ConfigCreatorCache\{(.*?)\n\s*\},', text, re.S)
        if not m:
            sys.exit(f'kernel-types: no {var} in infra/conf/xray.go; the source layout changed')
        names = re.findall(r'^\s*"([^"]+)"\s*:', m.group(1), re.M)
        if not names:
            sys.exit(f'kernel-types: {var} lists no protocols')
        types |= {(kind, n) for n in names}
    return types


EXTRACT = {'mihomo': mihomo, 'sing-box': sing_box, 'xray': xray}


def load_known(path):
    known = set()
    with open(path, encoding='utf-8') as f:
        for n, line in enumerate(f, 1):
            line = line.split('#', 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 2 or parts[0] not in ('inbound', 'outbound', 'endpoint'):
                sys.exit(f'kernel-types: {path}:{n}: expected `<inbound|outbound|endpoint> <type>`')
            known.add(tuple(parts))
    return known


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('mode', choices=('list', 'check'))
    ap.add_argument('kernel', choices=KERNELS)
    ap.add_argument('src', help='the kernel source tree at the release tag')
    ap.add_argument('--known', help='known-types list (default .github/kernel-types/<kernel>.txt)')
    ap.add_argument('--report', help='write the Markdown report here (check)')
    ap.add_argument('--release', default='', help='release name for the report')
    args = ap.parse_args()

    found = EXTRACT[args.kernel](args.src)
    if args.mode == 'list':
        for kind, t in sorted(found):
            print(f'{kind} {t}')
        return 0

    known = load_known(args.known or os.path.join(ROOT, '.github', 'kernel-types', f'{args.kernel}.txt'))
    new = sorted(found - known)
    gone = sorted(known - found)
    rel = f' {args.release}' if args.release else ''
    md = [f'## {args.kernel}{rel}: proxy and listener types', '']
    if new:
        md += [f'{len(new)} type(s) submorph has not been reviewed against:', '']
        md += [f'- {kind} `{t}`' for kind, t in new]
        md += ['', 'Decide for each whether submorph should read and write it (and in which '
               'targets), then add it to `.github/kernel-types/' + args.kernel + '.txt`.']
    else:
        md.append('No new types.')
    if gone:
        md += ['', f'No longer in this release ({len(gone)}): ' + ', '.join(f'{k} `{t}`' for k, t in gone)]
    text = '\n'.join(md) + '\n'
    print(text, end='')
    for p in (args.report, os.environ.get('GITHUB_STEP_SUMMARY')):
        if p:
            with open(p, 'a', encoding='utf-8') as f:
                f.write(text)
    return 1 if new else 0


if __name__ == '__main__':
    sys.exit(main())

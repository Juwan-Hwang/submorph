#!/usr/bin/env python3
"""Runs submorph and the competitors on every sample, for both targets.

Scoring (loading every output in sing-box 1.12 / 1.14 and mihomo, retention
against the truth files, error keywords, speed) is in bench/score.py.

Paths come from the environment:
  CONVERTERS   competitors' sources and subconverter builds (default ../converters)
  KERNELS      dir with sing-box-1.12.12, sing-box (1.14.x), mihomo (default $CONVERTERS/bin)
  SUBMORPH     submorph binary (default $CARGO_TARGET_DIR/release/submorph, else target/release)

  python3 bench/run.py            build submorph, run offline and online, score
  python3 bench/run.py --phase run --mode offline   (used internally)
  python3 bench/run.py --phase score                score existing outputs

The offline run happens in a network namespace with only loopback
(`unshare -rn`: a user namespace, no sudo needed), so a tool that needs the internet shows it in the results.
Outputs: bench/out/<mode>/<tool>/<sample>.<target>.{out,err,meta.json}.
"""
import argparse, json, os, shutil, signal, statistics, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CONV = os.environ.get('CONVERTERS') or os.path.join(os.path.dirname(os.path.dirname(HERE)), 'converters')
CACHE = os.path.join(HERE, 'runners', '.cache')
SAMPLES = os.path.join(HERE, 'samples')
OUT = os.path.join(HERE, 'out')
KERNELS = os.environ.get('KERNELS') or os.path.join(CONV, 'bin')
SUBMORPH = os.environ.get('SUBMORPH') or os.path.join(os.environ.get('CARGO_TARGET_DIR') or os.path.join(ROOT, 'target'), 'release', 'submorph')
NODE_PATH = os.path.join(CONV, 'sub-store-org_Sub-Store', 'backend', 'node_modules')

CONTENT_SAMPLES = ['full.yaml', 'full.json', 'links.txt', 'links.b64', 'singbox.json', 'messy.yaml']
ERROR_SAMPLES = sorted(os.listdir(os.path.join(SAMPLES, 'errors'))) if os.path.isdir(os.path.join(SAMPLES, 'errors')) else []
LARGE_SAMPLES = ['large.yaml', 'large.b64']
TARGETS = ['mihomo', 'sing-box']

SC_PORTS = {'subconverter-tindy': 25501, 'subconverter-asd': 25502, 'subconverter-mcx': 25503, 'subconverter-ext': 25504}
SC_DIRS = {'subconverter-tindy': 'sc-tindy', 'subconverter-asd': 'sc-asd', 'subconverter-mcx': 'sc-mcx', 'subconverter-ext': 'sc-ext'}
# SubConverter-Extended's portable release starts through start.sh (bundled
# glibc loader, config in base/pref.toml); skip its self-update check.
SC_CMDS = {'subconverter-ext': ['./start.sh']}
SC_ENV = {'subconverter-ext': {'SUBCONVERTER_SKIP_AUTO_UPDATE': '1'}}

# tool -> target -> how it is asked for that target (None: not offered)
TOOLS = {
    'submorph': {'mihomo': 'mihomo', 'sing-box': 'sing-box'},
    'sub-store': {'mihomo': 'mihomo', 'sing-box': 'sing-box'},
    'sublink-worker': {'mihomo': 'clash', 'sing-box': 'sing-box'},
    'subconverter-tindy': {'mihomo': 'clash', 'sing-box': None},
    'subconverter-asd': {'mihomo': 'clash', 'sing-box': 'singbox'},
    'subconverter-mcx': {'mihomo': 'clash', 'sing-box': 'singbox'},
    'subconverter-ext': {'mihomo': 'clash', 'sing-box': 'singbox'},
    'subboost': {'mihomo': 'mihomo', 'sing-box': None},
    'configflow': {'mihomo': 'mihomo', 'sing-box': None},
}
TOOL_INFO = {
    'submorph': 'this project',
    'sub-store': 'Sub-Store 2.44.55 proxy-utils (also the core of SubCase, and what ConfigFlow calls for links)',
    'sublink-worker': 'Sublink Worker (sublink-worker builders; also deployed at sub.haitunt.org)',
    'subconverter-tindy': 'subconverter v0.9.0 release, tindy2013 (backend of sub-web.wcc.best)',
    'subconverter-asd': 'subconverter v0.9.9, asdlokj1qpi233 fork (the active fork; sub-web style sites such as sub.v1.mk, amyconvert.com, sublink.dev run subconverter backends)',
    'subconverter-mcx': 'subconverter v0.9.2 (reports v0.9.1-mihomo), MetaCubeX fork',
    'subconverter-ext': 'SubConverter-Extended v1.16.0 release, Aethersailor fork (default_external_config cleared)',
    'subboost': 'SubBoost @subboost/core parser and Clash generator',
    'configflow': 'ConfigFlow backend parser and Mihomo node converter',
}


SCRATCH = os.path.join(CACHE, 'scratch')
MEMTIME = os.path.join(CACHE, 'memtime')  # built by setup.sh from runners/memtime.c


def timed(cmd, env=None, timeout=300, stdin=None, cwd=None):
    """Runs cmd under memtime; returns rc, stdout, stderr, seconds, max RSS in KiB.

    Falls back to wait4 from Python when memtime is missing; that RSS then
    includes the ~12 MB Python image the child starts from, so it is a ceiling.
    """
    with tempfile.TemporaryFile() as fo, tempfile.TemporaryFile() as fe, tempfile.NamedTemporaryFile('r') as tf:
        full = [MEMTIME, tf.name] + cmd if os.access(MEMTIME, os.X_OK) else cmd
        t0 = time.perf_counter()
        p = subprocess.Popen(full, stdout=fo, stderr=fe, env=env, cwd=cwd, stdin=stdin or subprocess.DEVNULL)
        while True:
            pid, status, ru = os.wait4(p.pid, os.WNOHANG)
            if pid:
                rc = os.waitstatus_to_exitcode(status)
                break
            if time.perf_counter() - t0 > timeout:
                p.kill()
                os.wait4(p.pid, 0)
                return 124, b'', b'timeout', float(timeout), 0
            time.sleep(0.002)
        secs, rss = time.perf_counter() - t0, ru.ru_maxrss
        p.returncode = rc
        if full is not cmd:
            try:
                secs, rss = tf.read().split()
                secs, rss = float(secs), int(rss)
            except ValueError:
                pass
        fo.seek(0)
        fe.seek(0)
        return rc, fo.read(), fe.read(), secs, rss


# subconverter runs on loopback; never route those requests through a proxy
# from the environment (which is unreachable in the offline namespace anyway).
LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def node_env():
    e = dict(os.environ)
    e['NODE_PATH'] = NODE_PATH
    e['SUBLINK_REPO'] = os.path.join(CONV, '7Sageer_sublink-worker')
    e['CONFIGFLOW_REPO'] = os.path.join(CONV, 'thsrite_configflow')
    return e


# --------------------------------------------------------------- subconverter
class SubconverterServers:
    def __init__(self):
        self.procs = {}

    def start(self, tool):
        d = os.path.join(CACHE, SC_DIRS[tool])
        env = dict(os.environ, **SC_ENV.get(tool, {}))
        p = subprocess.Popen(SC_CMDS.get(tool, ['./subconverter']), cwd=d, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.procs[tool] = p
        for _ in range(100):
            try:
                LOCAL.open(f'http://127.0.0.1:{SC_PORTS[tool]}/version', timeout=1).read()
                return
            except Exception:  # noqa: BLE001
                time.sleep(0.1)

    def stop(self, tool):
        p = self.procs.pop(tool, None)
        if p:
            os.killpg(p.pid, signal.SIGTERM)
            p.wait()

    def hwm_kib(self, tool):
        p = self.procs.get(tool)
        for line in open(f'/proc/{p.pid}/status'):
            if line.startswith('VmHWM'):
                return int(line.split()[1])
        return 0

    def stop_all(self):
        for t in list(self.procs):
            self.stop(t)


# SubConverter-Extended reads local files only from its own trusted config
# (a /sub request naming a file path is refused as an untrusted source), and
# its clash target turns an http(s) subscription into a proxy-provider that
# mihomo fetches later instead of converting it. So it gets each file inline
# as a data: URL, which it parses on the server for every target. The large
# samples exceed its request size limit as data: URLs; those are served from
# a loopback HTTP server, and the clash target asks for the node list
# (list=true), its only server-side conversion of a remote subscription.
# setup.sh points its default external config (normally fetched from
# jsDelivr) at a local copy.
SAMPLE_HTTP_PORT = 25599
SC_INLINE = {'subconverter-ext'}
_sample_server = None


def sample_server():
    """Serves bench/samples on loopback (started once, in a daemon thread)."""
    global _sample_server
    if _sample_server is None:
        import functools, http.server, threading
        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *a):
                pass
        handler = functools.partial(Quiet, directory=SAMPLES)
        _sample_server = http.server.ThreadingHTTPServer(('127.0.0.1', SAMPLE_HTTP_PORT), handler)
        threading.Thread(target=_sample_server.serve_forever, daemon=True).start()
    return _sample_server


def sc_url_param(path, tool=None):
    # A sub-web front end sends pasted links joined by '|'; a subscription
    # (file or Base64) is passed as its location.
    if path.endswith('links.txt'):
        return '|'.join(l.strip() for l in open(path) if l.strip())
    if tool in SC_INLINE:
        if os.path.basename(path) in LARGE_SAMPLES:
            sample_server()
            return f'http://127.0.0.1:{SAMPLE_HTTP_PORT}/' + urllib.parse.quote(os.path.basename(path))
        import base64
        return 'data:text/plain;base64,' + base64.b64encode(open(path, 'rb').read()).decode()
    return path


def sc_query(tool, target_arg, path):
    q = {'target': target_arg, 'url': sc_url_param(path, tool)}
    if tool in SC_INLINE and target_arg == 'clash' and os.path.basename(path) in LARGE_SAMPLES:
        q['list'] = 'true'
    if tool in SC_INLINE and target_arg != 'clash':
        # Its default external config minus the remote rule sets it would
        # download while converting for these targets (see setup.sh).
        q['config'] = 'Custom_Clash.offline.ini'
    return q


def run_one(tool, target_arg, path, out_path, servers):
    """Returns dict(rc, seconds, rss_kib, stderr) and writes out_path."""
    env = node_env()
    if tool == 'submorph':
        rc, _, err, s, m = timed([SUBMORPH, '-t', target_arg, '--diagnostics', 'text', '-o', out_path, path])
    elif tool == 'sub-store':
        rc, _, err, s, m = timed(['node', os.path.join(CACHE, 'substore.cjs'), path, target_arg, out_path], env=env, cwd=SCRATCH)  # it writes root.json / sub-store.json to cwd
    elif tool == 'sublink-worker':
        rc, _, err, s, m = timed(['node', os.path.join(HERE, 'runners', 'sublink.mjs'), path, 'sing-box' if target_arg == 'sing-box' else 'clash', out_path], env=env)
    elif tool == 'subboost':
        rc, _, err, s, m = timed(['node', os.path.join(CACHE, 'subboost.cjs'), path, out_path], env=env)
    elif tool == 'configflow':
        rc, _, err, s, m = timed([os.path.join(CACHE, 'cfvenv', 'bin', 'python'), os.path.join(HERE, 'runners', 'configflow.py'), path, out_path], env=env)
    elif tool.startswith('subconverter'):
        q = urllib.parse.urlencode(sc_query(tool, target_arg, path))
        url = f'http://127.0.0.1:{SC_PORTS[tool]}/sub?{q}'
        t0 = time.perf_counter()
        try:
            with LOCAL.open(url, timeout=120) as r:
                body, rc = r.read(), 0
        except urllib.error.HTTPError as e:
            body, rc = e.read(), e.code
        except Exception as e:  # noqa: BLE001
            body, rc = str(e).encode(), 1
        s = time.perf_counter() - t0
        m = servers.hwm_kib(tool)
        if rc == 0:
            open(out_path, 'wb').write(body)
            err = b''
        else:
            err = f'HTTP {rc}: '.encode() + body[:2000]
    else:
        raise ValueError(tool)
    if rc != 0 and os.path.exists(out_path) and tool != 'submorph':
        pass
    return {'rc': rc, 'seconds': s, 'rss_kib': m, 'stderr': err.decode('utf-8', 'replace')[-6000:]}


def phase_run(mode):
    base = os.path.join(OUT, mode)
    os.makedirs(SCRATCH, exist_ok=True)
    shutil.rmtree(base, ignore_errors=True)
    servers = SubconverterServers()
    for t in SC_PORTS:
        servers.start(t)
    try:
        jobs = [(s, os.path.join(SAMPLES, s)) for s in CONTENT_SAMPLES] + [('errors/' + s, os.path.join(SAMPLES, 'errors', s)) for s in ERROR_SAMPLES]
        for tool, targets in TOOLS.items():
            d = os.path.join(base, tool)
            os.makedirs(os.path.join(d, 'errors'), exist_ok=True)
            for sname, path in jobs:
                for target, arg in targets.items():
                    if arg is None or (sname.startswith('errors/') and target != 'mihomo' and tool != 'submorph'):
                        continue
                    stem = os.path.join(d, f'{sname}.{target}')
                    res = run_one(tool, arg, path, stem + '.out', servers)
                    open(stem + '.err', 'w').write(res.pop('stderr'))
                    json.dump(res, open(stem + '.meta.json', 'w'))
        if mode == 'offline':
            speed = {}
            for tool, targets in TOOLS.items():
                for sname in LARGE_SAMPLES:
                    path = os.path.join(SAMPLES, sname)
                    for target, arg in targets.items():
                        if arg is None:
                            continue
                        runs = []
                        for i in range(3):
                            if tool in SC_PORTS:
                                servers.stop(tool)
                                servers.start(tool)
                            out_path = os.path.join(base, tool, f'{sname}.{target}.out')
                            res = run_one(tool, arg, path, out_path, servers)
                            runs.append(res)
                        ok = [r for r in runs if r['rc'] == 0]
                        speed[f'{tool}|{sname}|{target}'] = {
                            'ok': len(ok) == 3,
                            'seconds': statistics.median(r['seconds'] for r in runs),
                            'rss_kib': max(r['rss_kib'] for r in runs),
                            'error': '' if ok else runs[0]['stderr'][-300:],
                            'how': 'HTTP request to a running server; RSS is the server peak' if tool in SC_PORTS else 'whole process, from start to exit',
                        }
            json.dump(speed, open(os.path.join(base, 'speed.json'), 'w'), indent=1)
    finally:
        servers.stop_all()


def lo_up():
    """Sets IFF_UP on lo (SIOCGIFFLAGS / SIOCSIFFLAGS) inside a fresh network namespace."""
    import fcntl, socket, struct
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    flags = struct.unpack('16sH14s', fcntl.ioctl(sk, 0x8913, struct.pack('16sH14s', b'lo', 0, b'')))[1]
    fcntl.ioctl(sk, 0x8914, struct.pack('16sH14s', b'lo', flags | 1, b''))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--phase', choices=['all', 'run', 'score'], default='all')
    ap.add_argument('--mode', choices=['offline', 'online'], default='offline')
    ap.add_argument('--lo-up', action='store_true', help=argparse.SUPPRESS)
    a = ap.parse_args()
    if a.lo_up:
        lo_up()
    if a.phase == 'run':
        phase_run(a.mode)
        return
    if a.phase == 'all':
        if not os.environ.get('SUBMORPH'):
            subprocess.run(['cargo', 'build', '--release', '--quiet'], cwd=ROOT, check=True)
        subprocess.run([sys.executable, os.path.join(HERE, 'make_samples.py')], check=True)
        # A user namespace with its own network namespace: only loopback, no
        # sudo. Bring lo up from Python (iproute2 may be missing), then run.
        subprocess.run(['unshare', '-rn', '--', sys.executable, os.path.abspath(__file__), '--phase', 'run', '--mode', 'offline', '--lo-up'], check=True)
        phase_run('online')
    import score  # noqa: E402  (bench/score.py)
    score.main()


if __name__ == '__main__':
    sys.path.insert(0, HERE)
    main()

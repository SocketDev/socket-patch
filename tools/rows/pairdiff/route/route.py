#!/usr/bin/env python3
"""route.py <route_home> <pnpm> <port> <set-label> <label=binary>...: hosted scans of the projects under
<route_home>/proj through the stand-in service on <port>, once per binary in a fresh copy, with three
spellings of the lock. Reports where binaries disagree, which route main took, and whether the real pnpm
takes main's lock (`install --frozen-lockfile`, a fresh copy, an empty store)."""
import sys, os, re, json, shutil, subprocess, hashlib
home, pn, port, setl = sys.argv[1:5]
bins = [a.split('=', 1) for a in sys.argv[5:]]
env = dict(os.environ, SOCKET_TELEMETRY_DISABLED='1', SOCKET_NO_CONFIG='1', CI='1', NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
API = ['--api-url', 'http://127.0.0.1:' + port, '--api-token', 'tok', '--org', 'o', '--patch-server-url', 'http://127.0.0.1:' + port]
FILES = ['pnpm-lock.yaml', 'pnpm-workspace.yaml', 'package.json']
def rd(p):
    try:
        with open(p, 'rb') as f: return f.read()
    except FileNotFoundError: return None
def variants():
    yield 'plain', lambda b: b
    yield 'crlf', lambda b: b.replace(b'\n', b'\r\n')
    yield 'noenvdoc', lambda b: b[b.index(b'\n---\n') + 5:] if b.startswith(b'---\n') and b'\n---\n' in b else None
def norm(s, proj): return re.sub(r'\d{4}-\d\d-\d\dT[\d:.]+Z', '<T>', s.replace(proj, '<P>'))
def summ(out):
    try: j = json.loads(out)
    except Exception: return 'not json: ' + out[:120]
    acts = {}
    for e in j.get('events', []):
        k = e.get('action', '?') + ('/' + e['errorCode'] if e.get('errorCode') else '')
        acts[k] = acts.get(k, 0) + 1
    return '%s %s w%s' % (j.get('status'), acts, sorted(set(w.get('code', '').replace('redirect_', '') for w in j.get('warnings', []))))
for label in sorted(os.listdir(os.path.join(home, 'proj'))):
    src = os.path.join(home, 'proj', label, 'proj')
    for vname, fn in variants():
        lock0 = fn(rd(os.path.join(src, 'pnpm-lock.yaml')))
        if lock0 is None: continue
        res = {}
        for bl, binary in bins:
            w = os.path.join(home, 'work', setl, label, vname, bl); proj = os.path.join(w, 'proj')
            if os.path.exists(w): shutil.rmtree(w)
            os.makedirs(w); shutil.copytree(src, proj, symlinks=True)
            open(os.path.join(proj, 'pnpm-lock.yaml'), 'wb').write(lock0)
            start = {f: rd(os.path.join(proj, f)) for f in FILES}
            rec = {}
            for step, cmd in (('scan1', ['scan', '--mode', 'hosted', '--yes', '--json']), ('scan2', ['scan', '--mode', 'hosted', '--yes', '--json']), ('undo', ['rollback', '--yes', '--json'])):
                p = subprocess.run([binary] + cmd + API + ['--cwd', proj], env=env, capture_output=True, timeout=300)
                files = {f: rd(os.path.join(proj, f)) for f in FILES}
                rec[step] = (p.returncode, norm(p.stdout.decode('utf-8', 'replace'), proj), norm(p.stderr.decode('utf-8', 'replace'), proj), files)
                for f, b in files.items():
                    if b is not None: open(os.path.join(w, step + '.' + f), 'wb').write(b)
                open(os.path.join(w, step + '.out'), 'w').write(rec[step][1])
            rec['restored'] = all(rec['undo'][3][f] == start[f] for f in FILES)
            res[bl] = rec
        base = bins[0][0]; diffs = []
        for bl, _ in bins[1:]:
            for step in ('scan1', 'scan2', 'undo'):
                a, b = res[base][step], res[bl][step]
                what = [n for n, x, y in (('code', a[0], b[0]), ('stdout', a[1], b[1]), ('stderr', a[2], b[2])) if x != y] + [f for f in FILES if a[3][f] != b[3][f]]
                if what: diffs.append('%s~%s %s: %s' % (base, bl, step, ','.join(what)))
        last = bins[-1][0]; r = res[last]
        ws = r['scan1'][3]['pnpm-workspace.yaml'] or b''
        route = 'registry' if b'namedRegistries' in ws or b'registries:' in ws else ('trust' if b'trustLockfile' in ws else 'none')
        # the oracle: the real pnpm on main's lock
        fresh = os.path.join(home, 'work', setl, label, vname, 'fresh'); os.makedirs(fresh)
        for f in FILES:
            b = res[last]['scan2'][3][f]
            if b is not None: open(os.path.join(fresh, f), 'wb').write(b)
        p = subprocess.run([pn, 'install', '--frozen-lockfile', '--store-dir', fresh + '-store', '--config.virtualStoreType=project'], cwd=fresh, env=env, capture_output=True, timeout=600)
        marks = subprocess.run('grep -rl "socket-patched" node_modules --include=*.js 2>/dev/null | wc -l', shell=True, cwd=fresh, capture_output=True).stdout.decode().strip()
        err = re.findall(r'ERR_PNPM_\w+', (p.stdout + p.stderr).decode('utf-8', 'replace'))
        print('ROW %s/%s/%s | %s | route=%s | %s: %s | rescan %s | undo exit %d restored=%s | frozen install exit %d %s, %s patched files' % (
            setl, label, vname, '; '.join(diffs) or 'binaries agree', route, last, summ(r['scan1'][1]), summ(r['scan2'][1]), r['undo'][0], r['restored'], p.returncode, ','.join(sorted(set(err))), marks), flush=True)

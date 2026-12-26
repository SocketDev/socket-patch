#!/usr/bin/env python3
"""pairdiff.py <rows_home> <pm> <variants.py> <label=binary>... [--only name,name] [--steps a;b;c]

One fixture of `socket-patch-bench serve <pm>/hosted` (its log at
<rows_home>/fx/<pm>.serve.log), copied once per variant and per binary, changed by
the variant, then driven through the same commands by each binary. Prints the
variants where two binaries disagree on a step's exit code, stdout, stderr or on
the files the project holds afterwards.
"""
import sys, os, re, json, shutil, subprocess, hashlib, importlib.util, shlex

def load_env(log):
    line = open(log).read().strip().splitlines()[-1]
    parts = shlex.split(line)
    assert parts[0] == 'env' and parts[1] == '-i'
    env = {}
    i = 2
    while '=' in parts[i] and not parts[i].startswith('/'):
        k, v = parts[i].split('=', 1)
        env[k] = v
        i += 1
    cwd = parts[parts.index('--cwd') + 1]
    return env, cwd

def tree(root):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x != '.git']
        for f in files:
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root)
            try:
                if os.path.islink(p):
                    out[rel] = ('LINK ' + os.readlink(p).replace(root, '<P>')).encode()
                else:
                    out[rel] = open(p, 'rb').read()
            except OSError as e:
                out[rel] = ('ERR %s' % e.strerror).encode()
        for dname in dirs:
            p = os.path.join(d, dname)
            if os.path.islink(p):
                out[os.path.relpath(p, root)] = ('LINK ' + os.readlink(p).replace(root, '<P>')).encode()
    return out

NOISE = [
    (re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z'), '<TIME>'),
    (re.compile(r'"(durationMs|elapsedMs|elapsed_ms|duration_ms)":\s*\d+'), r'"\1": <N>'),
    (re.compile(r'127\.0\.0\.1:\d+'), '127.0.0.1:<PORT>'),
    (re.compile(r'urn:uuid:[0-9a-f-]{36}'), 'urn:uuid:<ID>'),
]
def norm(text, proj):
    text = text.replace(proj, '<P>')
    if text.startswith('{') and '"events"' in text:
        # `rollback --json` lists its events in an order that changes from run to run.
        try:
            doc = json.loads(text)
            doc['events'] = sorted(doc.get('events', []), key=lambda e: json.dumps(e, sort_keys=True))
            text = json.dumps(doc, indent=1, sort_keys=True)
        except ValueError:
            pass
    for rx, rep in NOISE:
        text = rx.sub(rep, text)
    return text

def main():
    args = sys.argv[1:]
    only = None; steps = None
    if '--only' in args:
        i = args.index('--only'); only = set(args[i+1].split(',')); del args[i:i+2]
    if '--steps' in args:
        i = args.index('--steps'); steps = [s.split() for s in args[i+1].split(';')]; del args[i:i+2]
    extra = {}
    while '--env' in args:
        i = args.index('--env'); k, v = args[i+1].split('=', 1); extra[k] = v; del args[i:i+2]
    home, pm, varfile = args[:3]
    bins = [a.split('=', 1) for a in args[3:]]
    env, fixture = load_env(os.path.join(home, 'fx', pm + '.serve.log'))
    env.update(extra)
    spec = importlib.util.spec_from_file_location('variants', varfile)
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    steps = steps or getattr(mod, 'STEPS')
    work = os.path.join(home, 'work', pm)
    os.makedirs(work, exist_ok=True)
    ctx = mod.context(fixture, env, bins[0][1], work) if hasattr(mod, 'context') else None
    report = []
    names = [n for n in mod.VARIANTS if only is None or n in only]
    for name in names:
        results = {}
        for label, binary in bins:
            proj = os.path.join(work, name, label, 'project')
            if os.path.exists(os.path.dirname(proj)):
                shutil.rmtree(os.path.dirname(proj))
            os.makedirs(os.path.dirname(proj))
            shutil.copytree(fixture, proj, symlinks=True)
            try:
                mod.VARIANTS[name](proj, ctx)
            except mod.Skip as e:
                results = None; print('SKIP', name, e); break
            before = tree(proj)
            rec = []
            for step in steps:
                cmd = [binary] + step + ['--cwd', proj]
                p = subprocess.run(cmd, env=env, capture_output=True, timeout=300)
                after = tree(proj)
                rec.append({
                    'step': ' '.join(step), 'code': p.returncode,
                    'stdout': norm(p.stdout.decode('utf-8', 'replace'), proj),
                    'stderr': norm(p.stderr.decode('utf-8', 'replace'), proj),
                    'tree': {k: hashlib.sha256(v).hexdigest()[:16] for k, v in after.items()},
                    'same_as_start': after == before,
                })
                with open(os.path.join(os.path.dirname(proj), 'step%d.out' % len(rec)), 'w') as f:
                    f.write('$ %s\nexit %d\n--- stdout\n%s\n--- stderr\n%s\n' % (' '.join(step), p.returncode, rec[-1]['stdout'], rec[-1]['stderr']))
            results[label] = rec
        if results is None:
            continue
        base_label = bins[0][0]
        line = [name]
        for label, _ in bins[1:]:
            diffs = []
            for a, b in zip(results[base_label], results[label]):
                for key in ('code', 'stdout', 'stderr', 'tree'):
                    if a[key] != b[key]:
                        diffs.append('%s:%s' % (a['step'].split()[0] + str(results[base_label].index(a) + 1), key))
            line.append('%s vs %s: %s' % (base_label, label, ', '.join(diffs) if diffs else 'same'))
        summary = ' | '.join('%s=%d%s' % (r['step'].split()[0], r['code'], '' if not r['same_as_start'] else '(tree as at start)') for r in results[base_label])
        print('ROW', ' ; '.join(line), '[', summary, ']')
        report.append((name, results))
    json.dump({n: r for n, r in report}, open(os.path.join(work, 'report.json'), 'w'))

if __name__ == '__main__':
    main()

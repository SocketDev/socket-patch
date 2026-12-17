#!/usr/bin/env python3
"""mkvar.py <base dir> <out dir>: write one variant directory per mutation of a pnpm project."""
import json, os, shutil, sys
base, out = sys.argv[1], sys.argv[2]
shutil.rmtree(out, ignore_errors=True)
os.makedirs(out)

def variant(name, fn):
    d = os.path.join(out, name)
    shutil.copytree(base, d, ignore=shutil.ignore_patterns('.git', 'node_modules'))
    fn(d)

def pj(d, rel='package.json', **kv):
    p = os.path.join(d, rel); j = json.load(open(p)); j.update(kv)
    open(p, 'w').write(json.dumps(j, indent=2) + '\n')

def ws(d, add=None, text=None):
    p = os.path.join(d, 'pnpm-workspace.yaml')
    if text is not None:
        open(p, 'w').write(text)
    else:
        open(p, 'a').write(add)

def rw(d, rel, fn):
    p = os.path.join(d, rel); b = open(p, 'rb').read(); open(p, 'wb').write(fn(b))

for label, pm in [('pm13', 'pnpm@13.0.0-alpha.0'), ('pm12', 'pnpm@12.29.0'), ('pm1120', 'pnpm@11.20.0'),
                  ('pm1123', 'pnpm@11.23.0'), ('pm1119', 'pnpm@11.19.0'), ('pm10', 'pnpm@10.28.0'),
                  ('pm104', 'pnpm@10.4.0'), ('pm9', 'pnpm@9.15.0'), ('pm8', 'pnpm@8.15.9'),
                  ('pm12hash', 'pnpm@12.29.0+sha512.' + 'a' * 128), ('pmyarn', 'yarn@4.9.2'),
                  ('pmbad', 'pnpm'), ('pm13x', 'pnpm@13.0.0')]:
    variant(label, lambda d, pm=pm: pj(d, packageManager=pm))
for label, rng in [('eng1120', '>=11.20'), ('eng1123', '>=11.23'), ('eng12', '>=12'), ('eng12c', '^12.0.0'),
                   ('eng13', '>=13.0.0-alpha.0'), ('eng13b', '>=13'), ('eng11x', '11.x'), ('engstar', '*'),
                   ('eng12or13', '^12 || ^13'), ('eng10', '>=10'), ('eng1122_13', '>=11.22 <14')]:
    variant(label, lambda d, rng=rng: pj(d, engines={'pnpm': rng}))
variant('dev12', lambda d: pj(d, devEngines={'packageManager': {'name': 'pnpm', 'version': '^12.0.0'}}))
variant('dev13', lambda d: pj(d, devEngines={'packageManager': {'name': 'pnpm', 'version': '>=13.0.0-alpha.0'}}))
variant('devlist', lambda d: pj(d, devEngines={'packageManager': [{'name': 'npm', 'version': '>=10'}, {'name': 'pnpm', 'version': '^12.0.0'}]}))
variant('pm12_eng9', lambda d: pj(d, packageManager='pnpm@12.29.0', engines={'pnpm': '>=9'}))
variant('member_pm9', lambda d: (pj(d, packageManager='pnpm@12.29.0'), pj(d, 'packages/a/package.json', packageManager='pnpm@9.15.0')))
variant('member_only_pm12', lambda d: pj(d, 'packages/a/package.json', packageManager='pnpm@12.29.0'))
# workspace file
variant('ws_allow', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, "allowBuilds:\n  ms: true\n  fsevents: false\n  'react@18.2.0': true\n")))
variant('ws_allow11', lambda d: (pj(d, packageManager='pnpm@11.25.0'), ws(d, "allowBuilds:\n  ms: true\n  fsevents: false\n")))
variant('ws_allow_nopin', lambda d: ws(d, "allowBuilds:\n  ms: true\n"))
variant('ws_onlybuilt', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, "onlyBuiltDependencies:\n  - ms\n  - fsevents\n")))
variant('ws_override', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, "overrides:\n  ms: 2.1.3\n")))
variant('ws_override_sel', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, "overrides:\n  'chalk>supports-color': 7.2.0\n")))
variant('ws_override_other', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, "overrides:\n  lodash: 4.17.21\n")))
variant('pj_override', lambda d: pj(d, packageManager='pnpm@12.29.0', pnpm={'overrides': {'ms': '2.1.3'}}))
variant('ws_ownreg', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, "namedRegistries:\n  socket: https://example.com/npm/\n")))
variant('ws_trust_false', lambda d: ws(d, "trustLockfile: false\n"))
variant('ws_trust_true', lambda d: ws(d, "trustLockfile: true\n"))
variant('ws_trust_true_pm12', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, "trustLockfile: true\n")))
variant('ws_crlf', lambda d: (pj(d, packageManager='pnpm@12.29.0'), rw(d, 'pnpm-workspace.yaml', lambda b: b.replace(b'\n', b'\r\n'))))
variant('ws_bom', lambda d: (pj(d, packageManager='pnpm@12.29.0'), rw(d, 'pnpm-workspace.yaml', lambda b: b'\xef\xbb\xbf' + b)))
variant('ws_nonl', lambda d: (pj(d, packageManager='pnpm@12.29.0'), rw(d, 'pnpm-workspace.yaml', lambda b: b.rstrip(b'\n'))))
variant('ws_comment_tail', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, "# trailing comment\n")))
variant('ws_flow', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, "overrides: {}\nregistries: {}\n")))
variant('ws_anchor', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, "x-shared: &shared\n  lodash: 4.17.21\noverrides: *shared\n")))
variant('ws_json_style', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, text='{"packages": ["packages/*"], "catalog": {"is-number": "7.0.0"}}\n')))
variant('ws_tabs', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, "minimumReleaseAge: 1440\t# tab comment\n")))
variant('ws_registries_user', lambda d: (pj(d, packageManager='pnpm@13.0.0-alpha.0'), ws(d, "registries:\n  default: https://registry.npmjs.org/\n  '@corp': https://npm.corp.example/\n")))
variant('ws_named_user', lambda d: (pj(d, packageManager='pnpm@12.29.0'), ws(d, "namedRegistries:\n  corp: https://npm.corp.example/\n")))
# lock bytes
variant('lock_crlf', lambda d: (pj(d, packageManager='pnpm@12.29.0'), rw(d, 'pnpm-lock.yaml', lambda b: b.replace(b'\n', b'\r\n'))))
variant('lock_bom', lambda d: (pj(d, packageManager='pnpm@12.29.0'), rw(d, 'pnpm-lock.yaml', lambda b: b'\xef\xbb\xbf' + b)))
variant('lock_nonl', lambda d: (pj(d, packageManager='pnpm@12.29.0'), rw(d, 'pnpm-lock.yaml', lambda b: b.rstrip(b'\n'))))
variant('lock_crlf_nopin', lambda d: rw(d, 'pnpm-lock.yaml', lambda b: b.replace(b'\n', b'\r\n')))
variant('all_crlf', lambda d: [rw(d, r, lambda b: b.replace(b'\n', b'\r\n')) for r in ('pnpm-lock.yaml', 'pnpm-workspace.yaml', 'package.json')])
variant('npmrc', lambda d: (pj(d, packageManager='pnpm@12.29.0'), open(d + '/.npmrc', 'w').write('registry=https://npm.corp.example/\ntrust-lockfile=false\n')))
variant('pj_bom', lambda d: (pj(d, packageManager='pnpm@12.29.0'), rw(d, 'package.json', lambda b: b'\xef\xbb\xbf' + b)))
print(len(os.listdir(out)), 'variants in', out)

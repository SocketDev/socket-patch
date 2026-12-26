#!/bin/bash
# vstate.sh: one line on a vendored npm project: manifest records, ledger entries, artifacts on disk, lock entries wired to .socket/vendor
python3 - <<'PY'
import json,os,glob
m=json.load(open('.socket/manifest.json'))['patches'] if os.path.exists('.socket/manifest.json') else {}
s=json.load(open('.socket/vendor/state.json'))['entries'] if os.path.exists('.socket/vendor/state.json') else {}
arts=sorted(os.path.basename(p) for p in glob.glob('.socket/vendor/npm/*/*.tgz'))
lock=open('package-lock.json').read()
wired=sorted(set(__import__('re').findall(r'file:\.socket/vendor/npm/[0-9a-f-]+/(ms-[0-9.]+)\.tgz', lock)))
print('   records:',[k.split('@')[1] for k in m],'| ledger:',[k.split('@')[1] for k in s],'| artifacts:',arts,'| lock wired:',wired)
PY

#!/bin/bash
# mstate.sh <dir>: one line: manifest records | vendor ledger entries | artifacts | hosted pins in the lock | apkg file state | blobs
cd "$1"; python3 - <<'PY'
import json,os,glob,re
m=sorted(json.load(open('.socket/manifest.json'))['patches']) if os.path.exists('.socket/manifest.json') else None
s=sorted(json.load(open('.socket/vendor/state.json'))['entries']) if os.path.exists('.socket/vendor/state.json') else None
arts=len(glob.glob('.socket/vendor/npm/*/*.tgz'))
lock=open('package-lock.json').read() if os.path.exists('package-lock.json') else ''
pins=len(re.findall(r'patch\.socket\.dev/patch/', lock))
f=open('node_modules/apkg/index.js').read() if os.path.exists('node_modules/apkg/index.js') else ''
print('   records:',m,'| ledger:',s,'| artifacts:',arts,'| hosted pins:',pins,'| apkg:', 'patched' if 'patched' in f else 'original','| blobs:',len(os.listdir('.socket/blobs')) if os.path.isdir('.socket/blobs') else 0)
PY

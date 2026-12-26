#!/bin/bash
# addlegs.sh <dir> [vendored] [hosted]: add a vendored entry (vpartial 1.0.0, empty wiring) and/or a hosted npm pin (left-pad 1.3.0) to an mkmixed.sh tree
set -e
d=$1; shift
U1=11111111-1111-4111-8111-111111111111; U=9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f
for leg in "$@"; do case $leg in
vendored)
  mkdir -p "$d/.socket/vendor/npm/$U1"; printf tgz > "$d/.socket/vendor/npm/$U1/package.tgz"
  python3 - "$d" $U1 <<'PY'
import json,sys
d,u=sys.argv[1:]
m=json.load(open(d+'/.socket/manifest.json'))
m['patches']['pkg:npm/vpartial@1.0.0']={"uuid":u,"exportedAt":"2024-01-01T00:00:00Z","files":{},"vulnerabilities":{},"description":"one","license":"MIT","tier":"free"}
json.dump(m,open(d+'/.socket/manifest.json','w'))
json.dump({"version":1,"entries":{"pkg:npm/vpartial@1.0.0":{"ecosystem":"npm","basePurl":"pkg:npm/vpartial@1.0.0","uuid":u,"artifact":{"path":".socket/vendor/npm/%s/package.tgz"%u},"wiring":[]}}},open(d+'/.socket/vendor/state.json','w'))
PY
  ;;
hosted)
  cat > "$d/package-lock.json" <<JSON
{
  "name": "proj",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "proj", "version": "1.0.0", "dependencies": { "apkg": "1.0.0", "left-pad": "1.3.0" } },
    "node_modules/apkg": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/apkg/-/apkg-1.0.0.tgz",
      "integrity": "sha512-APKG=="
    },
    "node_modules/left-pad": {
      "version": "1.3.0",
      "resolved": "https://patch.socket.dev/patch/npm/left-pad/1.3.0/$U/left-pad-1.3.0.tgz",
      "integrity": "sha512-PATCHED130=="
    }
  }
}
JSON
  ;;
esac; done

#!/bin/bash
# go.sh <new-work-dir> <cli> <repo>: does `trivy fs .` report more after a Go patch than before?
# One module that requires github.com/stretchr/testify v1.7.0 (no advisory of its own) and
# gopkg.in/yaml.v3 v3.0.1. testify's own go.mod requires yaml.v3 v3.0.0-20200313102051-9f266ea9e77c
# (CVE-2022-28948), which the build never selects. Rows: before; agent (`apply --offline`: a
# replace to .socket/go-patches/); vendored (`vendor` through ../undofail/drive.sh); the control
# (the user's own replace to a directory copy of the untouched module); each patched row again
# with the VEX document. TRIVY, TRIVY_CACHE as ../trivyrows/tv.sh. Refuses a work directory that exists.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; REPO=$3; HERE=$(cd "$(dirname "$0")" && pwd); . "$HERE/../trivyrows/lib.sh"
MOD=${MOD:-github.com/stretchr/testify}; VER=${VER:-v1.7.0}; FILE=${FILE:-assert/assertions.go}
EXTRA=${EXTRA:-gopkg.in/yaml.v3 v3.0.1}
UA=4d5e6f70-8192-4a1b-8c2d-0123456789ac
mkdir -p "$W/gopath" "$W/gocache" "$W/home" "$W/app/cmd/app"
export GOPATH="$W/gopath" GOCACHE="$W/gocache" HOME="$W/home" GOFLAGS=-modcacherw GOTOOLCHAIN=local GOTELEMETRY=off
unset GOWORK GOBIN GOMODCACHE GOOS GOARCH
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
show() { python3 - "$1" <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw[raw.index('{'):])
except Exception: print('    ' + raw.strip()[-400:]); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, [(ev.get('action'), ev.get('errorCode')) for ev in e.get('events',[])], [w.get('code') for w in e.get('warnings',[])])
PY
}
mods() { (cd "$1" && find . -name go.mod | sort | tr '\n' ' '); }
built() { echo "  [$1] the build runs: $(cd "$2" && go run ./cmd/app 2>&1 | tail -1); the module's $FILE: $(tail -c 40 "$(cd "$2" && go list -m -f '{{.Dir}}' $MOD)/$FILE" | grep -q socket-patched && echo PATCHED || echo upstream); the build's yaml.v3: $(cd "$2" && go list -m -f '{{.Version}}' gopkg.in/yaml.v3); go.mod: $(grep '^replace' "$2/go.mod" | sed "s|$W|<W>|g" | cut -c1-200)"; echo "  [$1] go.mod files in the project: $(mods "$2")"; }
cd "$W/app" && git init -q . && printf 'module example.com/app\n\ngo 1.21\n\nrequire %s %s\n\nrequire %s\n' $MOD $VER "$EXTRA" > go.mod
printf 'package main\n\nimport (\n\t"fmt"\n\n\t"github.com/stretchr/testify/assert"\n\t"gopkg.in/yaml.v3"\n)\n\nfunc main() {\n\tvar v map[string]int\n\terr := yaml.Unmarshal([]byte("a: 1"), &v)\n\tfmt.Println(assert.ObjectsAreEqual(v["a"], 1), err)\n}\n' > cmd/app/main.go
go mod tidy > "$W/tidy.log" 2>&1 || { echo "go mod tidy failed"; tail -5 "$W/tidy.log"; exit 1; }
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
echo "== $(go version | cut -d' ' -f3), $("$TRIVY" --version | head -1), $MOD $VER; its own go.mod requires: $(grep 'yaml' "$GOPATH/pkg/mod/$MOD@$VER/go.mod" | tr -s ' \t' ' ')"
echo "   the project's go.mod requires: $(grep -v '^$\|^module\|^go \|^require ($\|^)$' "$W/app/go.mod" | tr -s ' \t\n' ' ')"
built before "$W/app"; "$TV" before "$W/app"
# agent
cp -a "$W/app" "$W/agent"
python3 "$HERE/../stage.py" "$W/agent" "$UA=pkg:golang/$MOD@$VER=$FILE=$GOPATH/pkg/mod/$MOD@$VER/$FILE=\n// socket-patched\n" > /dev/null
"$BIN" apply --offline --json --cwd "$W/agent" > "$W/agent.json" 2> "$W/agent.err"; echo "  \$ socket-patch apply --offline   exit $?"; show "$W/agent.json"
built agent "$W/agent"; after agent "$W/agent"
# vendored
cp -a "$W/app" "$W/vendored"; mkdir -p "$W/vendored/.socket"; cp -r "$W/agent/.socket/manifest.json" "$W/agent/.socket/blobs" "$W/vendored/.socket/"
bash "$HERE/../undofail/drive.sh" "$REPO" "$W/vendored" "GOMODCACHE=$GOPATH/pkg/mod|GOPATH=$GOPATH|GOCACHE=$GOCACHE|GOFLAGS=-modcacherw|GOTOOLCHAIN=local" "vendor|--json|--cwd|$W/vendored" > "$W/vendored.out" 2>&1
sed -n '/^--stdout--/,/^--stderr--/p' "$W/vendored.out" | grep -v '^--' > "$W/vendored.json"
echo "  \$ socket-patch vendor   $(head -1 "$W/vendored.out")"; show "$W/vendored.json"
built vendored "$W/vendored"; after vendored "$W/vendored"
# control
cp -a "$W/app" "$W/control"; (cd "$W/control" && mkdir third_party && cp -r "$GOPATH/pkg/mod/$MOD@$VER" third_party/mod && chmod -R u+w third_party && go mod edit -replace $MOD=./third_party/mod)
echo "  (control: no socket-patch; the user's own replace to a directory copy of the untouched module)"
built control "$W/control"; "$TV" control "$W/control"

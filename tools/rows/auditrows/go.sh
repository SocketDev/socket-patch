#!/bin/bash
# go.sh <new-work-dir> <cli> <repo>: does govulncheck still name a Go module after socket-patch
# replaces it? One module on golang.org/x/text v0.3.6 whose main calls language.ParseAcceptLanguage
# (GO-2021-0113 and GO-2022-1059 reach it). govulncheck over the source and over the built binary:
#   before     the untouched project (the control)
#   agent      a staged record (../stage.py) and `apply --offline`: a replace to .socket/go-patches/
#   vendored   the same record and `vendor` through ../undofail/drive.sh (build the repository's
#              scratch_drive test target first): a replace to .socket/vendor/golang/<uuid>/
#   hosted     `get <uuid> --mode hosted` against ./goapi.py, the patched module published to a
#              file proxy as patch.socket.dev/gopatch/<uuid>: the fork-style replace
#   control    no socket-patch: the user's own replace to a directory copy of the untouched module
# GOVULN=<govulncheck binary> (GOBIN=<dir> go install golang.org/x/vuln/cmd/govulncheck@latest) and
# GOVULNDB=<directory of OSV entries>. vuln.go.dev is out of the sandbox's reach; the entries are the
# data/osv/GO-*.json files of the golang.org/x/vulndb module zip, which the module proxy serves
# (https://proxy.golang.org/golang.org/x/vulndb/@latest, then /@v/<version>.zip with curl -L).
# The script refuses a work directory that exists and stops its stand-in by pid.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; REPO=$3; HERE=$(cd "$(dirname "$0")" && pwd)
GV="${GOVULN:?} -db file://${GOVULNDB:?}"; PORT=${PORT:-8761}
MOD=golang.org/x/text; VER=v0.3.6; FILE=language/parse.go
UA=4d5e6f70-8192-4a1b-8c2d-0123456789ab; UH=55555555-5555-4555-8555-555555555555; SMOD=patch.socket.dev/gopatch/$UH; SVER=$VER-socketpatch.1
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
gv() { # gv <label> <project>
  local out rc; out=$(cd "$2" && $GV ./... 2>&1); rc=$?; printf '%s\n' "$out" > "$W/gv-$1.log"
  echo "  [$1] \$ govulncheck ./...            exit $rc; $(printf '%s' "$out" | grep -c '^Vulnerability #') called; $(printf '%s' "$out" | grep -E 'Your code is affected|No vulnerabilities found|vulnerabilities in modules you require' | tr -s ' ' | tr '\n' ' ' | cut -c1-200)"
  (cd "$2" && go build -o "$W/$1.bin" ./cmd/app) || { echo "  [$1] build failed"; return; }
  out=$($GV -mode binary "$W/$1.bin" 2>&1); rc=$?
  echo "  [$1] \$ govulncheck -mode binary     exit $rc; $(printf '%s' "$out" | grep -E 'Your code is affected|No vulnerabilities found' | tr '\n' ' ' | cut -c1-120)| $(go version -m "$W/$1.bin" | grep -A1 "$MOD" | tr -s '\t ' ' ' | tr '\n' ' ' | sed "s|$W|<W>|g" | cut -c1-200)"
  echo "  [$1] the build runs: $(cd "$2" && go run ./cmd/app en-US 2>&1 | tail -1); the module's $FILE: $(tail -c 40 "$(cd "$2" && go list -m -f '{{.Dir}}' $MOD)/$FILE" | grep -q socket-patched && echo PATCHED || echo upstream); go.mod: $(grep '^replace' "$2/go.mod" | sed "s|$W|<W>|g" | cut -c1-200)"
}
cd "$W/app" && git init -q . && printf 'module example.com/app\n\ngo 1.21\n\nrequire %s %s\n' $MOD $VER > go.mod
printf 'package main\n\nimport (\n\t"fmt"\n\t"os"\n\n\t"golang.org/x/text/language"\n)\n\nfunc main() {\n\ttags, _, err := language.ParseAcceptLanguage(os.Args[1])\n\tfmt.Println(tags, err)\n}\n' > cmd/app/main.go
go mod tidy > "$W/tidy.log" 2>&1 || { echo "go mod tidy failed"; exit 1; }
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
echo "== $(go version | cut -d' ' -f3), $($GOVULN -version 2>/dev/null | grep Scanner | tr -d ' '), $MOD $VER, $(ls "$GOVULNDB" | wc -l) entries in the database"
gv before "$W/app"
# agent
cp -a "$W/app" "$W/agent"
python3 "$HERE/../stage.py" "$W/agent" "$UA=pkg:golang/$MOD@$VER=$FILE=$GOPATH/pkg/mod/$MOD@$VER/$FILE=\n// socket-patched\n" > /dev/null
"$BIN" apply --offline --json --cwd "$W/agent" > "$W/agent.json" 2> "$W/agent.err"; echo "  \$ socket-patch apply --offline   exit $?"; show "$W/agent.json"
gv agent "$W/agent"
# vendored
cp -a "$W/app" "$W/vendored"; mkdir -p "$W/vendored/.socket"; cp -r "$W/agent/.socket/manifest.json" "$W/agent/.socket/blobs" "$W/vendored/.socket/"
bash "$HERE/../undofail/drive.sh" "$REPO" "$W/vendored" "GOMODCACHE=$GOPATH/pkg/mod|GOPATH=$GOPATH|GOCACHE=$GOCACHE|GOFLAGS=-modcacherw|GOTOOLCHAIN=local" "vendor|--json|--cwd|$W/vendored" > "$W/vendored.out" 2>&1
sed -n '/^--stdout--/,/^--stderr--/p' "$W/vendored.out" | grep -v '^--' > "$W/vendored.json"
echo "  \$ socket-patch vendor   $(head -1 "$W/vendored.out")"; show "$W/vendored.json"
gv vendored "$W/vendored"
# hosted
mkdir -p "$W/proxy/$SMOD/@v" "$W/stage/$SMOD@$SVER" && cp -r "$W/agent/.socket/go-patches/$MOD@$VER/." "$W/stage/$SMOD@$SVER/" && rm -f "$W/stage/$SMOD@$SVER/.upstream-go.sum"
printf '{"Version":"%s"}' $SVER > "$W/proxy/$SMOD/@v/$SVER.info"; cp "$W/stage/$SMOD@$SVER/go.mod" "$W/proxy/$SMOD/@v/$SVER.mod"; printf '%s\n' $SVER > "$W/proxy/$SMOD/@v/list"
(cd "$W/stage" && zip -q -r "$W/proxy/$SMOD/@v/$SVER.zip" "$SMOD@$SVER")
SUMS=$(mkdir -p "$W/harvest" && cd "$W/harvest" && GOPATH="$W/harvest/gopath" GOPROXY="file://$W/proxy" GOSUMDB=off go mod download -json "$SMOD@$SVER" 2>&1)
ZH=$(printf '%s' "$SUMS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Sum"])'); MH=$(printf '%s' "$SUMS" | python3 -c 'import json,sys; print(json.load(sys.stdin)["GoModSum"])')
python3 -c "import json,sys; m=json.load(open(sys.argv[1])); r=list(m['patches'].values())[0]; r['uuid']=sys.argv[2]; r['publishedAt']='2026-01-01T00:00:00Z'; print(json.dumps(r))" "$W/agent/.socket/manifest.json" $UH > "$W/record.json"
python3 "$HERE/goapi.py" $PORT $MOD $VER $UH $SVER "$ZH" "$MH" "$W/record.json" 2> "$W/api.log" & PID=$!; trap 'kill $PID 2>/dev/null' EXIT; sleep 1
cp -a "$W/app" "$W/hosted"
"$BIN" get $UH --mode hosted --json --yes --cwd "$W/hosted" --api-url http://127.0.0.1:$PORT --org o --api-token fake > "$W/hosted.json" 2> "$W/hosted.err"; echo "  \$ socket-patch get <uuid> --mode hosted   exit $?"; show "$W/hosted.json"
GOPROXY="file://$W/proxy,https://proxy.golang.org" gv hosted "$W/hosted"
# control
cp -a "$W/app" "$W/control"; (cd "$W/control" && mkdir third_party && cp -r "$GOPATH/pkg/mod/$MOD@$VER" third_party/text && chmod -R u+w third_party && go mod edit -replace $MOD=./third_party/text)
echo "  (control: no socket-patch; the user's own replace to a directory copy of the untouched module)"
gv control "$W/control"

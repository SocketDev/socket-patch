#!/bin/bash
# govend.sh <new-work-dir> <cli> <repo>: the same project with the module vendored (`vendor`
# through ../undofail/drive.sh: a copy under .socket/vendor/golang/<uuid>/ and a replace),
# committed; then a formatter over the whole checkout (FMT, default `gofmt -w .`), and what the
# CLI says: `vendor --check`, `vex`, `vendor` again, `repair`, the check again, then the
# formatter again and each undo from a copy of that state.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; REPO=$3; HERE=$(cd "$(dirname "$0")" && pwd); ROWS=${ROWS:-$HERE/..}
MOD=${MOD:-github.com/stretchr/testify}; VER=${VER:-v1.7.0}; FILE=${FILE:-assert/assertions.go}
EXTRA=${EXTRA:-gopkg.in/yaml.v3 v3.0.1}; FMT=${FMT:-gofmt -w .}
UA=4d5e6f70-8192-4a1b-8c2d-0123456789ac
mkdir -p "$W/gopath" "$W/gocache" "$W/home" "$W/app/cmd/app"
export GOPATH="$W/gopath" GOCACHE="$W/gocache" HOME="$W/home" GOFLAGS=-modcacherw GOTOOLCHAIN=local GOTELEMETRY=off
unset GOWORK GOBIN GOMODCACHE GOOS GOARCH
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
GOENV="GOMODCACHE=$GOPATH/pkg/mod|GOPATH=$GOPATH|GOCACHE=$GOCACHE|GOFLAGS=-modcacherw|GOTOOLCHAIN=local"
show() { python3 - "$1" <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw[raw.index('{'):])
except Exception: print('    ' + raw.strip()[-700:]); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, [(ev.get('action'), ev.get('errorCode'), (ev.get('error') or ev.get('detail') or ev.get('reason') or '')[:260]) for ev in e.get('events',[])][:6], [w.get('code') for w in e.get('warnings',[])])
PY
}
vexdoc() { python3 - "$1" <<'PY'
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception as e: print('    no document:', str(e)[:120]); sys.exit()
for s in d.get('statements',[]):
    v=s.get('vulnerability',{})
    print('    statement:', s.get('status'), v.get('name'), 'products:', [p.get('@id') for p in s.get('products',[])], (s.get('impact_statement') or '')[:120])
PY
}
sp() { local l=$1; shift
  (cd "$P" && "$BIN" "$@" > "$W/$l.out" 2> "$W/$l.err"); local rc=$?
  echo "  \$ socket-patch $*   exit $rc"; show "$W/$l.out"
  [ -s "$W/$l.err" ] && sed "s|$W|<W>|g" "$W/$l.err" | head -${ERRLINES:-6} | cut -c1-600 | sed 's/^/    stderr: /'
  return $rc; }
drv() { local l=$1; shift; local a; a=$(IFS='|'; echo "$*")
  bash "$ROWS/undofail/drive.sh" "$REPO" "$P" "$GOENV" "$a|--cwd|$P" > "$W/$l.raw" 2>&1
  sed -n '/^--stdout--/,/^--stderr--/p' "$W/$l.raw" | grep -v '^--' > "$W/$l.out"
  echo "  \$ socket-patch $* (through the stand-in)   $(head -1 "$W/$l.raw")"; show "$W/$l.out"
  sed -n '/^--stderr--/,$p' "$W/$l.raw" | grep -v '^--' | sed "s|$W|<W>|g" | head -${ERRLINES:-4} | cut -c1-600 | sed 's/^/    stderr: /'; }
vex() { rm -f "$P/socket.vex.json"
  out=$(cd "$P" && "$BIN" vex --output socket.vex.json --product pkg:generic/app@1.0.0 2>&1); rc=$?
  echo "  \$ socket-patch vex --output socket.vex.json   exit $rc; $(printf '%s' "$out" | tr '\n' ' ' | sed "s|$W|<W>|g" | cut -c1-600)"
  [ -e "$P/socket.vex.json" ] && vexdoc "$P/socket.vex.json"; rm -f "$P/socket.vex.json"; }
built() { echo "  [$1] go build ./...: $(cd "$P" && go build ./... 2>&1 | tail -1; echo "exit $?"); go run: $(cd "$P" && go run ./cmd/app 2>&1 | tail -1); the built module's $FILE ends: $(tail -c 20 "$(cd "$P" && go list -m -f '{{.Dir}}' $MOD)/$FILE" | tr '\n' ' ')"; rm -f "$P/app"; }
st() { echo "  [$1] git status: $(cd "$P" && git status --short | wc -l) paths: $(cd "$P" && git status --short | sed 's|\.socket/vendor/golang/[^/]*/[^ ]*@[^/]*/|<copy>/|' | head -${STLINES:-4} | tr '\n' ';')"; }
ci() { (cd "$P" && git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm "$1" >/dev/null 2>&1); }
P="$W/app"
cd "$P" && git init -q . && printf 'module example.com/app\n\ngo 1.21\n\nrequire %s %s\n\nrequire %s\n' $MOD $VER "$EXTRA" > go.mod
printf 'package main\n\nimport (\n\t"fmt"\n\n\t"github.com/stretchr/testify/assert"\n\t"gopkg.in/yaml.v3"\n)\n\nfunc main() {\n\tvar v map[string]int\n\terr := yaml.Unmarshal([]byte("a: 1"), &v)\n\tfmt.Println(assert.ObjectsAreEqual(v["a"], 1), err)\n}\n' > cmd/app/main.go
go mod tidy > "$W/tidy.log" 2>&1 || { echo "go mod tidy failed"; tail -5 "$W/tidy.log"; exit 1; }
ci init
echo "== $(go version | cut -d' ' -f3), $MOD $VER vendored, the patched file $FILE; formatter: $FMT"
python3 "$ROWS/stage.py" "$P" "$UA=pkg:golang/$MOD@$VER=$FILE=$GOPATH/pkg/mod/$MOD@$VER/$FILE=\n// socket-patched\n" > /dev/null
drv vendor0 vendor --json
ci vendored
echo "   under .socket/vendor: $(cd "$P" && find .socket/vendor -maxdepth 3 | head -8 | tr '\n' ' ')"
echo "-- baseline (committed)"; sp check0 vendor --check --json; vex; built baseline
echo "-- the formatter: $FMT"; (cd "$P" && eval "$FMT" > "$W/fmt.log" 2>&1; echo "   exit $?"; tail -2 "$W/fmt.log" | cut -c1-200); st formatted
ci formatted; built formatted
sp check1 vendor --check --json; ERRLINES=14 sp check1h vendor --check
vex
[ -n "${STOP_AFTER_FMT:-}" ] && exit 0
cd "$W"; cp -a "$P" "$W/fmt0"
echo "-- vendor again (a rerun)"; drv vendor1 vendor --json; st "after vendor"; sp check2 vendor --check --json
echo "-- repair, from the formatted commit"; rm -rf "$P"; cp -a "$W/fmt0" "$P"
drv repair repair --json; st "after repair"; sp check3 vendor --check --json; vex; built "after repair"
echo "   against the vendored commit: $(cd "$P" && git diff --stat HEAD~1 | tail -1)"
for undo in "vendor --revert --json" "rollback --yes --offline --json" "remove pkg:golang/$MOD@$VER --yes --offline --json"; do
  echo "-- from the formatted commit: $undo"; rm -rf "$P"; cp -a "$W/fmt0" "$P"
  sp undo $undo; st "after the undo"; built "after the undo"
  echo "   go.mod replace lines: $(grep -c '^replace' "$P/go.mod"); left under .socket: $(cd "$P" && find .socket -type f | sed 's|\.socket/blobs/.*|.socket/blobs/*|' | sort -u | head -6 | tr '\n' ' '); against init, without .socket: $(cd "$P" && git diff --stat HEAD~2 -- . ':!.socket' | tail -1)"
done

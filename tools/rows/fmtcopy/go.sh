#!/bin/bash
# go.sh <new-work-dir> <cli>: a Go project patched in agent mode (`apply --offline`: a copy under
# .socket/go-patches/ and a replace), committed; then a formatter over the whole checkout
# (FMT, default `gofmt -w .`), and what the CLI says about the rewritten copy:
# `apply --check`, `vex`, the remedy `apply --offline`, the check again, `rollback`.
# MOD, VER, FILE: the module and the file the stand-in patch appends a comment line to.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd); ROWS=${ROWS:-$HERE/..}
MOD=${MOD:-github.com/stretchr/testify}; VER=${VER:-v1.7.0}; FILE=${FILE:-assert/assertions.go}
EXTRA=${EXTRA:-gopkg.in/yaml.v3 v3.0.1}; FMT=${FMT:-gofmt -w .}
UA=4d5e6f70-8192-4a1b-8c2d-0123456789ac
mkdir -p "$W/gopath" "$W/gocache" "$W/home" "$W/app/cmd/app"
export GOPATH="$W/gopath" GOCACHE="$W/gocache" HOME="$W/home" GOFLAGS=-modcacherw GOTOOLCHAIN=local GOTELEMETRY=off
unset GOWORK GOBIN GOMODCACHE GOOS GOARCH
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
show() { python3 - "$1" <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw[raw.index('{'):])
except Exception: print('    ' + raw.strip()[-600:]); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, [(ev.get('action'), ev.get('errorCode'), (ev.get('error') or ev.get('detail') or '')[:160]) for ev in e.get('events',[])], [w.get('code') for w in e.get('warnings',[])])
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
sp() { # sp <label> <args...>: run in the project, print exit and the json summary
  local l=$1; shift
  (cd "$P" && "$BIN" "$@" > "$W/$l.out" 2> "$W/$l.err"); local rc=$?
  echo "  \$ socket-patch $*   exit $rc"; show "$W/$l.out"
  [ -s "$W/$l.err" ] && sed "s|$W|<W>|g" "$W/$l.err" | head -${ERRLINES:-6} | sed 's/^/    stderr: /'
  return $rc
}
vex() { local l=$1; rm -f "$P/socket.vex.json"
  out=$(cd "$P" && "$BIN" vex --output socket.vex.json --product pkg:generic/app@1.0.0 2>&1); rc=$?
  echo "  \$ socket-patch vex --output socket.vex.json   exit $rc; $(printf '%s' "$out" | tr '\n' ' ' | sed "s|$W|<W>|g" | cut -c1-500)"
  [ -e "$P/socket.vex.json" ] && vexdoc "$P/socket.vex.json"; rm -f "$P/socket.vex.json"; }
built() { echo "  [$1] go build ./...: $(cd "$P" && go build ./... 2>&1 | tail -1; echo "exit $?"); go run: $(cd "$P" && go run ./cmd/app 2>&1 | tail -1); the built module's $FILE ends: $(tail -c 20 "$(cd "$P" && go list -m -f '{{.Dir}}' $MOD)/$FILE" | tr '\n' ' ')"; rm -f "$P/app"; }
st() { echo "  [$1] git status: $(cd "$P" && git status --short | wc -l) paths: $(cd "$P" && git status --short | sed 's|\.socket/go-patches/[^ ]*@[^/]*/|<copy>/|' | head -${STLINES:-4} | tr '\n' ';')"; }
P="$W/app"
cd "$P" && git init -q . && printf 'module example.com/app\n\ngo 1.21\n\nrequire %s %s\n\nrequire %s\n' $MOD $VER "$EXTRA" > go.mod
printf 'package main\n\nimport (\n\t"fmt"\n\n\t"github.com/stretchr/testify/assert"\n\t"gopkg.in/yaml.v3"\n)\n\nfunc main() {\n\tvar v map[string]int\n\terr := yaml.Unmarshal([]byte("a: 1"), &v)\n\tfmt.Println(assert.ObjectsAreEqual(v["a"], 1), err)\n}\n' > cmd/app/main.go
go mod tidy > "$W/tidy.log" 2>&1 || { echo "go mod tidy failed"; tail -5 "$W/tidy.log"; exit 1; }
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init
echo "== $(go version | cut -d' ' -f3), $MOD $VER, the patched file $FILE; formatter: $FMT"
echo "   gofmt -l . before the patch: $(gofmt -l . | wc -l) files"
python3 "$ROWS/stage.py" "$P" "$UA=pkg:golang/$MOD@$VER=$FILE=$GOPATH/pkg/mod/$MOD@$VER/$FILE=\n// socket-patched\n" > /dev/null
sp apply0 apply --offline --json
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm patched
COPY=".socket/go-patches/$MOD@$VER"
echo "   gofmt -l . after the patch: $(gofmt -l . | wc -l) files; the patched file among them: $(gofmt -l . | grep -c "$COPY/$FILE")"
echo "-- baseline (committed)"; sp check0 apply --check --json; vex vex0; built baseline
echo "-- the formatter: $FMT"; (cd "$P" && eval "$FMT" > "$W/fmt.log" 2>&1; echo "   exit $?"); st formatted
echo "   the patched file: $(cd "$P" && git diff --stat -- "$COPY/$FILE" | tail -1)"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm formatted
built formatted
sp check1 apply --check --json; ERRLINES=12 sp check1h apply --check
vex vex1
if [ -n "${STOP_AFTER_FMT:-}" ]; then exit 0; fi
echo "-- the remedy the check prints"
sp apply1 apply --offline --json; st "after apply"; sp check2 apply --check --json; vex vex2; built "after apply"
echo "-- the formatter again, then rollback"
(cd "$P" && eval "$FMT" > /dev/null 2>&1); git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm formatted2 >/dev/null
sp rollback rollback --offline --yes --json; st "after rollback"; built "after rollback"
echo "   go.mod replace lines: $(grep -c '^replace' "$P/go.mod"); .socket/go-patches: $(ls "$P/.socket/go-patches" 2>/dev/null | wc -l) entries"

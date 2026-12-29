#!/bin/bash
# govendb.sh <goclone work dir> <cli> <repo>: the second remedy of the agent scan's skip line,
# `socket-patch scan --mode vendored`, on the fresh clone goclone.sh left (<work>/b: a Go module
# patched in agent mode, the upstream module never in this machine's cache). Run goclone.sh with
# STOP_BEFORE_NEWER=1 first. Rows: the recorded patch on offer and a newer one, each through
# `scan --mode agent --yes` (the control: what the skip says) and `scan --mode vendored --yes`;
# after each the build, both checks and `vex`; then each undo on the same machine.
#
# The vendoring service is the suites' stand-in, held by `scratch_two` (scratch_two.rs appended
# to ../undofail/scratch_drive.rs in <repo>/crates/socket-patch-cli/tests/, never committed). It
# serves from machine A, which holds the upstream module: <work>/a/app for the recorded patch,
# <work>/an/app (a copy of A that took the newer patch with a real `get`) for the newer one,
# each copied to <work>/s<n> with the record's two blobs written beside it.
set -u
W=$(cd "$1" && pwd); BIN=$2; R=$3; HERE=$(cd "$(dirname "$0")" && pwd)
M=${MOD:-github.com/stretchr/testify}; V=${VER:-v1.7.0}; FILE=${FILE:-assert/assertions.go}; PURL=pkg:golang/$M@$V; PORT=${PORT:-8831}
export GOFLAGS=-modcacherw GOTOOLCHAIN=local GOTELEMETRY=off SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost
unset GOWORK GOBIN GOMODCACHE GOOS GOARCH
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o"; APIP="--api-url|http://127.0.0.1:$PORT|--api-token|tok|--org|o"
machine() { export GOPATH="$W/$1/gopath" GOCACHE="$W/$1/gocache" HOME="$W/$1/home"; P="$W/$1/app"; }
api() { [ -n "${APID:-}" ] && kill "$APID" 2>/dev/null; GOAPI_SEED=$1 python3 "$HERE/goapi.py" $PORT "$W/apiv.log" "$PURL" "$FILE" "$W/a/gopath/pkg/mod/$M@$V/$FILE" & APID=$!; sleep 0.8; }
trap '[ -n "${APID:-}" ] && kill "$APID" 2>/dev/null' EXIT
filt() { grep -v -e '^$' -e 'api-token does not look' -e 'Got: tok' | sed "s|$W|<W>|g" | head -${N:-8} | cut -c1-${CUT:-420} | sed 's/^/      /'; }
sp() { (cd "$P" && env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy "$BIN" "$@" > "$W/v.out" 2> "$W/v.err"); local rc=$?
  echo "  \$ socket-patch $(echo "$*" | sed 's| --api-url.*||')   exit $rc"; cat "$W/v.out" "$W/v.err" | filt; return $rc; }
two() { local srv=$1; shift; local a; a=$(IFS='|'; echo "$*"); local DRV; DRV=$(ls -t "$R"/target/debug/deps/scratch_drive-* | grep -v '\.d$' | head -1)
  (cd "$R/crates/socket-patch-cli" && SCRATCH_PROJ="$P" SCRATCH_SRV_PROJ="$srv" SCRATCH_SRV_ENV="GOMODCACHE=$W/a/gopath/pkg/mod" \
    SCRATCH_ENV="GOMODCACHE=$GOPATH/pkg/mod|GOPATH=$GOPATH|GOCACHE=$GOCACHE|GOFLAGS=-modcacherw|GOTOOLCHAIN=local|HOME=$HOME" \
    SCRATCH_ARGS="$a|--cwd|$P|$APIP" CARGO_MANIFEST_DIR="$R/crates/socket-patch-cli" \
    "$DRV" --ignored --exact scratch_two --nocapture > "$W/two.raw" 2>&1)
  echo "  \$ socket-patch $* (the stand-in serves $(echo "$srv" | sed "s|$W|<W>|"))   $(grep '^SCRATCH exit' "$W/two.raw")"
  sed -n '/^--stdout--/,/^test scratch_two/p' "$W/two.raw" | grep -v -e '^--std' -e '^test scratch_two' | filt; }
rec() { python3 - "$P" "$PURL" <<'PY'
import json,sys,os
p,purl=sys.argv[1],sys.argv[2]
def j(f):
    try: return json.load(open(os.path.join(p,f)))
    except Exception: return None
m=j('.socket/manifest.json'); s=j('.socket/vendor/state.json')
mu=((m or {}).get('patches') or {}).get(purl,{}).get('uuid','none')[:8]
su=[ (e.get('record') or {}).get('uuid', e.get('uuid','?'))[:8] for e in ((s or {}).get('entries') or {}).values()]
print(f"manifest: {mu}; ledger: {su or 'none'}", end='')
PY
}
state() { local dir; dir=$(cd "$P" && go list -m -f '{{.Dir}}' $M 2>&1 | tail -1)
  echo "  [$1] $(rec); replace: $(grep -h "$M" "$P/go.mod" | grep '=>' | sed 's/.*=> //' | tr '\n' ' '); go build ./...: $(cd "$P" && go build -o /dev/null ./... > "$W/gb.log" 2>&1; echo "exit $?" ; tail -1 "$W/gb.log" | cut -c1-200); the built file ends: $(tail -c 34 "$dir/$FILE" 2>/dev/null | tr '\n' ' '); upstream module in the cache: $([ -d "$GOPATH/pkg/mod/$M@$V" ] && echo yes || echo no)"
  echo "      git status: $(cd "$P" && git status --short | sed -e 's|\.socket/go-patches/[^ ]*@[^/]*/|<agent copy>/|' -e 's|\.socket/vendor/golang/[^/]*/|<vendored>/|' | cut -c1-70 | head -${ST:-8} | tr '\n' ';')"; }
checks() { N=3 sp vendor --check; N=3 sp apply --check; rm -f "$W/v.vex.json"; N=3 sp vex --product pkg:generic/app@1.0.0 --output "$W/v.vex.json"
  [ -e "$W/v.vex.json" ] && python3 -c "
import json,sys
d=json.load(open(sys.argv[1]))
for s in d.get('statements',[]): print('      statement:', s.get('status'), s.get('vulnerability',{}).get('name'), (s.get('impact_statement') or s.get('action_statement') or '')[:160])
" "$W/v.vex.json"; }
fresh() { rm -rf "$W/$1"; cp -a "$W/b0" "$W/$1"; machine "$1"; }
# The stand-in archives a record from <root>/.socket/blobs; an agent scan keeps none, so write both.
srvroot() { rm -rf "$W/s$1"; cp -a "$2" "$W/s$1"; python3 - "$W/s$1" "$W/a/gopath/pkg/mod/$M@$V/$FILE" "$1" <<'PY'
import hashlib,os,sys
d,pristine,seed=sys.argv[1],sys.argv[2],int(sys.argv[3])
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
before=open(pristine,'rb').read()
after=before+(b"\n// socket-patched\n" if not seed else b"\n// socket-patched, patch %d\n" % (seed+1))
os.makedirs(os.path.join(d,'.socket/blobs'),exist_ok=True)
for b in (before,after): open(os.path.join(d,'.socket/blobs',gsha(b)),'wb').write(b)
PY
}

[ -d "$W/b0" ] || { (cd "$W/b/app" && git checkout -q -- . && git clean -fdq); cp -a "$W/b" "$W/b0"; }
echo "== $(go version | cut -d' ' -f3), $PURL; machine B is a clone at $(cd "$W/b0/app" && git log --oneline -1)"
if [ ! -d "$W/an" ]; then
  echo "-- the stand-in's source for the newer patch: a copy of machine A takes it with a real get"
  cp -a "$W/a" "$W/an"; machine an; api 1; N=4 sp get "$PURL" --yes $API; state "A'"
fi

for seed in 0 1; do
  [ $seed = 0 ] && { what="the recorded patch"; srvroot 0 "$W/a/app"; } || { what="a newer patch"; srvroot 1 "$W/an/app"; }; SRV="$W/s$seed"
  echo; echo "== the service offers $what"
  api $seed
  echo "-- the control: scan --mode agent --yes on machine B"
  fresh bx; N=6 sp scan --mode agent --yes $API; state B
  echo "-- the skip's second remedy: scan --mode vendored --yes on machine B"
  fresh bv; N=${NV:-14} two "$SRV" scan --mode vendored --yes; state "B vendored"; checks
  (cd "$P" && git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm vendored >/dev/null 2>&1)
  rm -rf "$W/bv$seed"; cp -a "$W/bv" "$W/bv$seed"
  for undo in "vendor --revert" "rollback --yes --offline" "remove $PURL --yes --offline"; do
    echo "-- from the vendored commit on machine B: $undo"
    rm -rf "$W/bu"; cp -a "$W/bv$seed" "$W/bu"; machine bu; N=6 sp $undo; ST=6 state "B after the undo"
    echo "      go.mod and go.sum against the commit before any patch: $(cd "$P" && B0=$(git rev-list --max-parents=0 HEAD); git diff --stat $B0 -- go.mod go.sum | tail -1 | sed 's/^ *//'; [ -z "$(git diff $B0 -- go.mod go.sum)" ] && echo "the same")"
  done
done

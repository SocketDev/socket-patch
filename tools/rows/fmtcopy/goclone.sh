#!/bin/bash
# goclone.sh <new-work-dir> <cli>: a Go agent patch taken by a real `scan --yes` on the machine
# that locked the project (the module is in its cache), committed; then a fresh clone with a
# module cache of its own, where go never downloads the module the replace points away from.
# Rows there: the build and go's everyday commands (is the module in the cache after each?),
# `apply --check`, `apply`; then a newer patch of the same release (goapi.py restarted with
# GOAPI_SEED=1) through `scan --yes`: what is written, what the check and `vex` say, what the
# build runs; then each remedy the error names, and the control on the first machine.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
MOD=${MOD:-github.com/stretchr/testify}; VER=${VER:-v1.7.0}; FILE=${FILE:-assert/assertions.go}
EXTRA=${EXTRA:-gopkg.in/yaml.v3 v3.0.1}; PORT=${PORT:-8821}; PURL="pkg:golang/$MOD@$VER"
export GOFLAGS=-modcacherw GOTOOLCHAIN=local GOTELEMETRY=off SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost
unset GOWORK GOBIN GOMODCACHE GOOS GOARCH
machine() { export GOPATH="$W/$1/gopath" GOCACHE="$W/$1/gocache" HOME="$W/$1/home"; mkdir -p "$GOPATH" "$GOCACHE" "$HOME"; P="$W/$1/app"; }
api() { [ -n "${APID:-}" ] && kill "$APID" 2>/dev/null; GOAPI_SEED=$1 python3 "$HERE/goapi.py" $PORT "$W/api.log" "$PURL" "$FILE" "$W/a/gopath/pkg/mod/$MOD@$VER/$FILE" & APID=$!; sleep 0.7; }
trap '[ -n "${APID:-}" ] && kill "$APID" 2>/dev/null' EXIT
sp() { (cd "$P" && env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy "$BIN" "$@" > "$W/last.out" 2> "$W/last.err"); local rc=$?
  echo "  \$ socket-patch $(echo "$*" | sed "s| --api-url.*||")   exit $rc"; sed "s|$W|<W>|g" "$W/last.out" "$W/last.err" | grep -v '^$' | head -${LINES_:-12} | cut -c1-700 | sed 's/^/      /'; return $rc; }
scan() { sp scan --mode agent --yes "$@" --api-url http://127.0.0.1:$PORT --api-token tok --org o; }
cached() { echo "      the module in this machine's cache: $([ -d "$GOPATH/pkg/mod/$MOD@$VER" ] && echo yes || echo no)"; }
state() { echo "  [$1] the manifest's patch: $(python3 -c "import json;print(json.load(open('$P/.socket/manifest.json'))['patches']['$PURL']['uuid'])" 2>/dev/null || echo none); the copy's file ends: $(tail -c 32 "$P/.socket/go-patches/$MOD@$VER/$FILE" 2>/dev/null | tr '\n' ' '); go run: $(cd "$P" && go run ./cmd/app 2>&1 | tail -1); git status: $(cd "$P" && git status --short | sed 's|\.socket/go-patches/[^ ]*@[^/]*/|<copy>/|' | tr '\n' ';')"; }
ci() { (cd "$P" && git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm "$1" >/dev/null 2>&1); }
machine a; mkdir -p "$P/cmd/app"; cd "$P" && git init -q . && printf 'module example.com/app\n\ngo 1.21\n\nrequire %s %s\n\nrequire %s\n' $MOD $VER "$EXTRA" > go.mod
printf 'package main\n\nimport (\n\t"fmt"\n\n\t"github.com/stretchr/testify/assert"\n\t"gopkg.in/yaml.v3"\n)\n\nfunc main() {\n\tvar v map[string]int\n\terr := yaml.Unmarshal([]byte("a: 1"), &v)\n\tfmt.Println(assert.ObjectsAreEqual(v["a"], 1), err)\n}\n' > cmd/app/main.go
printf '/app\n' > .gitignore
go mod tidy > "$W/tidy.log" 2>&1 || { echo "go mod tidy failed"; tail -5 "$W/tidy.log"; exit 1; }
ci init; cd "$W"
echo "== $(go version | cut -d' ' -f3), $PURL, the patched file $FILE"
echo "-- machine A (locked the project; the module is in its cache): the first patch"
api 0; scan; cached; ci patched; state A
echo "-- machine B: a fresh clone, a module cache of its own"
machine b; git clone -q "$W/a/app" "$P"
for c in "go build ./..." "go vet ./..." "go test ./..." "go mod tidy" "go mod verify" "go mod download" "go list -m all"; do
  (cd "$P" && $c > "$W/go.log" 2>&1); echo "  \$ $c   exit $?$( [ "$c" = "go mod tidy" ] && echo "; git status: $(cd "$P" && git status --short | tr '\n' ';')")"; cached; done
(cd "$P" && git checkout -q -- . )
sp apply --check; sp apply --offline; state B
[ -n "${STOP_BEFORE_NEWER:-}" ] && exit 0
cp -a "$W/b" "$W/b0"
echo "-- the service publishes a newer patch of $VER; machine B scans"
api 1; scan; cached; state "B after the scan"; sp apply --check; LINES_=4 sp vex --product pkg:generic/app@1.0.0 --output "$W/b.vex.json"
echo "   what the scan found in this machine's cache: $(ls "$GOPATH/pkg/mod/gopkg.in" "$GOPATH/pkg/mod/github.com"/* 2>/dev/null | tr '\n' ' ')"
echo "-- the documented cron form on the same clone: scan --sync --yes"; sp scan --sync --yes --api-url http://127.0.0.1:$PORT --api-token tok --org o; state "B after scan --sync"; sp apply --check
echo "-- the same with --json"; LINES_=40 sp scan --mode agent --yes --json --api-url http://127.0.0.1:$PORT --api-token tok --org o
echo "-- the skip's remedy, 'run your package manager's install first': go mod download, go build ./..., go mod tidy"
(cd "$P" && go mod download; echo "  \$ go mod download   exit $?"; go build ./... ; echo "  \$ go build ./...   exit $?"; go mod tidy; echo "  \$ go mod tidy   exit $?"; git checkout -q -- .); cached; scan; state "B"
echo "-- go mod download $MOD@$VER (what no message names)"; (cd "$P" && go mod download $MOD@$VER; echo "  \$ go mod download $MOD@$VER   exit $?"); cached; scan; state "B"; sp apply --check
echo "-- the control: machine A takes the same newer patch"
machine a; scan; state "A after the scan"; sp apply --check

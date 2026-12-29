#!/bin/bash
# afterget.sh <goclone work dir> <cli>: from the fresh clone goclone.sh saved (<work>/b0), a real
# `get <purl>` of the newer patch, then each step the messages name: the check, `apply`, the
# committed copy restored, `go mod download`, `vex`, and `go mod download <module>@<version>`.
set -u
W=$(cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
M=${MOD:-github.com/stretchr/testify}; V=${VER:-v1.7.0}; FILE=${FILE:-assert/assertions.go}; PURL=pkg:golang/$M@$V; PORT=${PORT:-8823}
GOAPI_SEED=1 python3 "$HERE/goapi.py" $PORT "$W/api3.log" "$PURL" "$FILE" "$W/a/gopath/pkg/mod/$M@$V/$FILE" & APID=$!; sleep 0.8
trap 'kill $APID 2>/dev/null' EXIT
export GOFLAGS=-modcacherw GOTOOLCHAIN=local GOTELEMETRY=off SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost; unset GOWORK GOBIN GOMODCACHE
rm -rf "$W/by"; cp -a "$W/b0" "$W/by"; export GOPATH="$W/by/gopath" GOCACHE="$W/by/gocache" HOME="$W/by/home"; cd "$W/by/app"
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o"
sp() { env -u HTTPS_PROXY -u HTTP_PROXY -u https_proxy -u http_proxy "$BIN" "$@" > "$W/y.out" 2> "$W/y.err"; local rc=$?; local shown; shown=$(echo "$*" | sed 's| --api-url.*||'); echo "  \$ socket-patch $shown   exit $rc"; cat "$W/y.out" "$W/y.err" | grep -v -e '^$' -e 'api-token does not look' -e 'Got: tok' | sed "s|$W|<W>|g" | head -${N:-4} | cut -c1-330 | sed 's/^/      /'; }
st() { echo "      [state] manifest: $(python3 -c "import json;print(json.load(open('.socket/manifest.json'))['patches']['$PURL']['uuid'][:8])"); copy ends: $(tail -c 30 ".socket/go-patches/$M@$V/$FILE" | tr '\n' ' '); git status: $(git status --short | sed 's|\.socket/go-patches/[^ ]*@[^/]*/|<copy>/|' | tr '\n' ';'); module cached: $([ -d "$GOPATH/pkg/mod/$M@$V" ] && echo yes || echo no); go run: $(go run ./cmd/app 2>&1 | tail -1)"; }
go build -o /dev/null ./...; st
N=9 sp get "$PURL" --yes $API; st
sp apply --check; sp apply $API; git checkout -- .socket/go-patches; echo "  \$ git checkout -- .socket/go-patches   exit $?"; sp apply $API
go mod download; echo "  \$ go mod download   exit $?"; st; sp apply $API
sp vex --product pkg:generic/app@1.0.0 --output "$W/by.vex.json"
go mod download $M@$V; echo "  \$ go mod download $M@$V   exit $?"; sp apply $API; st; sp apply --check; sp vex --product pkg:generic/app@1.0.0 --output "$W/by.vex.json"

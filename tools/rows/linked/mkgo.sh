#!/bin/bash
# An offline agent-mode Go project: a module served by a file proxy and
# downloaded into a GOMODCACHE of its own, a consumer that requires it, and
# a hand-made patch record with its after blob.
# usage: mkgo.sh <dir>     (writes <dir>/consumer, <dir>/modcache, <dir>/proxy)
set -euo pipefail
D=$1; mkdir -p "$D"; D=$(cd "$D" && pwd)
UMOD=example.com/upstream; UVER=v1.0.0
PRISTINE=$'package upstream\n\nfunc Greeting() string { return "PRISTINE" }\n'
PATCHED=$'package upstream\n\nfunc Greeting() string { return "PATCHED" }\n'
mkdir -p "$D/stage/$UMOD@$UVER" "$D/proxy/$UMOD/@v" "$D/modcache" "$D/consumer" "$D/gocache" "$D/home"
printf 'module %s\n\ngo 1.21\n' "$UMOD" > "$D/stage/$UMOD@$UVER/go.mod"
printf '%s' "$PRISTINE" > "$D/stage/$UMOD@$UVER/lib.go"
printf '{"Version":"%s"}' "$UVER" > "$D/proxy/$UMOD/@v/$UVER.info"
printf 'module %s\n\ngo 1.21\n' "$UMOD" > "$D/proxy/$UMOD/@v/$UVER.mod"
(cd "$D/stage" && zip -q -r "$D/proxy/$UMOD/@v/$UVER.zip" "$UMOD@$UVER")
printf 'module example.com/consumer\n\ngo 1.21\n\nrequire %s %s\n' "$UMOD" "$UVER" > "$D/consumer/go.mod"
printf 'package main\n\nimport (\n\t"fmt"\n\t"%s"\n)\n\nfunc main() { fmt.Println("OUT:", upstream.Greeting()) }\n' "$UMOD" > "$D/consumer/main.go"
export GOMODCACHE="$D/modcache" GOPROXY="file://$D/proxy" GOSUMDB=off GOFLAGS=-mod=mod GOTOOLCHAIN=local GOCACHE="$D/gocache" HOME="$D/home" GOPATH="$D/gopath"
unset GOWORK || true
(cd "$D/consumer" && go mod download "$UMOD@$UVER" && go mod tidy >/dev/null 2>&1)
gitsha() { python3 -c 'import hashlib,sys; b=sys.stdin.buffer.read(); print(hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest())'; }
B=$(printf '%s' "$PRISTINE" | gitsha); A=$(printf '%s' "$PATCHED" | gitsha)
mkdir -p "$D/consumer/.socket/blobs"
cat > "$D/consumer/.socket/manifest.json" <<JSON
{"patches":{"pkg:golang/$UMOD@$UVER":{"uuid":"4d5e6f70-8192-4a1b-8c2d-0123456789ab","exportedAt":"2026-01-01T00:00:00Z","files":{"lib.go":{"beforeHash":"$B","afterHash":"$A"}},"vulnerabilities":{},"description":"","license":"","tier":"free"}}}
JSON
printf '%s' "$PATCHED" > "$D/consumer/.socket/blobs/$A"
echo "$D"

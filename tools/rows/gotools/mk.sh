#!/bin/bash
# mk.sh <dir>: a GOPATH of its own with example.com/upstream@v1.0.0 in its
# module cache (served by a file proxy), a tool module example.com/tool
# (v1.0.0, v1.1.0) that prints upstream.Greeting(), and a project directory
# holding a hand-made agent record that patches upstream's lib.go.
# Source this file's env with `. <dir>/env`.
set -euo pipefail
D=$1; rm -rf "$D"; mkdir -p "$D"; D=$(cd "$D" && pwd)
UMOD=example.com/upstream; UVER=v1.0.0; TMOD=example.com/tool
PRISTINE=$'package upstream\n\nfunc Greeting() string { return "PRISTINE" }\n'
PATCHED=$'package upstream\n\nfunc Greeting() string { return "PATCHED" }\n'
mkdir -p "$D/stage/$UMOD@$UVER" "$D/proxy/$UMOD/@v" "$D/proxy/$TMOD/@v" "$D/gopath" "$D/gocache" "$D/home" "$D/project/.socket/blobs"
printf 'module %s\n\ngo 1.21\n' "$UMOD" > "$D/stage/$UMOD@$UVER/go.mod"
printf '%s' "$PRISTINE" > "$D/stage/$UMOD@$UVER/lib.go"
printf '{"Version":"%s"}' "$UVER" > "$D/proxy/$UMOD/@v/$UVER.info"
cp "$D/stage/$UMOD@$UVER/go.mod" "$D/proxy/$UMOD/@v/$UVER.mod"
(cd "$D/stage" && zip -q -r "$D/proxy/$UMOD/@v/$UVER.zip" "$UMOD@$UVER")
printf '%s\n' "$UVER" > "$D/proxy/$UMOD/@v/list"
for TVER in v1.0.0 v1.1.0; do
  mkdir -p "$D/stage/$TMOD@$TVER"
  printf 'module %s\n\ngo 1.21\n\nrequire %s %s\n' "$TMOD" "$UMOD" "$UVER" > "$D/stage/$TMOD@$TVER/go.mod"
  printf 'package main\n\nimport (\n\t"fmt"\n\t"%s"\n)\n\nfunc main() { fmt.Println("%s", upstream.Greeting()) }\n' "$UMOD" "$TVER" > "$D/stage/$TMOD@$TVER/main.go"
  printf '{"Version":"%s"}' "$TVER" > "$D/proxy/$TMOD/@v/$TVER.info"
  cp "$D/stage/$TMOD@$TVER/go.mod" "$D/proxy/$TMOD/@v/$TVER.mod"
  (cd "$D/stage" && zip -q -r "$D/proxy/$TMOD/@v/$TVER.zip" "$TMOD@$TVER")
done
printf 'v1.0.0\nv1.1.0\n' > "$D/proxy/$TMOD/@v/list"
cat > "$D/env" <<ENV
export GOPATH="$D/gopath" GOPROXY="file://$D/proxy" GOSUMDB=off GONOSUMDB=example.com GONOSUMCHECK=1 GOFLAGS= GOTOOLCHAIN=local GOCACHE="$D/gocache" HOME="$D/home"
unset GOWORK GOBIN GOMODCACHE GOOS GOARCH
ENV
gitsha() { python3 -c 'import hashlib,sys; b=sys.stdin.buffer.read(); print(hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest())'; }
B=$(printf '%s' "$PRISTINE" | gitsha); A=$(printf '%s' "$PATCHED" | gitsha)
cat > "$D/project/.socket/manifest.json" <<JSON
{"patches":{"pkg:golang/$UMOD@$UVER":{"uuid":"4d5e6f70-8192-4a1b-8c2d-0123456789ab","exportedAt":"2026-01-01T00:00:00Z","files":{"lib.go":{"beforeHash":"$B","afterHash":"$A"}},"vulnerabilities":{"GHSA-uvbu-ildv-ex01":{"cves":["CVE-2026-7101"],"summary":"s","severity":"high","description":"d"}},"description":"row patch","license":"MIT","tier":"free"}}}
JSON
printf '%s' "$PATCHED" > "$D/project/.socket/blobs/$A"; printf '%s' "$PRISTINE" > "$D/project/.socket/blobs/$B"
echo "$D"

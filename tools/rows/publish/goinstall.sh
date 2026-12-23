#!/bin/bash
# goinstall.sh <work-dir> <cli> [agent|vendored|hosted-line|none ...]: what `go install <module>@<version>`
# does for the users of a Go command once the project commits and tags what socket-patch wrote.
# ../gotools/mk.sh gives a file proxy (no network) with example.com/upstream@v1.0.0, the command module
# example.com/tool (it prints upstream.Greeting()) and a hand-made agent record for upstream's lib.go.
# A row: a checkout of the tool; the mode's command; `go run .` there; the tree published as the next
# version of example.com/tool (as a tag would: a nested module directory is left out of the zip); then,
# from an empty directory, `go install example.com/tool@<version>` and `go run example.com/tool@<version>`.
#   none         the control: nothing is run, the tree is published as it is
#   agent        `apply --offline`
#   vendored     `vendor` through the suites' stand-in vendoring service: DRIVER=<the scratch_drive test binary>
#                (entry 12-12 19Z) and REPO=<the repository>; it packs the module cache's copy of the record
#   hosted-line  no patch service here: the `replace` line the contract's table gives for hosted mode,
#                written by hand, with a module that does not exist (Go stops before it asks for it)
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; shift 2; HERE=$(cd "$(dirname "$0")" && pwd); MK=${GOTOOLS_MK:-$HERE/../gotools/mk.sh}
[ $# -gt 0 ] || set -- none agent vendored hosted-line
D=$("$MK" "$W/base") || { echo "mk failed"; exit 1; }; . "$D/env"
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@" 2>&1; }
n=1
for row in "$@"; do
  n=$((n+1)); ver=v1.$n.0; app=$W/checkout-$row; rm -rf "$app"; mkdir -p "$app"
  printf 'module example.com/tool\n\ngo 1.21\n\nrequire example.com/upstream v1.0.0\n' > "$app/go.mod"
  printf 'package main\n\nimport (\n\t"fmt"\n\t"example.com/upstream"\n)\n\nfunc main() { fmt.Println("%s", upstream.Greeting()) }\n' "$ver" > "$app/main.go"
  (cd "$app" && go mod download example.com/upstream >/dev/null 2>&1 && go mod tidy >/dev/null 2>&1) || { echo "[$row] go mod failed"; continue; }
  git init -q "$app"; (cd "$app" && git add -A && git -c user.name=rows -c user.email=rows@example.invalid commit -qm start)
  case $row in
    none) out="(nothing run)"; code=- ;;
    agent) cp -r "$D/project/.socket" "$app/.socket"; out=$(sp apply --offline --cwd "$app"); code=$? ;;
    vendored) cp -r "$D/project/.socket" "$app/.socket"
      out=$(cd "${REPO:?the repository, for the scratch driver}/crates/socket-patch-cli" && SCRATCH_PROJ="$app" SCRATCH_ARGS="vendor|--offline|--yes|--cwd|$app" \
        SCRATCH_ENV="GOMODCACHE=$GOPATH/pkg/mod|GOPATH=$GOPATH|GOPROXY=$GOPROXY|GOSUMDB=off|GONOSUMDB=example.com|GOFLAGS=|GOTOOLCHAIN=local|GOCACHE=$GOCACHE" \
        "${DRIVER:?the scratch_drive test binary}" --ignored --exact scratch_run --nocapture 2>&1 | sed -n '/^SCRATCH exit/,/^test scratch_run/p'); code=$(printf '%s\n' "$out" | sed -n 's/^SCRATCH exit=//p') ;;
    hosted-line) printf '\nreplace example.com/upstream v1.0.0 => patch.socket.dev/gopatch/4d5e6f70-8192-4a1b-8c2d-0123456789ab v1.0.0-socketpatch.1\n' >> "$app/go.mod"; out="(the line written by hand)"; code=- ;;
  esac
  printf '%s\n' "$out" > "$W/$row.out"
  echo "== $row: exit $code"; printf '%s\n' "$out" | grep -v '^$' | tail -${TAILN:-8} | cut -c1-330 | sed 's/^/     /'
  echo "   go.mod: $(grep -c '^replace\|=>' "$app/go.mod") replace line(s): $(grep '=>' "$app/go.mod" | cut -c1-200)"
  echo "   the output names \`go install\`: $(printf '%s\n' "$out" | grep -c -i 'go install')"
  [ $row = hosted-line ] || echo "   in the checkout, go run . prints: $(cd "$app" && go run . 2>&1 | tail -1 | cut -c1-200)"
  # publish the tree as a tag would: tracked and new files, without the nested module directories
  st=$D/stage/example.com/tool@$ver; rm -rf "$st"; mkdir -p "$st"
  (cd "$app" && git ls-files -co --exclude-standard | while read -r f; do d=$(dirname "$f"); nested=0; while [ "$d" != . ]; do [ -f "$d/go.mod" ] && nested=1; d=$(dirname "$d"); done; [ $nested = 0 ] && { mkdir -p "$st/$(dirname "$f")"; cp "$f" "$st/$f"; }; done)
  printf '{"Version":"%s"}' "$ver" > "$D/proxy/example.com/tool/@v/$ver.info"; cp "$app/go.mod" "$D/proxy/example.com/tool/@v/$ver.mod"
  (cd "$D/stage" && rm -f "$D/proxy/example.com/tool/@v/$ver.zip" && zip -q -r "$D/proxy/example.com/tool/@v/$ver.zip" "example.com/tool@$ver"); printf '%s\n' "$ver" >> "$D/proxy/example.com/tool/@v/list"
  rm -rf "$W/bin-$row"; mkdir -p "$W/empty" "$W/bin-$row"
  o=$(cd "$W/empty" && GOBIN="$W/bin-$row" go install example.com/tool@$ver 2>&1); c=$?
  echo "   a user's \`go install example.com/tool@$ver\`: exit $c  $(printf '%s' "$o" | tr '\n' ' ' | cut -c1-420)"
  [ -x "$W/bin-$row/tool" ] && echo "     the installed tool prints: $("$W/bin-$row/tool")"
  o=$(cd "$W/empty" && go run example.com/tool@$ver 2>&1); c=$?
  echo "   a user's \`go run example.com/tool@$ver\`: exit $c  $(printf '%s' "$o" | tr '\n' ' ' | cut -c1-200)"
done

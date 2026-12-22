#!/bin/bash
# rows.sh <cli> <work-dir> [row ...]: an agent record for a Go module, in a
# project below a go.work. The rows differ in where `.git` is (the directory
# that holds the go.work, or the member, which puts the go.work above the
# repository root) and in what the go.work says about the patched module.
# A row is <git>[+replace]: git = outer | member | nowork (no go.work at all);
# +replace adds a go.work `replace` of the patched module to a fork that
# prints FORK. Default: nowork outer member outer+replace member+replace.
# Then `apply --offline` in the member, what `go run .` there prints,
# `apply --check` and `vex`. Uses ../gotools/mk.sh (a file proxy, no network).
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
[ $# -gt 0 ] || set -- nowork outer member outer+replace member+replace
n=0
for spec in "$@"; do
  n=$((n+1)); git=${spec%%+*}; D=$("$HERE/../gotools/mk.sh" "$W/p$n-$(printf '%s' "$spec" | tr -c 'A-Za-z0-9\n' '_')") || { echo "[$spec] mk failed"; continue; }
  . "$D/env"
  outer="$D/outer"; app="$outer/repo"; mkdir -p "$app" "$outer/fork"
  printf 'module example.com/app\n\ngo 1.21\n\nrequire example.com/upstream v1.0.0\n' > "$app/go.mod"
  printf 'package main\n\nimport (\n\t"fmt"\n\t"example.com/upstream"\n)\n\nfunc main() { fmt.Println(upstream.Greeting()) }\n' > "$app/main.go"
  printf 'module example.com/upstream\n\ngo 1.21\n' > "$outer/fork/go.mod"
  printf 'package upstream\n\nfunc Greeting() string { return "FORK" }\n' > "$outer/fork/lib.go"
  (cd "$app" && go mod download example.com/upstream >/dev/null 2>&1 && go mod tidy >/dev/null 2>&1) || { echo "[$spec] go mod failed"; continue; }
  cp -r "$D/project/.socket" "$app/.socket"
  if [ "$git" != nowork ]; then
    printf 'go 1.21\n\nuse ./repo\n' > "$outer/go.work"
    case "$spec" in *+replace*) printf '\nreplace example.com/upstream => ./fork\n' >> "$outer/go.work";; esac
  fi
  case "$git" in outer) git init -q "$outer";; member|nowork) git init -q "$app";; *) echo "[$spec] unknown git place"; continue;; esac
  sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@" --cwd "$app" 2>&1; }
  before=$(cd "$app" && go run . 2>&1 | tail -1)
  out=$(sp apply --offline); ac=$?; printf '%s\n' "$out" > "$D/apply.out"
  after=$(cd "$app" && go run . 2>&1 | tail -1)
  chk=$(sp apply --check --offline); cc=$?; printf '%s\n' "$chk" > "$D/check.out"
  vout=$(sp vex --product pkg:generic/demo --output "$D/vex.json"); vc=$?; printf '%s\n' "$vout" > "$D/vex.out"
  st=$([ -f "$D/vex.json" ] && python3 -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$D/vex.json" || echo 'no document')
  cache=$(grep -q PATCHED "$GOPATH/pkg/mod/example.com/upstream@v1.0.0/lib.go" 2>/dev/null && echo patched || echo pristine)
  printf '[%-14s] go run before: %-8s | apply exit %s: %s\n' "$spec" "$before" "$ac" "$(printf '%s\n' "$out" | grep -m1 -iE 'applied|refus|Error|workspace|skip' | sed "s#$D/##g" | cut -c1-230)"
  printf '                 go run after: %-8s | module cache: %-8s | go.mod replace: %s | go.work replace: %s | apply --check exit %s | vex exit %s  %s\n' \
    "$after" "$cache" "$(grep 'socket' "$app/go.mod" | wc -l)" "$(if [ -f "$outer/go.work" ]; then grep 'socket' "$outer/go.work" | wc -l; else echo -; fi)" "$cc" "$vc" "$st"
done

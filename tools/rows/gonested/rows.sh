#!/bin/bash
# rows.sh <cli> <work-dir> [row ...]: #3059's layout on Go. The root module
# example.com/mono imports the patched module; examples/basic is a module of
# its own (own go.mod and go.sum) that takes the root with
# `replace example.com/mono => ../..`. Go ignores the `replace` lines of a
# module that is not the main one, so a `replace` written into the root's
# go.mod does not reach a build started in examples/basic.
# A row is where the agent record is applied: root | nested | both.
# Prints what `go run .` says in each directory before and after, the apply
# lines, `apply --check`, `vex`, `go mod tidy -diff` and `go mod verify`.
# Uses ../gotools/mk.sh (a file proxy, no network).
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
MK=${MK:-$HERE/../gotools/mk.sh}
[ $# -gt 0 ] || set -- root nested both
n=0
for spec in "$@"; do
  n=$((n+1)); D=$("$MK" "$W/p$n-$spec") || { echo "[$spec] mk failed"; continue; }
  . "$D/env"
  repo="$D/repo"; ex="$repo/examples/basic"; mkdir -p "$ex"
  printf 'module example.com/mono\n\ngo 1.21\n\nrequire example.com/upstream v1.0.0\n' > "$repo/go.mod"
  printf 'package mono\n\nimport "example.com/upstream"\n\nfunc Greeting() string { return upstream.Greeting() }\n' > "$repo/mono.go"
  mkdir -p "$repo/cmd/mono"
  printf 'package main\n\nimport (\n\t"fmt"\n\t"example.com/mono"\n)\n\nfunc main() { fmt.Println(mono.Greeting()) }\n' > "$repo/cmd/mono/main.go"
  printf 'module example.com/basic\n\ngo 1.21\n\nrequire example.com/mono v0.0.0\n\nreplace example.com/mono => ../..\n' > "$ex/go.mod"
  printf 'package main\n\nimport (\n\t"fmt"\n\t"example.com/mono"\n)\n\nfunc main() { fmt.Println(mono.Greeting()) }\n' > "$ex/main.go"
  (cd "$repo" && go mod download example.com/upstream >/dev/null 2>&1 && go mod tidy >/dev/null 2>&1) || { echo "[$spec] go mod (root) failed"; continue; }
  (cd "$ex" && go mod tidy >/dev/null 2>&1) || { echo "[$spec] go mod (nested) failed"; (cd "$ex" && go mod tidy 2>&1 | tail -3); continue; }
  git init -q "$repo"; (cd "$repo" && git add -A && git -c user.name=t -c user.email=t@example.com commit -q -m init)
  sp() { local d=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@" --cwd "$d" 2>&1; }
  run() { (cd "$1" && go run "$2" 2>&1 | tail -1); }
  echo "== [$spec] before: root $(run "$repo" ./cmd/mono) | nested $(run "$ex" .)"
  case "$spec" in root|both) cp -r "$D/project/.socket" "$repo/.socket";; esac
  case "$spec" in nested|both) cp -r "$D/project/.socket" "$ex/.socket";; esac
  case "$spec" in
    root) dirs="$repo";; nested) dirs="$ex";; both) dirs="$repo $ex";;
  esac
  for d in $dirs; do
    out=$(sp "$d" apply --offline); ac=$?; printf '%s\n' "$out" > "$D/apply.$(basename "$d").out"
    echo "   apply in ${d#$D/}: exit $ac"; printf '%s\n' "$out" | sed "s#$D/##g" | cut -c1-400 | sed 's/^/      | /'
  done
  echo "   after:  root $(run "$repo" ./cmd/mono) | nested $(run "$ex" .)"
  echo "   go.mod socket lines: root $(grep -c socket "$repo/go.mod") | nested $(grep -c socket "$ex/go.mod")"
  for d in $dirs; do
    chk=$(sp "$d" apply --check --offline); cc=$?
    echo "   apply --check in ${d#$D/}: exit $cc: $(printf '%s\n' "$chk" | tail -2 | tr '\n' ' ' | cut -c1-300)"
    rm -f "$D/vex.json"; vout=$(sp "$d" vex --product pkg:generic/demo --output "$D/vex.json"); vc=$?
    st=$([ -f "$D/vex.json" ] && python3 -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$D/vex.json" || echo 'no document')
    echo "   vex in ${d#$D/}: exit $vc  $st  $(printf '%s\n' "$vout" | grep -iE 'warn|omit|not ' | head -3 | tr '\n' ' ' | cut -c1-400)"
  done
  for d in "$repo" "$ex"; do
    echo "   ${d#$D/}: go mod tidy -diff exit $(cd "$d" && go mod tidy -diff >/dev/null 2>&1; echo $?) | go mod verify: $(cd "$d" && go mod verify 2>&1 | tail -1) | go build ./...: exit $(cd "$d" && go build ./... >/dev/null 2>&1; echo $?) | go vet exit $(cd "$d" && go vet ./... >/dev/null 2>&1; echo $?)"
  done
  (cd "$repo" && git status --short | sed 's/^/      git: /' | head -12)
done

#!/bin/bash
# rows.sh <cli> <work-dir> <gotools dir> [row ...]: the `go work use .` remedy of the
# go.work refusal "does not `use` this module", in agent mode (no API, a file proxy).
# The project `outer/repo` holds an agent record for example.com/upstream and sits
# under `outer/go.work`, which uses only `outer/other`.
#   plain      other does not need upstream
#   needs      other requires upstream too (so a workspace build links it)
#   needsrepo  other requires the project module itself (a replace-less sibling, resolved once it is a member)
# Steps: go run (workspace mode, then GOWORK=off) before; apply --offline; the printed
# remedy verbatim in the project (`go work use .`); apply --offline again; go run in the
# project and in `other`; apply --check; vex; then rollback and the same builds.
set -u
BIN=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); TOOLS=$3; shift 3
[ $# -gt 0 ] || set -- plain needs
for spec in "$@"; do
  D=$("$TOOLS/mk.sh" "$W/$spec") || { echo "[$spec] mk failed"; continue; }
  . "$D/env"
  outer="$D/outer"; app="$outer/repo"; other="$outer/other"; mkdir -p "$app" "$other"
  printf 'module example.com/app\n\ngo 1.21\n\nrequire example.com/upstream v1.0.0\n' > "$app/go.mod"
  printf 'package main\n\nimport (\n\t"fmt"\n\t"example.com/upstream"\n)\n\nfunc main() { fmt.Println("app", upstream.Greeting()) }\n' > "$app/main.go"
  case "$spec" in
    needs) printf 'module example.com/other\n\ngo 1.21\n\nrequire example.com/upstream v1.0.0\n' > "$other/go.mod"
           printf 'package main\n\nimport (\n\t"fmt"\n\t"example.com/upstream"\n)\n\nfunc main() { fmt.Println("other", upstream.Greeting()) }\n' > "$other/main.go";;
    *)     printf 'module example.com/other\n\ngo 1.21\n' > "$other/go.mod"
           printf 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("other alone") }\n' > "$other/main.go";;
  esac
  (cd "$app" && GOWORK=off go mod download example.com/upstream >/dev/null 2>&1 && GOWORK=off go mod tidy >/dev/null 2>&1) || { echo "[$spec] go mod failed (app)"; continue; }
  (cd "$other" && GOWORK=off go mod tidy >/dev/null 2>&1) || { echo "[$spec] go mod failed (other)"; continue; }
  cp -r "$D/project/.socket" "$app/.socket"
  printf 'go 1.21\n\nuse ./other\n' > "$outer/go.work"
  git init -q "$outer"
  sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@" --cwd "$app" 2>&1; }
  run() { (cd "$1" && shift && "$@" 2>&1 | tail -1 | cut -c1-150); }
  state() { printf 'go.mod socket lines: %s | go.work: %s | cache: %s' "$(grep -c socket "$app/go.mod")" "$(tr '\n' ' ' < "$outer/go.work" | tr -s ' ')" "$(grep -q PATCHED "$GOPATH/pkg/mod/example.com/upstream@v1.0.0/lib.go" 2>/dev/null && echo patched || echo pristine)"; }
  echo "== [$spec] $(go version | cut -d' ' -f3)"
  echo "  before: app\$ go run .            : $(run "$app" go run .)"
  echo "  before: app\$ GOWORK=off go run . : $(run "$app" env GOWORK=off go run .)"
  echo "  before: other\$ go run .          : $(run "$other" go run .)"
  out=$(sp apply --offline); ac=$?; printf '%s\n' "$out" > "$D/apply1.out"
  echo "  \$ socket-patch apply --offline    exit $ac"; printf '%s\n' "$out" | sed "s#$D/##g" | grep -v '^$' | cut -c1-600 | sed 's/^/      | /' | head -12
  echo "      $(state)"
  chk=$(sp apply --check --offline); echo "  \$ apply --check --offline         exit $?: $(printf '%s' "$chk" | tr '\n' ' ' | sed "s#$D/##g" | cut -c1-260)"
  echo "  after refusal: app\$ GOWORK=off go run . : $(run "$app" env GOWORK=off go run .)"
  rem=$(cd "$app" && go work use . 2>&1); echo "  app\$ go work use .                exit $?  $rem"
  echo "      $(state)"
  out=$(sp apply --offline); ac=$?; printf '%s\n' "$out" > "$D/apply2.out"
  echo "  \$ socket-patch apply --offline    exit $ac"; printf '%s\n' "$out" | sed "s#$D/##g" | grep -v '^$' | cut -c1-600 | sed 's/^/      | /' | head -12
  echo "      $(state)"
  echo "  after: app\$ go run .             : $(run "$app" go run .)"
  echo "  after: other\$ go run .           : $(run "$other" go run .)"
  echo "  after: outer\$ go build ./...     : $(cd "$outer" && go build ./repo/... ./other/... 2>&1 | tail -1 | cut -c1-200; echo "exit ${PIPESTATUS[0]}")"
  echo "  after: app\$ GOWORK=off go run .  : $(run "$app" env GOWORK=off go run .)"
  chk=$(sp apply --check --offline); echo "  \$ apply --check --offline         exit $?: $(printf '%s' "$chk" | tr '\n' ' ' | sed "s#$D/##g" | cut -c1-260)"
  vout=$(sp vex --product pkg:generic/demo --output "$D/vex.json"); vc=$?
  st=$([ -f "$D/vex.json" ] && python3 -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']))" "$D/vex.json" || echo 'no document')
  echo "  \$ vex                             exit $vc: $st  $(printf '%s' "$vout" | tr '\n' ' ' | sed "s#$D/##g" | cut -c1-200)"
  out=$(sp rollback --offline --yes); rc=$?
  echo "  \$ rollback --offline --yes        exit $rc: $(printf '%s' "$out" | tr '\n' ' ' | sed "s#$D/##g" | cut -c1-260)"
  echo "      $(state)"
  echo "  undone: app\$ go run .            : $(run "$app" go run .)"
  echo "  undone: other\$ go run .          : $(run "$other" go run .)"
  (cd "$outer" && git status --short | head -8 | sed 's/^/      git: /')
done

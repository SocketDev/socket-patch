#!/bin/sh
# moderow.sh <dir> <cli> [content|perms|nomode] [chmod <octal> before the run]
# The agent steps over the mkmode.py project in <dir>; one line per step.
set -u
dir=$1; cli=$2; kind=${3:-content}; pre=${4:-}
here=$(dirname "$0")
rm -rf "$dir"; mkdir -p "$dir" || exit 1
python3 "$here/mkmode.py" "$dir" "$kind" || exit 1
[ -n "$pre" ] && chmod "$pre" "$dir/node_modules/alpha/index.js"
f="$dir/node_modules/alpha/index.js"
state() { printf 'mode %s, %s' "$(stat -c %a "$f")" "$(tr -d '\n' < "$f" | sed -E "s/.*'(.*)'.*/\1/")"; }
brief() { python3 -c '
import json,sys
try: v=json.load(sys.stdin)
except Exception as e: print("(no json)"); sys.exit()
ev=[(e.get("action"), e.get("errorCode") or e.get("reason") or "", [ (f.get("appliedVia") or "") for f in e.get("files",[]) ] if isinstance(e.get("files"),list) else "") for e in v.get("events",[])]
print("status", v.get("status"), "| error", (v.get("error") or {}).get("code"), "| events", ev, "| warnings", [w.get("code") for w in v.get("warnings",[])])'; }
echo "start: $(state)"
step() { label=$1; shift; out=$("$cli" "$@" --cwd "$dir" 2>"$dir/../err.txt"); code=$?; echo "$label: exit $code | $(printf %s "$out" | brief) | $(state)"; }
step "apply --dry-run" apply --offline --json --dry-run
step "apply          " apply --offline --json
step "apply --check  " apply --check --offline --json
step "apply (again)  " apply --offline --json
step "apply --check  " apply --check --offline --json
vex=$("$cli" vex --cwd "$dir" 2>"$dir/../vexerr.txt"); code=$?
echo "vex            : exit $code | statements $(printf %s "$vex" | python3 -c 'import json,sys
try: print(len(json.load(sys.stdin).get("statements",[])))
except Exception: print("none")') | stderr: $(tr '\n' ' ' < "$dir/../vexerr.txt" | cut -c1-260)"
out=$("$cli" apply --offline --cwd "$dir" 2>&1); code=$?; echo "apply (plain)  : exit $code | $(printf %s "$out" | tr '\n' ' ' | cut -c1-400)"
out=$("$cli" apply --check --offline --cwd "$dir" 2>&1); code=$?; echo "check (plain)  : exit $code | $(printf %s "$out" | tr '\n' ' ' | cut -c1-400)"
step "rollback       " rollback --offline --json --yes
step "apply --check  " apply --check --offline --json

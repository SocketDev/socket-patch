#!/usr/bin/env bash
# rows.sh <cli> <bench> <work-dir> <scenario>...
# Per hosted bench scenario: a hosted scan, then `rollback --yes`, plain and
# with --json. Prints how many pins the scan confirmed, the rollback's exit
# code, its "Note:" line and the run-level warning codes of the JSON run.
set -u
CLI=$1; BENCH=$2; WORK=$3; shift 3
mkdir -p "$WORK"
for scen in "$@"; do
  name=${scen%%/*}
  dir="$WORK/$name"
  rm -rf "$dir"; mkdir -p "$dir"
  "$BENCH" serve "$scen" --bin "$CLI" --scale "${SCALE:-0.02}" --work-dir "$dir" > "$dir/serve.out" 2>&1 &
  pid=$!
  for _ in $(seq 1 120); do
    grep -q ' scan --json --cwd ' "$dir/serve.out" 2>/dev/null && break
    sleep 0.5
  done
  line=$(grep ' scan --json --cwd ' "$dir/serve.out")
  if [ -z "$line" ]; then echo "== $scen: no command printed"; kill $pid 2>/dev/null; continue; fi
  envpart=${line%% $CLI scan *}
  proj=${line##* --cwd }
  run() { eval "$envpart" '"$CLI"' '"$@"' --cwd '"$proj"'; }
  echo "== $scen"
  run scan --json > "$dir/scan1.json" 2> "$dir/scan1.err"; echo "scan exit $?  $(python3 -I - "$dir/scan1.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
s=d.get('summary',{})
print({k:s.get(k) for k in ('applied','redirected','patched','failed','skipped') if k in s}, 'mode', d.get('mode'))
PY
)"
  (cd "$proj" && git init -q . 2>/dev/null; git -C "$proj" add -A >/dev/null 2>&1; git -C "$proj" -c user.email=a@b -c user.name=a commit -qm scanned >/dev/null 2>&1)
  run rollback --yes > "$dir/rb.out" 2> "$dir/rb.err"; echo "rollback exit $?"
  grep -h -i 'Note:' "$dir/rb.out" "$dir/rb.err" | sed 's/^/   /'
  grep -c -h 'Restored \|Reverted ' "$dir/rb.out" | sed 's/^/   restored lines: /'
  # again, for the JSON form
  run scan --json > "$dir/scan2.json" 2> "$dir/scan2.err"
  run rollback --yes --json > "$dir/rb.json" 2> "$dir/rbj.err"; echo "rollback --json exit $?  $(python3 -I - "$dir/rb.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
w=d.get('warnings',[])
print('warnings:', sorted({(x.get('code') if isinstance(x,dict) else str(x)) for x in w}))
for x in w:
    if isinstance(x,dict) and x.get('code')=='reinstall_required':
        print('   detail:', x.get('detail') or x.get('message'))
PY
)"
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
done

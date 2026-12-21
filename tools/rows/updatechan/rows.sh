#!/bin/bash
# rows.sh <cli> <repo> <work>: `--update --dry-run` from four install layouts: a plain directory (standalone),
# an npm project (through npm/socket-patch/bin/socket-patch), a virtualenv (through the PyPI launcher,
# pypi/socket-patch/socket_patch) and CARGO_HOME/bin. Needs node, python3 and the release host (or
# SOCKET_UPDATE_BASE_URL). Prints the exit status and the envelope's status, error code, events and warnings.
SP=$(realpath "$1"); REPO=$(realpath "$2"); W=$(realpath -m "$3"); rm -rf "$W"
mkdir -p "$W/npmproj/node_modules/@socketsecurity/socket-patch/bin" "$W/npmproj/node_modules/@socketsecurity/socket-patch-linux-x64-gnu" "$W/cargohome/bin" "$W/standalone/bin" "$W/home"
cp "$REPO/npm/socket-patch/bin/socket-patch" "$W/npmproj/node_modules/@socketsecurity/socket-patch/bin/"
cp "$REPO/npm/socket-patch/package.json" "$W/npmproj/node_modules/@socketsecurity/socket-patch/"
cp "$REPO/npm/socket-patch-linux-x64-gnu/package.json" "$W/npmproj/node_modules/@socketsecurity/socket-patch-linux-x64-gnu/"
cp "$SP" "$W/npmproj/node_modules/@socketsecurity/socket-patch-linux-x64-gnu/socket-patch"
echo '{"name":"app","version":"1.0.0","dependencies":{"@socketsecurity/socket-patch":"5.2.0"}}' > "$W/npmproj/package.json"
cp "$SP" "$W/cargohome/bin/socket-patch"; cp "$SP" "$W/standalone/bin/socket-patch"
python3 -m venv "$W/venv" >/dev/null; SITE=$(ls -d "$W"/venv/lib/python3*/site-packages)
cp -r "$REPO/pypi/socket-patch/socket_patch" "$SITE/"; mkdir -p "$SITE/socket_patch/bin"; cp "$SP" "$SITE/socket_patch/bin/socket-patch"
printf '#!%s/venv/bin/python\nimport sys\nfrom socket_patch import main\nsys.exit(main())\n' "$W" > "$W/venv/bin/socket-patch"; chmod +x "$W/venv/bin/socket-patch"
export HOME=$W/home SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
summ() { python3 -c '
import json,sys
raw=sys.stdin.read()
try:
    e=json.loads(raw)
    ev=[(x.get("action"),x.get("errorCode"),(x.get("details") or {}).get("updateAvailable")) for x in e.get("events",[])]
    print("     ", e["status"], "error.code="+str((e.get("error") or {}).get("code")), "events="+str(ev), "warnings="+str([w.get("code") for w in e.get("warnings") or []]))
except Exception:
    print("     ", raw.strip().replace("\n"," | ")[:330])'; }
row() { label=$1; shift; out=$("$@" 2>&1); code=$?; echo "  $label -> exit $code"; echo "$out" | sed "s#$W#<W>#g" | summ; }
cd "$W"
for flags in "--update --dry-run --json" "--update --dry-run" "--update --dry-run --force --json"; do echo "== socket-patch $flags"
  row "standalone (a plain directory)" standalone/bin/socket-patch $flags
  row "npm (through the launcher, project-local)" node npmproj/node_modules/@socketsecurity/socket-patch/bin/socket-patch $flags
  row "pip (through the launcher, a virtualenv)" venv/bin/socket-patch $flags
  row "cargo install (CARGO_HOME/bin)" env CARGO_HOME="$W/cargohome" cargohome/bin/socket-patch $flags
done
echo "== the launcher's exit status beside the binary's"
mkdir -p proj; cd proj
for a in "--version" "list --json" "apply --offline --json" "nosuchcommand" "apply --bogus-flag"; do
  ../venv/bin/socket-patch $a > l.out 2> l.err; lc=$?; "$SP" $a > d.out 2> d.err; dc=$?
  echo "  socket-patch $a: launcher exit $lc, binary exit $dc, stdout $(cmp -s l.out d.out && echo equal || echo differs)"; done

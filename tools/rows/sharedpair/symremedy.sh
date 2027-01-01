#!/bin/bash
# usage: [TAG=<x>] [API=<flags>] symremedy.sh <scanned control dir> <cli> <lock file> <A|B> [reader install command...]
# The printed remedy of a refused undo, followed to its end (#3161). A copy of a vendored control, its lock
# moved to locks/ and linked, committed; `vendor --revert --json` (refused where the undo checks for a link);
# then one of the sentence's two ways out and the undo again:
#   A  "replace the link with a regular file": the link becomes a copy of its target
#   B  "run socket-patch in the directory it points to": the undo from locks/
# Prints each exit and event, what the lock's path and the link's target name afterwards, and what is left of
# .socket/vendor. With a reader command: a directory holding the manifest as committed and the link's target
# as its lock, then that command in it (npm ci; uv sync --frozen), so the row says whether the shared lock
# still installs. Capture $? on the line that ran the command.
set -u
SRC=$1; BIN=$2; LOCK=$3; WAY=$4; shift 4
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 CI=1
G="git -c user.name=t -c user.email=t@example.invalid"
D="$SRC-remedy${TAG:-}-$WAY"; [ -e "$D" ] && { echo "refusing: $D exists"; exit 2; }
cp -a "$SRC" "$D"; cd "$D" || exit 1
mkdir -p locks; mv "$LOCK" "locks/$LOCK"; ln -s "locks/$LOCK" "$LOCK"; $G add -A; $G commit -qm linked
ev() { python3 - "$1" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('   no JSON:', x); sys.exit()
err=e.get('error')
print('   status', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, ('top-level error %s: %s' % (err.get('code'), (err.get('message') or '')[:200]) if isinstance(err,dict) else err) if err else '')
for o in e.get('events') or []:
    print('   event', o.get('action'), 'errorCode=%s'%o.get('errorCode'), '|', (o.get('error') or o.get('reason') or '')[:260])
PY
}
state() { local l t
  if [ -L "$LOCK" ]; then l="a link"; elif [ -e "$LOCK" ]; then l="a regular file, vendored references: $(grep -c 'socket/vendor' "$LOCK")"; else l="gone"; fi
  t="vendored references: $(grep -c 'socket/vendor' "locks/$LOCK")"
  echo "   the lock's path: $l; the link's target: $t; .socket/vendor: $(ls .socket/vendor 2>/dev/null | tr '\n' ' '); artifacts: $(find .socket/vendor -type f \( -name '*.tgz' -o -name '*.whl' \) 2>/dev/null | wc -l)"; }
"$BIN" vendor --revert --yes --json ${API:-} > "$D.1.json" 2> "$D.1.err"; rc=$?
echo "$(basename "$SRC"), $LOCK a link, vendor --revert: exit $rc"; ev "$D.1.json"; state
case $WAY in
A) cp --remove-destination "locks/$LOCK" "$LOCK"; echo " A: the link replaced by a regular copy of its target"
   "$BIN" vendor --revert --yes --json ${API:-} > "$D.2.json" 2> "$D.2.err"; rc=$?
   echo " A: vendor --revert again: exit $rc"; ev "$D.2.json"; state;;
B) ( cd locks; "$BIN" vendor --revert --yes --json ${API:-} > "$D.2.json" 2> "$D.2.err"; rc=$?; echo " B: vendor --revert in locks/: exit $rc" ); ev "$D.2.json"; head -c 300 "$D.2.err" | grep -v 'api-token\|Got: tok' ; state;;
esac
if [ $# -gt 0 ]; then
  R="$D-reader"; rm -rf "$R"; mkdir -p "$R"
  for f in package.json pyproject.toml .yarnrc.yml vlt.json pnpm-workspace.yaml; do git show "HEAD:$f" > "$R/$f" 2>/dev/null || rm -f "$R/$f"; done
  cp "locks/$LOCK" "$R/$LOCK"; [ -d .socket ] && cp -a .socket "$R/.socket"
  ( cd "$R"; "$@" > "$R.log" 2>&1; rc=$?; echo " a reader of the link's target (the manifest as committed, the target as its lock, this .socket): $* exit $rc"; grep -m2 -i 'error\|ENOENT\|not found\|No such' "$R.log" | cut -c1-220 | sed 's/^/     /' )
fi

#!/bin/bash
# usage: symrevert.sh <scanned project dir (a control of symcode2.sh or symjs.sh, with .socket/)> <cli> <lock file> [vendor --revert|rollback]
# The undo side of the one symlink rule: a copy of a vendored project, its lock moved to locks/ and linked,
# then the undo under --json. Prints the exit, the events, whether the link is still a link, whether its
# target changed, and what else changed.
set -u
SRC=$1; BIN=$2; LOCK=$3; shift 3; UNDO=${*:-vendor --revert}
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 CI=1
G="git -c user.name=t -c user.email=t@example.invalid"
D="$SRC-undo${TAG:-}-$(printf '%s' "$UNDO" | tr -c 'a-z' '_')"; [ -e "$D" ] && { echo "refusing: $D exists"; exit 2; }
cp -a "$SRC" "$D"; cd "$D" || exit 1
mkdir -p locks; mv "$LOCK" "locks/$LOCK"; ln -s "locks/$LOCK" "$LOCK"; $G add -A; $G commit -qm linked
before=$(sha256sum "locks/$LOCK" | cut -c1-16)
"$BIN" $UNDO --json ${API:-} > "$D.json" 2> "$D.err"; rc=$?; echo "$(basename "$SRC"), $LOCK a link, $UNDO: exit $rc"
python3 - "$D.json" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('   no JSON:', x); sys.exit()
err=e.get('error')
print('   status', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, ('top-level error %s' % (err.get('code') if isinstance(err,dict) else err)) if err else '')
for o in e.get('events') or []:
    print('   event', o.get('action'), 'errorCode=%s'%o.get('errorCode'), '|', (o.get('error') or o.get('reason') or '')[:110])
PY
[ -L "$LOCK" ] && l="still a link" || l="REPLACED ($(stat -c %F "$LOCK" 2>/dev/null || echo gone))"
[ "$before" = "$(sha256sum "locks/$LOCK" | cut -c1-16)" ] && t="target as it was" || t="target changed"
echo "   $l; $t; changed: $(git status --short | tr '\n' ' '); .socket/vendor: $(ls .socket/vendor 2>/dev/null | tr '\n' ' ')"

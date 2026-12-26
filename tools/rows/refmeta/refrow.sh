#!/bin/sh
# One hosted scan of a fresh copy of a Yarn project against ../hapi.py, with the
# grant stating the tarball's package.json and sha1 (ref=1), the text alone
# (ref=nosha1) or neither (ref=none: the scan downloads the tarball).
# usage: refrow.sh <label> <project dir> <none|1|nosha1> [scan flags...]
# env: RM (work dir holding ref.flag and hapi.log), SP_BIN, PORT (18431)
set -u
label=$1; proj=$2; ref=$3; shift 3
PORT=${PORT:-18431}
dest=$RM/rows/$label
rm -rf "$dest"; mkdir -p "$dest"
(cd "$proj" && tar cf - --exclude=node_modules --exclude=.git --exclude=.yarn .) | (cd "$dest" && tar xf -)
(cd "$dest" && git init -q . 2>/dev/null)
[ "$ref" = none ] && : > "$RM/ref.flag" || printf '%s' "$ref" > "$RM/ref.flag"
before=$(wc -l < "$RM/hapi.log")
(cd "$dest" && SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 "$SP_BIN" scan --mode hosted --yes --json \
    --api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT "$@" \
    > "$RM/rows/$label.json" 2> "$RM/rows/$label.err"; echo $? > "$RM/rows/$label.exit")
tail -n +$((before + 1)) "$RM/hapi.log" > "$RM/rows/$label.reqs"
python3 - "$RM/rows/$label.json" <<'PY'
import json, sys, collections
try: d = json.load(open(sys.argv[1]))
except Exception as e: print("  no JSON:", e); sys.exit(0)
ev = d.get("events") or []
c = collections.Counter((e.get("action"), e.get("reason") or e.get("code") or "") for e in ev)
print("  status:", d.get("status"), " events:", dict(c))
w = d.get("warnings") or []
print("  warnings:", sorted(collections.Counter((x.get("code") if isinstance(x, dict) else str(x)[:60]) for x in w).items()))
PY
printf '  exit %s  tarball GETs %s  yarn.lock %s  package.json %s\n' "$(cat "$RM/rows/$label.exit")" \
    "$(grep -c '^GET .*\.tgz$' "$RM/rows/$label.reqs")" \
    "$(sha256sum "$dest/yarn.lock" | cut -c1-12)" "$(sha256sum "$dest/package.json" | cut -c1-12)"

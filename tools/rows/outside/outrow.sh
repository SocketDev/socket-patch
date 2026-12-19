#!/bin/bash
# usage: outrow.sh <tool> <port> [kind]   tool: npm|pnpm|yarn1|bun   kind: tgz (default) | dir | none (control)
# env: MODE (hosted, the default, or vendored), ROWS_HOME (holds sp-main), HAPI (path to hapi.py, running on <port>
# for ms@2.1.3).
# #2946's row in the other npm-family tools: a workspace whose root takes ms@2.1.3 from the registry and whose
# member `a` takes the same release from outside it (a `file:` tarball or directory). scan --mode $MODE --vex,
# the tool's frozen install in a fresh copy, vex (and vendor --check in vendored mode); then which installed
# copies hold the patch. The scanned project stays in <tool>-<kind>-<mode>/proj, the installed one in fresh/.
R=${ROWS_HOME:?}; HERE=$(cd "$(dirname "$0")" && pwd); HAPI=${HAPI:?path to hapi.py}
TOOL=$1; PORT=$2; KIND=${3:-tgz}; MODE=${MODE:-hosted}; PKG=ms@2.1.3
w=$R/outside/$TOOL-$KIND-$MODE; rm -rf $w; mkdir -p $w/proj/packages/a; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$w/xdg CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
case $KIND in
  tgz) npm pack $PKG --silent --pack-destination . >/dev/null; SPEC="file:../../ms-2.1.3.tgz";;
  dir) npm pack $PKG --silent --pack-destination . >/dev/null; mkdir msdir; tar xzf ms-2.1.3.tgz -C msdir --strip-components=1; rm ms-2.1.3.tgz; SPEC="file:../../msdir";;
  none) SPEC="2.1.3";;
esac
printf '{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"],"dependencies":{"ms":"2.1.3"}}\n' > package.json
printf '{"name":"a","version":"1.0.0","dependencies":{"ms":"%s"}}\n' "$SPEC" > packages/a/package.json
case $TOOL in
  npm)   INSTALL="npm install --no-audit --no-fund"; FROZEN="npm ci --no-audit --no-fund";;
  pnpm)  printf 'packages:\n  - "packages/*"\n' > pnpm-workspace.yaml; INSTALL="pnpm install"; FROZEN="pnpm install --frozen-lockfile";;
  yarn1) INSTALL="yarn install --non-interactive"; FROZEN="yarn install --frozen-lockfile --non-interactive";;
  bun)   INSTALL="bun install"; FROZEN="bun install --frozen-lockfile";;
esac
$INSTALL > $w/install.log 2>&1; echo "== $TOOL $KIND: install exit $?"
copies() { for f in $(find . -path ./msdir -prune -o \( -path '*node_modules/ms/index.js' -o -path '*node_modules/.pnpm/ms@*/node_modules/ms/index.js' \) -print 2>/dev/null | sort); do echo "     $(echo $f | cut -c1-110): $(head -c 22 $f | head -1)"; done; }
copies
sp() { $R/sp-main "$@" $API 2>&1 | grep -v 'api-token does not look\|Got: tok'; return ${PIPESTATUS[0]}; }
echo "-- scan --mode $MODE --yes --vex"; sp scan --mode $MODE --yes --vex $w/inrun.json | sed 's/^/   /'; echo "   exit ${PIPESTATUS[0]}"
stm() { python3 - "$1" <<'PY'
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception as e: print("     no document:", str(e)[:80]); sys.exit()
for s in d.get("statements",[]): print("     statement:", s.get("status"), [p.get("@id") for p in s.get("products",[])][:2], s.get("vulnerability",{}).get("name"))
if not d.get("statements"): print("     no statements")
PY
}
stm $w/inrun.json
rm -rf $w/fresh; mkdir $w/fresh; tar cf - --exclude=node_modules . | (cd $w/fresh && tar xf -); cd $w/fresh
$FROZEN > $w/frozen.log 2>&1; echo "-- fresh copy: $FROZEN: exit $?"; grep -m2 -iE 'error|ERR_' $w/frozen.log | cut -c1-200
copies
echo "-- vex"; sp vex -O $w/vex.json | sed 's/^/   /'; echo "   exit ${PIPESTATUS[0]}"; stm $w/vex.json
if [ "$MODE" = vendored ]; then echo "-- vendor --check"; sp vendor --check | sed 's/^/   /' | cut -c1-400; echo "   exit ${PIPESTATUS[0]}"; fi

#!/bin/bash
# usage: peeradd.sh <label> <pnpm> <port>   env: PKG (ws@8.17.0), ADD (bufferutil@4.0.8), DEPS (json of the project's dependencies)
# A vendored package whose snapshot key gains a peer suffix after vendoring (pnpm add of its optional peer),
# then: the state pnpm wrote (frozen install), a re-scan, a newer patch, each undo; human output kept under $w.
S=${ROWS_HOME:?}; HERE=${ROWS_TOOLS:-$(cd "$(dirname "$0")/.." && pwd)}; label=$1; PN=$2; PORT=$3
PKG=${PKG:-ws@8.17.0}; ADD=${ADD:-bufferutil@4.0.8}; [ -n "$DEPS" ] || DEPS='{"ws":"8.17.0","ms":"2.1.3"}'; SP=$S/${BIN:-sp-main}
d=$S/tar/$label; rm -rf $d; mkdir -p $d/base; w=$d
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
PNF="--store-dir $d/store --config.virtualStoreType=project"
serve() { [ -n "$HPID" ] && kill $HPID 2>/dev/null && sleep 1; HAPI_SEED=$1 python3 $HERE/hapi.py $PORT $w/hapi.log $PKG${MEMBER:+=$MEMBER} > $w/hapi$1.out 2>&1 & HPID=$!; for i in $(seq 80); do [ "$(wc -l < $w/hapi$1.out)" -ge 1 ] && break; sleep 0.5; done; sleep 1; }
frozen() { local at=$w/fz-$1; rm -rf $at $at-store; mkdir $at; (tar cf - --exclude=node_modules . | (cd $at && tar xf -)); (cd $at && $PN install --frozen-lockfile --store-dir $at-store --config.virtualStoreType=project > $w/fz-$1.log 2>&1; echo "    frozen install, fresh copy, empty store: exit $?"; grep -m2 'ERR_PNPM\|ENOENT' $w/fz-$1.log | cut -c1-240 | sed 's/^/      /'
  for f2 in $(find node_modules -path "*node_modules/${PKG%@*}/${MEMBER:-index.js}" 2>/dev/null | head -2); do echo "      $(echo $f2 | sed 's#.*node_modules/##'): $(head -1 $f2 | cut -c1-30)"; done); }
refs() { grep -n '\.socket/vendor\|^  *'"${PKG%@*}"'@\|version: '"${PKG#*@}" pnpm-lock.yaml | cut -c1-150 | sed 's/^/      /'; }
run() { local name=$1; shift; $SP "$@" $API > $w/$name.out 2>&1; echo "  \$ socket-patch $* -> exit $?"; grep -v 'api-token\|Got: tok' $w/$name.out | cut -c1-420 | sed 's/^/      | /' | head -${LINES_MAX:-12}; }
cd $d/base; echo "{\"name\":\"app\",\"version\":\"1.0.0\",\"private\":true,\"dependencies\":$DEPS}" > package.json
$PN install $PNF > $w/install.log 2>&1 || { tail $w/install.log; exit 1; }
echo "== $label: pnpm $($PN --version), lockfileVersion $(head -1 pnpm-lock.yaml | cut -d' ' -f2), $PKG vendored, then pnpm add $ADD"
# the reference: the same add on the unpatched project
mkdir $w/ref; (tar cf - --exclude=node_modules . | (cd $w/ref && tar xf -)); (cd $w/ref && $PN add $ADD $PNF > $w/ref-add.log 2>&1; echo "  the unpatched add: exit $?")
# fresh vendor over the final shape: the guard
mkdir $w/late; (cd $w/ref && tar cf - --exclude=node_modules . | (cd $w/late && tar xf -)); serve 0
(cd $w/late && LINES_MAX=4 run late-vendor scan --mode vendored --yes)
mkdir $w/proj; (tar cf - --exclude=node_modules . | (cd $w/proj && tar xf -)); cd $w/proj
run scan1 scan --mode vendored --yes
$PN install $PNF > $w/inst.log 2>&1; echo "  pnpm install: exit $?"
$PN add $ADD $PNF > $w/add.log 2>&1; echo "  pnpm add $ADD: exit $?"; refs
frozen after-add
run check1 vendor --check
run rescan scan --mode vendored --yes
rm -rf node_modules; cp -r $w/proj $w/at-add
echo "== undo, no newer patch"
for u in "vendor --revert --yes" "rollback --yes" "remove pkg:npm/$PKG --yes" "vendor --revert --dry-run --yes"; do n=$(echo "$u" | tr -c 'a-z\n' '_'); cd /; rm -rf $w/u; cp -r $w/at-add $w/u; cd $w/u
  find . -type f | sort | xargs sha256sum > $w/before.sum; run undo-$n $u; find . -type f | sort | xargs sha256sum > $w/after.sum
  echo "    tree: $(cmp -s $w/before.sum $w/after.sum && echo unchanged || echo changed); against the unpatched add: $(for f in package.json pnpm-workspace.yaml pnpm-lock.yaml; do [ -e $w/ref/$f ] || [ -e $f ] || continue; cmp -s $w/ref/$f $f && echo -n "$f same; " || echo -n "$f DIFFERS; "; done) .socket: $([ -d .socket ] && echo kept || echo gone)"
  diff $w/ref/pnpm-lock.yaml pnpm-lock.yaml | grep '^[<>]' | cut -c1-150 | sed 's/^/      /' | head -8; case "$u" in *dry*) ;; *) frozen $n; cp -r $w/u $w/after-$n;; esac
done
echo "== a newer patch"
cd /; rm -rf $w/n; cp -r $w/at-add $w/n; cd $w/n; serve 1
run dry-newer scan --mode vendored --dry-run --yes
run newer scan --mode vendored --yes
echo "    against the unpatched add:"; refs; ls .socket/vendor/npm | sed 's/^/      .socket\/vendor\/npm\//'
frozen newer
run check2 vendor --check
run rescan2 scan --mode vendored --yes
cp -r $w/n $w/at-newer
run rev-newer vendor --revert --yes; refs; echo "    .socket: $([ -d .socket ] && echo kept || echo gone)"; frozen rev-newer
kill $HPID 2>/dev/null

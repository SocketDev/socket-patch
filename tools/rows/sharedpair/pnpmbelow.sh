#!/bin/bash
# pnpmbelow.sh <work-dir> <cli> <port> <mode> [pnpm]: a pnpm project in the root (has-flag@4.0.0, patched by
# hapi.py on <port>) and an independent pnpm project below it (tools/x: ms@2.1.3, its own lock, no patch on
# offer; no workspace file anywhere). Does the pnpm-workspace.yaml a scan creates in the root change what
# `pnpm install` does in tools/x? Rows: before the scan, a hand-written root workspace file (the control),
# after the scan, after the undo. BOTH=1 gives tools/x has-flag@4.0.0 as well, so the scan patches it too.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; MODE=$4; PNPM=${5:-pnpm}; V=$($PNPM --version)
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 CI=1
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
P=$W/below-$V-$MODE${BOTH:+-both}; C=$W/store-below-$V-$MODE; rm -rf $P $C; mkdir -p $P/tools/x; cd $P
printf '{"name":"app","version":"1.0.0","private":true,"dependencies":{"has-flag":"4.0.0"}}\n' > package.json
if [ -n "${BOTH:-}" ]; then printf '{"name":"x","version":"1.0.0","private":true,"dependencies":{"has-flag":"4.0.0","ms":"2.1.3"}}\n' > tools/x/package.json
else printf '{"name":"x","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"}}\n' > tools/x/package.json; fi
printf 'node_modules\n' > .gitignore
$PNPM install --silent --store-dir $C >/dev/null 2>&1; (cd tools/x && $PNPM install --silent --store-dir $C >/dev/null 2>&1)
ci() { (cd $1 && rm -rf node_modules; $PNPM install --frozen-lockfile --store-dir $C > $W/ci.log 2>&1; rc=$?; echo "  pnpm install --frozen-lockfile in $1: exit $rc, node_modules: [$(ls node_modules 2>/dev/null | tr '\n' ' ' | sed 's/ $//')], $(node -e "require('ms'); console.log('ms loads')" 2>&1 | grep -m1 -o "ms loads\|Cannot find module 'ms'") $(grep -m1 -i 'ERR_PNPM' $W/ci.log | cut -c1-200)"); }
echo "pnpm $V, $MODE${BOTH:+, both patched}: before the scan"; ci tools/x
printf "packages:\n  - '.'\n" > pnpm-workspace.yaml; echo " control, a hand-written root pnpm-workspace.yaml (packages: ['.'])"; ci tools/x; rm pnpm-workspace.yaml; ci tools/x >/dev/null
git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm init
show() { grep -v 'api-token\|Got: tok' $1 | grep -v '^$\|Saved about\|^  -\|Next steps\|^  [12]\.' | sed 's/^/  | /' | cut -c1-230; }
echo " $MODE scan: exit $($SP scan --mode $MODE --yes $API > $W/scan.out 2>&1; echo $?)"; show $W/scan.out
echo "  git status: $(git status --short | tr '\n' ';')  root pnpm-workspace.yaml: $(tr '\n' '~' < pnpm-workspace.yaml 2>/dev/null)"
ci .; ci tools/x
echo " rollback: exit $($SP rollback --yes $API > $W/rb.out 2>&1; echo $?)"; echo "  git status: $(git status --short | tr '\n' ';')"
ci tools/x

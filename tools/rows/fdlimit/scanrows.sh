#!/bin/bash
# fdscan.sh <tool> <hosted|vendored> [limits...]: a scan of a fresh project under a soft and hard RLIMIT_NOFILE,
# against the same scan with no limit: the exit, the events, and a hash of every project file outside node_modules.
# env: S (scratch), PORT (hapi.py's), BIN (default $S/work/sp-main)
set -u
T=$1; MODE=$2; shift 2; LIMITS=${*:-1024 256 64 32 20 16}; W=$S/work/fdrows; mkdir -p $W; BIN=${BIN:-$S/work/sp-main}
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost CI=1
mk() { local d; d=$(mktemp -d $W/$T-$MODE.XXXX); cd "$d"
  echo '{"name":"app","version":"1.0.0","private":true,"dependencies":{"left-pad":"1.3.0","is-odd":"3.0.1"}}' > package.json
  case $T in
    npm) npm install --silent >/dev/null 2>&1;;
    pnpm) pnpm install --silent >/dev/null 2>&1;;
    yarn1) yarn install --silent >/dev/null 2>&1;;
    bun) bun install >/dev/null 2>&1;;
  esac; echo "$d"; }
tree() { (cd "$1" && find . -path ./node_modules -prune -o -type f -print | sort | grep -v 'apply.lock' | while read f; do echo "$f $(sed -E 's/"(vendoredAt|createdAt|generatedAt|timestamp)": *"[^"]*"/"\1": "T"/g' "$f" | sha256sum | cut -c1-20)"; done | sha256sum | cut -c1-16; find . -path ./node_modules -prune -o -type f -print | grep -v apply.lock | wc -l); }
run() { local d=$1 lim=$2; (cd "$d"; [ "$lim" != none ] && ulimit -n $lim; env -i PATH="$PATH" HOME="$S/work/home" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1 CI=1 SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 \
  strace -f -o "$d.strace" -e trace=openat,open,pipe2,socket,accept4,dup,dup2,dup3,epoll_create1,eventfd2 -e status=failed "$BIN" scan --mode $MODE --yes --json --cwd "$d" --api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT > "$d.json" 2> "$d.err"; echo $? > "$d.exit"); }
ref=$(mk); run "$ref" none
echo "[$T $MODE] no limit: exit=$(cat $ref.exit) status=$(grep -o '"status": *"[a-zA-Z]*"' $ref.json | head -1) tree=$(tree $ref | tr '\n' ' ') EMFILE=$(grep -c EMFILE $ref.strace)"
for lim in $LIMITS; do d=$(mk); run "$d" $lim
  t=$(tree $d | tr '\n' ' '); r=$(tree $ref | tr '\n' ' ')
  echo "[$T $MODE] limit $lim: exit=$(cat $d.exit) status=$(grep -o '"status": *"[a-zA-Z]*"' $d.json | head -1) tree=$t $([ "$t" = "$r" ] && echo '= no limit' || echo 'DIFFERS') EMFILE=$(grep -c EMFILE $d.strace) stderr=$(grep -v 'does not look like' $d.err | head -2 | cut -c1-200 | tr '\n' '|')"
done

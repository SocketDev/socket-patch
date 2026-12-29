#!/bin/bash
# usage: globalrow.sh <cli> <snapshot holding prefix/ and proj/> <label> <port> <command> <args>...
# Runs from <copy>/proj. `ABS` in an argument is the copy's absolute path. <command> is "scan" or "rollback".
cli=$1; snap=$2; label=$3; port=$4; cmd=$5; shift 5
work=$(dirname "$snap")/g.$label; rm -rf "$work"; cp -a "$snap" "$work"
args=(); for a in "$@"; do args+=("${a//ABS/$work}"); done
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost
api=(--api-url http://127.0.0.1:$port --api-token tok --org o --patch-server-url http://127.0.0.1:$port)
if [ "$cmd" = scan ]; then full=(scan --mode agent --yes "${api[@]}" "${args[@]}"); else full=("$cmd" --yes "${api[@]}" "${args[@]}"); fi
echo "### $label: (in <copy>/proj) socket-patch $cmd ${args[*]//$work/<copy>}"
( cd "$work/proj" && "$cli" "${full[@]}" >"$work/.out" 2>"$work/.err" ); code=$?
echo "exit $code"
sed "s#$work#<copy>#g; s/^/  out| /" "$work/.out" | grep -v '^  out| *$' | cut -c1-260 | head -${HEAD:-8}
sed "s#$work#<copy>#g; s/^/  err| /" "$work/.err" | grep -v 'api-token\|Got: tok' | cut -c1-260 | head -6
f=$work/prefix/lib/node_modules/left-pad/index.js
# Compared with the snapshot: an unpatched one (gp0) for scan rows, a patched one for rollback rows.
printf '  %-48s %s\n' "prefix/lib/node_modules/left-pad/index.js" "$(cmp -s "$f" "$snap/prefix/lib/node_modules/left-pad/index.js" && echo "as in the snapshot" || echo "changed from the snapshot")"

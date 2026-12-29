#!/bin/bash
# usage: scanrow.sh <cli> <unpatched snapshot dir> <label> <port> <args after "scan --mode agent --yes">...
# `ABS` in an argument is replaced by the copy's absolute path.
cli=$1; snap=$2; label=$3; port=$4; shift 4
work=$(dirname "$snap")/scan.$label; rm -rf "$work"; cp -a "$snap" "$work"
args=(); for a in "$@"; do args+=("${a//ABS/$work}"); done
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 NO_PROXY=127.0.0.1,localhost
echo "### $label: socket-patch scan --mode agent --yes ${args[*]//$work/<proj>}"
( cd "$work" && "$cli" scan --mode agent --yes --api-url http://127.0.0.1:$port --api-token tok --org o \
    --patch-server-url http://127.0.0.1:$port "${args[@]}" >"$work/.out" 2>"$work/.err" ); code=$?
echo "exit $code"
sed "s#$work#<proj>#g; s/^/  out| /" "$work/.out" | cut -c1-300
sed "s#$work#<proj>#g; s/^/  err| /" "$work/.err" | cut -c1-300
( cd "$work" && for f in $(find . -path ./.socket -prune -o -name index.js -path '*left-pad*' -print | sort); do
    printf '  %-48s %s\n' "$f" "$(cmp -s "$f" "$snap/$f" && echo upstream || echo PATCHED)"; done )

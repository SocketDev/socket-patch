#!/bin/bash
# usage: row.sh <work-dir> <cli>
# A project whose `.socket` (or `.socket/manifest.json`) is a link to a
# manifest the repository keeps in one place. In the repository the link
# resolves and `apply` patches. Copied on its own, as a Docker `COPY
# apps/web /app` or a sparse checkout takes it, the link dangles: what do
# `apply`, `apply --check` and `list` say, and is the package patched?
set -u
W=${1:?work dir}; SP=${2:?cli}; HERE=$(cd "$(dirname "$0")" && pwd)
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
for shape in dir file; do
  R=$W/$shape/repo; rm -rf "$W/$shape"; mkdir -p "$R/apps"
  python3 "$HERE/../linked/mk.py" "$R/apps" real >/dev/null; mv "$R/apps/app" "$R/apps/web"; rm -rf "$R/apps/shared-blobs"
  if [ $shape = dir ]; then mv "$R/apps/web/.socket" "$R/.socket"; ln -s ../../.socket "$R/apps/web/.socket"
  else mkdir -p "$R/shared"; mv "$R/apps/web/.socket/manifest.json" "$R/shared/manifest.json"; ln -s ../../../shared/manifest.json "$R/apps/web/.socket/manifest.json"; fi
  cp -a "$R/apps/web" "$W/$shape/context"          # the project alone: the link is copied as a link
  for where in "$R/apps/web" "$W/$shape/context"; do
    cd "$where"; echo "== $([ $shape = dir ] && echo '.socket -> ../../.socket' || echo '.socket/manifest.json -> ../../../shared/manifest.json'), in ${where#$W/$shape/}"
    for c in "apply --offline" "apply --check --offline" "list"; do out=$("$SP" $c 2>&1 </dev/null); rc=$?; printf '   %-26s exit %s  %s\n' "$c" $rc "$(echo "$out" | grep -v '^$' | grep -iE 'summary|sync|manifest|patches|Error' | tail -1 | cut -c1-110)"; done
    printf '   left-pad/index.js: %s\n' "$(grep -q SOCKET_PATCHED node_modules/left-pad/index.js && echo PATCHED || echo unpatched)"
  done
done

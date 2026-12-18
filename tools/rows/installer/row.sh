#!/bin/bash
# usage: row.sh <label> <gnu|busybox|curl> <scenario-json> [ENV=VAL ...]
#   env: ROWS_HOME (a work dir), REPO (a socket-patch checkout), DELAY (SOCKET_PATCH_RETRY_DELAY, default 0),
#        IMAGE (the busybox row's image, default alpine:3.20; needs `dockerd` and `docker pull`)
# One run of scripts/install.sh against a fresh scriptable origin (origin.py, the Origin of
# scripts/tests/test_install_sh.py): the exit status, both streams, the requests the origin saw and what
# was installed. `gnu` hides curl so the script takes its wget branch with this machine's wget; `busybox`
# runs it in the image, whose wget is BusyBox's, over the host network.
R=${ROWS_HOME:?a work dir}; REPO=${REPO:?a socket-patch checkout}; HERE=$(cd "$(dirname "$0")" && pwd)
label="$1"; tool="$2"; sc="$3"; shift 3
port=$((20000 + RANDOM % 20000))
work="$R/inst/$label-$tool"; rm -rf "$work"; mkdir -p "$work/bin" "$work/tmp"
: > "$work/req.log"
REPO=$REPO python3 -B "$HERE/origin.py" "$port" "$work/req.log" "$sc" > "$work/origin.out" 2>&1 &
opid=$!
for i in $(seq 50); do grep -q ready "$work/origin.out" 2>/dev/null && break; sleep 0.1; done
base="http://127.0.0.1:$port/releases"
case "$tool" in
  busybox)
    docker run --rm --network host -v "$REPO/scripts/install.sh":/install.sh:ro -v "$work":/w \
      -e SOCKET_PATCH_BASE_URL="$base" -e SOCKET_PATCH_INSTALL_DIR=/w/bin -e SOCKET_PATCH_RETRY_DELAY="${DELAY:-0}" \
      $(for kv in "$@"; do printf -- '-e %s ' "$kv"; done) \
      "${IMAGE:-alpine:3.20}" sh /install.sh > "$work/out" 2> "$work/err"; rc=$?
    ;;
  gnu|curl)
    hide="curl"; [ "$tool" = curl ] && hide="wget"
    mkdir -p "$work/path"
    for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
      for e in "$d"/*; do n=$(basename "$e"); [ "$n" = "$hide" ] && continue; [ -e "$work/path/$n" ] || ln -s "$e" "$work/path/$n"; done
    done
    env -i PATH="$work/path" HOME="$work" TMPDIR="$work/tmp" SOCKET_PATCH_BASE_URL="$base" SOCKET_PATCH_INSTALL_DIR="$work/bin" \
      SOCKET_PATCH_RETRY_DELAY="${DELAY:-0}" "$@" sh "$REPO/scripts/install.sh" > "$work/out" 2> "$work/err"; rc=$?
    ;;
esac
kill $opid 2>/dev/null; wait $opid 2>/dev/null
echo "--- $label [$tool] exit $rc"
sed 's/^/  out: /' "$work/out"; sed "s#http://127.0.0.1:$port#<origin>#g; s/^/  err: /" "$work/err"
echo "  requests: $(tr '\n' ';' < "$work/req.log")"
if [ -e "$work/bin/socket-patch" ]; then echo "  installed: $(sh "$work/bin/socket-patch" --version 2>&1)"; else echo "  installed: nothing"; fi
echo "  left in tmp: $(ls -A "$work/tmp" 2>/dev/null | tr '\n' ' ')"

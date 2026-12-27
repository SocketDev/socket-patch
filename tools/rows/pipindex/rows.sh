#!/bin/bash
# rows.sh <cli> <work> <api-port> [mode]: what a scan does with a hashed
# requirements.txt pin when the file names another index, in each spelling
# pip accepts. Needs ../pypi/pyapi.py on <api-port> (six 1.16.0, member
# six.py). mode: vendored (default) or hosted. PYPI_SINK=<url> points the
# CLI's PyPI lookups at a logging sink.
set -u
BIN=$1; W=$2; PORT=$3; MODE=${4:-vendored}
H=8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254
API=http://127.0.0.1:$PORT; ARGS="--api-url $API --api-token sktsec_SECRETAPITOKEN --org o --patch-server-url $API"
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost PIP_DISABLE_PIP_VERSION_CHECK=1
run() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 ${PYPI_SINK:+SOCKET_PYPI_JSON_API=$PYPI_SINK} "$@" 2>&1; }
PIN="six==1.16.0 --hash=sha256:$H"
row() { # row <label> <requirements text>
  local d="$W/$MODE-$1"; rm -rf "$d"; mkdir -p "$d"; cd "$d"; git init -q .
  printf '%b\n' "$2" > requirements.txt
  git add -A >/dev/null; git -c user.name=r -c user.email=r@example.invalid commit -qm base
  local out; out=$(run "$BIN" scan --mode "$MODE" --yes --json $ARGS); local rc=$?
  printf '%-14s exit %s  %s\n' "$1" "$rc" "$(printf '%s' "$out" | python3 "$(dirname "$0")/summ.py")"
  printf '               requirements.txt: %s\n' "$(git status --porcelain | tr '\n' ' ')"
}
row control        "$PIN"
row own-line       "--index-url https://pypi.corp.example/simple\n$PIN"
row short          "-i https://pypi.corp.example/simple\n$PIN"
row extra          "--extra-index-url https://pypi.corp.example/simple\n$PIN"
row trusted-first  "--trusted-host pypi.corp.example --index-url https://pypi.corp.example/simple\n$PIN"
row pre-first      "--pre --extra-index-url https://pypi.corp.example/simple\n$PIN"
row noindex-find   "--no-index --find-links ./wheelhouse\n$PIN"
row noindex-alone  "--no-index\n$PIN"
row pypi-url       "--pypi-url https://pypi.corp.example/simple\n$PIN"
row abbrev         "--index https://pypi.corp.example/simple\n$PIN"
row indented       "  --index-url https://pypi.corp.example/simple\n$PIN"

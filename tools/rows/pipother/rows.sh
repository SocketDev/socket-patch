#!/bin/bash
# rows.sh <cli> <work> <api-port> <index-port> [row ...]: a hashed
# requirements.txt whose pin was resolved from another index, through a
# hosted scan and its undo, with real pip before and after.
#
# Needs ../pypi/pyapi.py on <api-port> (the PyPI six 1.16.0 wheel, member
# six.py) and `python3 -m http.server <index-port>` in the directory
# mkcorp.py wrote (its simple/ index). CORP_SHA is the served wheel's
# sha256 (mkcorp.py prints it). UNDO="remove pkg:pypi/six@1.16.0 --yes"
# replaces the undo.
#
# Rows, by where the index is declared: pypi (nowhere: the control),
# file (an --index-url line in requirements.txt), conf (pip.conf through
# PIP_CONFIG_FILE), env (PIP_INDEX_URL).
set -u
BIN=$1; W=$2; PORT=$3; IPORT=$4; shift 4
ROWS=${*:-pypi file conf env}
UNDO=${UNDO:-rollback --yes}
PYPI_WHEEL=8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254
PYPI_SDIST=1e61c37477a1626458e36f7b1d82aa5c9b094fa4802892072e49de9c60c4c926
API=http://127.0.0.1:$PORT; INDEX=http://127.0.0.1:$IPORT/simple
ARGS="--api-url $API --api-token tok --org o --patch-server-url $API"
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost PIP_DISABLE_PIP_VERSION_CHECK=1
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$@"; }
codes() { python3 "$(dirname "$0")/summ.py"; }
install() { # install <label>: pip install --require-hashes into a new target, cold
  local t; t=$(mktemp -d "$W/target.XXXXXX")
  local out; out=$(env "${PIPENV[@]}" python3 -m pip install --no-cache-dir --require-hashes --no-deps -r requirements.txt --target "$t" 2>&1); local rc=$?
  local what=""
  if [ $rc -eq 0 ]; then
    if grep -q 'CORP_BUILD' "$t/six.py"; then what="installs corp's build"; elif grep -q 'socket-patched' "$t/six.py"; then what="installs the patched build"; else what="installs PyPI's build"; fi
  else
    what=$(printf '%s' "$out" | grep -m1 -o 'THESE PACKAGES DO NOT MATCH THE HASHES\|No matching distribution found[^(]*\|Could not find a version[^(]*\|ERROR: [^\n]*' | head -1)
  fi
  printf '  %-34s pip install --require-hashes: exit %s  %s\n' "$1" "$rc" "$what"
}
for row in $ROWS; do
  d="$W/$row"; rm -rf "$d"; mkdir -p "$d"; cd "$d"; git init -q .
  PIPENV=(PIP_CONFIG_FILE=/dev/null)
  case $row in
    pypi) printf 'six==1.16.0 --hash=sha256:%s --hash=sha256:%s\n' "$PYPI_SDIST" "$PYPI_WHEEL" > requirements.txt ;;
    file) printf -- '--index-url %s\nsix==1.16.0 --hash=sha256:%s\n' "$INDEX" "$CORP_SHA" > requirements.txt ;;
    conf) printf 'six==1.16.0 --hash=sha256:%s\n' "$CORP_SHA" > requirements.txt
          printf '[global]\nindex-url = %s\n' "$INDEX" > "$W/pip-$row.conf"; PIPENV=(PIP_CONFIG_FILE="$W/pip-$row.conf") ;;
    env)  printf 'six==1.16.0 --hash=sha256:%s\n' "$CORP_SHA" > requirements.txt
          PIPENV=(PIP_CONFIG_FILE=/dev/null PIP_INDEX_URL="$INDEX") ;;
  esac
  cp requirements.txt "$W/$row.before"
  git add -A >/dev/null; git -c user.name=r -c user.email=r@example.invalid commit -qm base
  echo "=== $row"
  install "before the scan"
  out=$(sp env "${PIPENV[@]}" "$BIN" scan --mode hosted --yes --json $ARGS 2>/dev/null); rc=$?
  printf '  scan: exit %s  %s\n' "$rc" "$(printf '%s' "$out" | codes)"
  install "after the scan"
  # shellcheck disable=SC2086
  out=$(sp env "${PIPENV[@]}" "$BIN" $UNDO --json $ARGS 2>/dev/null); rc=$?
  printf '  %s: exit %s  %s\n' "$UNDO" "$rc" "$(printf '%s' "$out" | codes)"
  if cmp -s requirements.txt "$W/$row.before"; then echo "  requirements.txt: byte for byte the first file"; else
    echo "  requirements.txt after the undo:"; sed 's/^/      /' requirements.txt
    echo "      (the hashes are PyPI's: sdist $(grep -c "$PYPI_SDIST" requirements.txt), wheel $(grep -c "$PYPI_WHEEL" requirements.txt); corp's: $(grep -c "$CORP_SHA" requirements.txt))"
  fi
  install "after the undo"
done

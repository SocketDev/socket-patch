#!/bin/bash
# row.sh <work-dir> <cli> <layout> [purl]: an agent-mode patch of a Python
# file that the installed wheel also ships compiled. Real pydantic 1.10.12
# from PyPI: its platform wheels hold every module twice (`networks.py` and
# `networks.cpython-311-x86_64-linux-gnu.so`), and Python imports the
# extension module. The record replaces `pydantic/networks.py` with the
# file of 1.10.13 (the fix for GHSA-mr82-8j83-vxmv: MAX_EMAIL_LENGTH).
# Layouts: compiled (the platform wheel uv picks), pure (control: the
# py3-none-any wheel of the same release). The purl defaults to the pure
# wheel's record. Needs uv, PyPI and ../nugetout/stage_file.py.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; L=$3; PURL=${4:-pkg:pypi/pydantic@1.10.12?artifact_id=py3-none-any-whl}; HERE=$(cd "$(dirname "$0")" && pwd)
q() { "$@" >/dev/null 2>&1; }
mkdir -p "$W/dl"
for v in 12 13; do
  [ -f "$W/dl/pydantic-1.10.$v-py3-none-any.whl" ] || q uvx pip download --no-deps --only-binary=:all: --platform any --abi none --implementation py --python-version 3.11 "pydantic==1.10.$v" -d "$W/dl"
  mkdir -p "$W/dl/p$v"; (cd "$W/dl/p$v" && unzip -q -o "../pydantic-1.10.$v-py3-none-any.whl")
done
P=$W/$L; rm -rf "$P"; mkdir -p "$P"; cd "$P"; q uv venv --python 3.11 .venv
case $L in
  compiled) q uv pip install --python .venv/bin/python 'pydantic==1.10.12' ;;
  pure)     q uv pip install --python .venv/bin/python "$W/dl/pydantic-1.10.12-py3-none-any.whl" ;;
esac
SITE=$P/.venv/lib/python3.11/site-packages
echo "== $L: $(grep -m1 '^Tag:' "$SITE/pydantic-1.10.12.dist-info/WHEEL"); $(ls "$SITE/pydantic" | grep -c '\.so$') extension modules; the record: $PURL"
python3 "$HERE/../nugetout/stage_file.py" "$P" eeeeeeee-0000-4000-8000-00000000000a "$PURL" pydantic/networks.py "$SITE/pydantic/networks.py" "$W/dl/p13/pydantic/networks.py" >/dev/null
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"; }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-400 | sed 's/^/    /'; }
runs() { echo "  python imports $(.venv/bin/python -c 'import pydantic.networks as n; print(n.__file__.split("site-packages/")[1] + ":", "the fix is loaded" if "MAX_EMAIL_LENGTH" in vars(n) else "the fix is NOT loaded")' 2>&1 | tail -1)   networks.py on disk: $(grep -c '^MAX_EMAIL_LENGTH' "$SITE/pydantic/networks.py" | sed 's/1/patched/;s/0/unpatched/')"; }
runs
out=$(sp apply --offline 2>&1); echo "  \$ socket-patch apply --offline   exit=$?"; printf '%s\n' "$out" | short | head -8
runs
out=$(sp apply --check --offline 2>&1); echo "  \$ socket-patch apply --check --offline   exit=$?"; printf '%s\n' "$out" | short | head -4
v=$(sp vex --offline --product pkg:generic/app@1 -O - 2>"$W/vex-$L.err"); c=$?
echo "  \$ socket-patch vex --offline --product pkg:generic/app@1 -O -   exit=$c   $(printf '%s' "$v" | python3 -c 'import json,sys
try: print("; ".join(s["status"]+" "+s.get("justification","")+" "+s["vulnerability"].get("name","") for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; short < "$W/vex-$L.err" | head -5

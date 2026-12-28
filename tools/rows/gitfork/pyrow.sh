#!/bin/bash
# pyrow.sh <work-dir> <cli> <same|changed|registry> [pip|uv]: agent mode over a
# PyPI package the project installs from a git fork that keeps the published
# release's name and version (six 1.16.0). `same`: the fork holds the
# published bytes; `changed`: one line more in the patched file; `registry`:
# the control, the wheel from PyPI with one line edited by hand.
# PORT (default 8612). Refuses a work directory that exists. Needs PyPI.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; SHAPE=$3; TOOL=${4:-pip}; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-8612}; PURL=pkg:pypi/six@1.16.0; UUID=a2222222-2222-4222-8222-222222222222
cd "$W"
pip download -q six==1.16.0 --no-deps -d whl >/dev/null 2>&1 && (cd whl && python3 -m zipfile -e six-1.16.0-*.whl x >/dev/null)
pip download -q six==1.16.0 --no-deps --no-binary :all: -d sd >/dev/null 2>&1 && mkdir fork && tar xzf sd/six-1.16.0.tar.gz -C fork --strip-components=1
cp whl/x/six.py before.py; { cat before.py; printf '\n# socket-patched\n'; } > after.py
echo "sdist six.py is the wheel's: $(cmp -s fork/six.py before.py && echo yes || echo NO)"
python3 "$HERE/../cargovendor/cargoapi.py" $PORT "$W/api.log" $PURL $UUID six.py "$W/before.py" "$W/after.py" > "$W/api.out" 2>&1 &
API=$!
trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o CI=1 "$BIN" "$@" --cwd "$W/proj" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
(cd fork && rm -rf six.egg-info && git init -q . && git config user.email a@b.c && git config user.name a
  [ "$SHAPE" = changed ] && sed -i '1s|^|# the fork: one line more\n|' six.py
  git add -A && git commit -qm fork && git tag v1.16.0)
mkdir proj && cd proj && git init -q .
case $TOOL in
  pip)
    python3 -m venv .venv
    case $SHAPE in registry) echo 'six==1.16.0' > requirements.txt ;; *) echo "six @ git+file://$W/fork@v1.16.0" > requirements.txt ;; esac
    .venv/bin/pip install -q -r requirements.txt >/dev/null 2>&1; echo "install: exit=$?" ;;
  uv)
    case $SHAPE in
      registry) printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.11"\ndependencies = ["six==1.16.0"]\n' > pyproject.toml ;;
      *) printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.11"\ndependencies = ["six"]\n\n[tool.uv.sources]\nsix = { git = "file://%s/fork", tag = "v1.16.0" }\n' "$W" > pyproject.toml ;;
    esac
    uv lock -q >/dev/null 2>&1; uv sync -q >/dev/null 2>&1; echo "install: exit=$?"; echo "lock: $(grep -m1 -A3 'name = "six"' uv.lock | tr '\n' ' ' | cut -c1-200)" ;;
esac
SP=$(ls -d .venv/lib/python*/site-packages); f="$SP/six.py"
echo "installed: $(grep -m1 '^Version' $SP/six-1.16.0.dist-info/METADATA) direct_url.json: $( [ -f $SP/six-1.16.0.dist-info/direct_url.json ] && cut -c1-120 $SP/six-1.16.0.dist-info/direct_url.json || echo none)"
[ "$SHAPE" = registry ] && sed -i '1s|^|# edited by hand\n|' "$f"
state() { if cmp -s "$f" "$W/after.py"; then echo patched; elif cmp -s "$f" "$W/before.py"; then echo published; else echo "own bytes"; fi; }
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm init >/dev/null 2>&1
row() { label=$1; shift; out=$(sp "$@"); code=$?; echo "$label: exit=$code file=[$(state)] $(printf '%s\n' "$out" | grep -m2 -i 'error\|warning\|skip\|mismatch\|does not match\|reinstall\|not installed\|in sync\|not_affected\|applied\|patched' | tr '\n' '|' | cut -c1-330)"; printf '%s\n' "--- $label (exit $code)" "$out" >> "$W/out.log"; }
row "scan --mode agent --yes" scan --mode agent --yes
echo "record: $(python3 -c 'import json,sys; m=json.load(open(".socket/manifest.json")); print(list(m.get("patches",{}).keys()))' 2>&1 | tail -1)"
row "apply" apply
row "apply --check" apply --check
if [ "$TOOL" = pip ]; then row "vex --product pkg:generic/demo" vex --product pkg:generic/demo --output "$W/vex.json"; else row "vex" vex --output "$W/vex.json"; fi
[ -f "$W/vex.json" ] && echo "vex doc: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([(s.get("status"), [p.get("@id") for p in s.get("products",[])]) for s in d.get("statements",[])])' "$W/vex.json" 2>&1 | cut -c1-300)"
row "rollback --yes" rollback --yes

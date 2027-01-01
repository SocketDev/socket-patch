#!/bin/bash
# BE=pip|pure-python|uv MODE=hosted|vendored PV=<pipenv release> [SHAPE=extras|plain|union] [HOW=env|pipfile]
#   rows.sh <work> <cli> <port>
# A lock written by each of Pipenv's resolver backends (`PIPENV_RESOLVER`, or `[pipenv] resolver_backend` with
# HOW=pipfile), then a scan, what a new venv installs, Pipenv's own checks, and the undo.
# extras: urllib3[socks]==1.26.18 (patched by ../pypi/pyapi.py <port> <log> <urllib3 wheel> urllib3 1.26.18
#         urllib3/__init__.py); the extra brings PySocks.
# union:  urllib3[brotli]==1.26.18 beside selenium==4.9.0, which asks for urllib3[socks].
# plain:  urllib3==1.26.18 alone.
# No `rm -rf`: each run makes directories of its own under <work>.
set -u
W=$1; BIN=$2; PORT=$3; PV=${PV:-2027.0.6}; MODE=${MODE:-hosted}; BE=${BE:-pip}; SHAPE=${SHAPE:-extras}; HOW=${HOW:-env}
export PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 NO_COLOR=1 NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
[ "$HOW" = env ] && export PIPENV_RESOLVER=$BE
pe() { uvx -q --python 3.12 pipenv==$PV "$@"; }
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
T="[$SHAPE $BE/$HOW $MODE $PV]"
BASE=$W/b-$SHAPE-$BE-$HOW-$MODE-$PV-$$; mkdir -p "$BASE"; cd "$BASE"; git init -q .
case $SHAPE in
  extras) PK='urllib3 = {version = "==1.26.18", extras = ["socks"]}' ;;
  union)  PK='urllib3 = {version = "==1.26.18", extras = ["brotli"]}
selenium = "==4.9.0"' ;;
  plain)  PK='urllib3 = "==1.26.18"' ;;
esac
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\n%s\n\n[dev-packages]\n\n[requires]\npython_version = "3.12"\n' "$PK" > Pipfile
[ "$HOW" = pipfile ] && printf '\n[pipenv]\nresolver_backend = "%s"\n' "$BE" >> Pipfile
pe lock >lock.log 2>&1 || { echo "$T lock failed"; tail -5 lock.log; exit 1; }
cp Pipfile.lock ../$(basename "$BASE").orig.lock
pe sync >sync.log 2>&1 || { echo "$T sync failed"; tail -5 sync.log; exit 1; }
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm locked >/dev/null 2>&1
entry() { python3 -I - "$1" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]+'/Pipfile.lock'))['default']
e=d.get('urllib3')
if e is None: print('urllib3: absent'); sys.exit()
src=e.get('file') or e.get('path') or ''
print('urllib3: %s keys=%s extras=%s%s' % ('PIN(%s)' % ('file' if 'file' in e else 'path') if ('socket' in src or '/patch/' in src) else 'upstream', ','.join(sorted(e)), e.get('extras'), (' version='+e['version']) if 'version' in e else ''))
PY
}
state() { # state <dir>: what the venv holds
  u=$(tail -1 "$1"/.venv/lib/python*/site-packages/urllib3/__init__.py 2>/dev/null | cut -c1-24)
  s=$(ls "$1"/.venv/lib/python*/site-packages/socks.py >/dev/null 2>&1 && echo PySocks || echo no-PySocks)
  case "$u" in *socket-patched*) echo "patched,$s" ;; "") echo "no-urllib3,$s" ;; *) echo "upstream,$s" ;; esac
}
echo "$T locked:  $(entry .)"
out=$(sp . scan --mode $MODE --yes); sc=$?; printf '%s\n' "$out" > scan.log
echo "$T scan exit=$sc: $(grep -m1 -E 'Switched|Vendored [0-9]|Patched|rror|efus|kipp' scan.log | cut -c1-150)"
echo "$T scanned: $(entry .)"
git add -A >/dev/null 2>&1; git -c user.email=a@b.c -c user.name=a commit -qm scanned >/dev/null 2>&1
# A clone's first install.
F=$W/f-$SHAPE-$BE-$HOW-$MODE-$PV-$$; mkdir -p "$F"; cp Pipfile Pipfile.lock "$F/"; [ -d .socket ] && cp -r .socket "$F/"
(cd "$F" && pe sync >sync.log 2>&1); fs=$?
(cd "$F" && pe install --deploy >deploy.log 2>&1); dp=$?
(cd "$F" && pe verify >verify.log 2>&1); vf=$?
(cd "$F" && pe check >/dev/null 2>&1); true
vout=$(sp "$F" vex --product pkg:generic/app@1 --output "$F/vex.json"); vc=$?; printf '%s\n' "$vout" > "$F/vex.log"
st=$([ -f "$F/vex.json" ] && python3 -I -c "import json,sys; print(','.join(s['status'] for s in json.load(open(sys.argv[1]))['statements']) or 'no statement')" "$F/vex.json" || echo 'no document')
echo "$T clone:   sync exit=$fs venv=$(state "$F") | install --deploy exit=$dp | verify exit=$vf | vex exit=$vc $st"
[ $fs -ne 0 ] && grep -v '^\s*$' "$F/sync.log" | tail -4 | cut -c1-200 | sed 's/^/      sync: /'
[ $dp -ne 0 ] && grep -v '^\s*$' "$F/deploy.log" | tail -3 | cut -c1-200 | sed 's/^/      deploy: /'
[ $vf -ne 0 ] && grep -v '^\s*$' "$F/verify.log" | tail -3 | cut -c1-200 | sed 's/^/      verify: /'
# Each undo, on a copy.
undo() { # undo <label> <args...>
  label=$1; shift; U=$W/u-$SHAPE-$BE-$HOW-$MODE-$PV-$$-$label; mkdir -p "$U"; cp -r Pipfile Pipfile.lock .git "$U/"; [ -d .socket ] && cp -r .socket "$U/"
  (cd "$U" && pe sync >sync.log 2>&1)
  out=$(sp "$U" "$@"); uc=$?; printf '%s\n' "$out" > "$U/undo.log"
  same=$(cmp -s "$U/Pipfile.lock" ../$(basename "$BASE").orig.lock && echo "lock = the original" || echo "lock differs from the original")
  mv "$U/.venv" "$U/venv-used" 2>/dev/null; (cd "$U" && pe sync >sync2.log 2>&1); us=$?
  echo "$T undo $label: exit=$uc | $same | $(entry "$U") | new venv: sync exit=$us $(state "$U") | $(grep -m1 -E 'Rolled|Revert|Remov|rror|efus|kipp|Nothing' "$U/undo.log" | cut -c1-140)"
}
if [ $MODE = hosted ]; then
  undo rollback rollback
  undo remove remove pkg:pypi/urllib3@1.26.18 --yes
else
  undo revert vendor --revert
  undo rollback rollback
  undo remove remove pkg:pypi/urllib3@1.26.18 --yes
fi

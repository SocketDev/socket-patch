#!/bin/bash
# rows.sh <work-dir> <cli> <pnpm>: a `requirements.txt` beside a PEP 751
# `pylock.toml`, with and without a `Pipfile` (and no `Pipfile.lock`), through
# `scan --mode hosted` / `--mode vendored` against ../pypi/pyapi.py, then the
# tool's frozen install, vex and each undo.
#   ctl, pipfile:       a pnpm 12 Python project (python: enabled in
#                       pnpm-workspace.yaml; pnpm writes pylock.toml)
#   plainctl, plain:    requirements.txt and a `uv export` pylock.toml, no pnpm
# PORT (default 19200); MODES (default "hosted vendored"); PROJECTS (default
# all four); REMEDY=1 adds the printed remedy (`pipenv lock`, via uvx) on the
# pnpm project. Needs pnpm 12.4+, uv, git, curl, PyPI. One block per row.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PN=$3; HERE=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-19200}; MODES=${MODES:-hosted vendored}; PROJECTS=${PROJECTS:-ctl pipfile plainctl plain}
WHEEL=six-1.16.0-py2.py3-none-any.whl
cd "$W"
[ -f $WHEEL ] || curl -sSO https://files.pythonhosted.org/packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/$WHEEL
python3 "$HERE/../pypi/pyapi.py" $PORT "$W/api.log" "$W/$WHEEL" six 1.16.0 six.py > "$W/api.out" 2>&1 &
API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 1
sp() { p=$1; shift; env SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_API_URL=http://127.0.0.1:$PORT \
  SOCKET_PROXY_URL=http://127.0.0.1:$PORT SOCKET_PATCH_SERVER_URL=http://127.0.0.1:$PORT SOCKET_API_TOKEN=tok \
  SOCKET_ORG_SLUG=o SOCKET_VEX_PRODUCT=pkg:generic/demo@1 "$BIN" "$@" --cwd "$p" 2>&1 | grep -v 'SOCKET_API_TOKEN\|Got: tok'; return ${PIPESTATUS[0]}; }
six() { tail -1 "$1"/.venv/lib/python*/site-packages/six.py 2>/dev/null | grep -q socket-patched && echo patched || echo upstream; }
changed() { (cd "$1" && git status --short | sed 's/^ *//' | tr '\n' ';'); }
pnpm_project() { case $1 in ctl|pipfile) return 0;; *) return 1;; esac; }
PIPFILE='[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\n'
for fx in $PROJECTS; do
  [ -d fresh-$fx ] && continue
  (mkdir fresh-$fx && cd fresh-$fx
   printf 'six==1.16.0\n' > requirements.txt; printf '.venv\n' > .gitignore
   case $fx in pipfile|plain) printf "$PIPFILE" > Pipfile;; esac
   if pnpm_project $fx; then
     printf 'python:\n  enabled: true\n' > pnpm-workspace.yaml
     CI=1 "$PN" install --no-frozen-lockfile > ../install-$fx.log 2>&1
     echo "fresh-$fx: pnpm install exit=$? $(grep -m1 created-by pylock.toml)"
   else
     printf '[project]\nname = "demo"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n' > pyproject.toml
     uv export -q --format pylock.toml -o pylock.toml --no-emit-project; echo "fresh-$fx: uv export exit=$? $(grep -m1 created-by pylock.toml)"
     rm -f uv.lock pyproject.toml
   fi
   git init -q . && git add -A && git -c user.name=t -c user.email=t@example.invalid commit -qm base)
done
envelope() { python3 -c 'import json,sys
try:
    d=json.load(sys.stdin)
    ev=[(e.get("action"), e.get("errorCode")) for e in d.get("events",[])]
    print("status=%s events=%s warnings=%s rewrittenFiles=%s" % (d.get("status"), ev, sorted({w.get("code") for w in d.get("warnings",[]) if isinstance(w,dict)}), (d.get("redirect") or {}).get("rewrittenFiles")))
except Exception as e: print("unparsed:", e)'; }
for fx in $PROJECTS; do for mode in $MODES; do
  d=r-$fx-$mode; rm -rf $d; cp -a fresh-$fx $d
  echo "=== $fx, scan --mode $mode --yes --json"
  out=$(sp $d scan --mode $mode --yes --json); code=$?
  printf '%s\n' "$out" > $d.scan.json
  echo "exit=$code $(printf '%s' "$out" | envelope)"
  echo "changed: $(changed $d)"
  if pnpm_project $fx; then
    (cd $d && rm -rf .venv; CI=1 "$PN" install --frozen-lockfile > ../$d.frozen.log 2>&1; code=$?
     echo "pnpm install --frozen-lockfile: exit=$code six=$(six .) $(grep -m1 -A1 'lockfile is\|ERR_' ../$d.frozen.log | tr '\n' ' ' | sed "s#$W/##" | cut -c1-200)")
  fi
  out=$(sp $d vex); code=$?; echo "vex: exit=$code $(printf '%s\n' "$out" | grep -o 'patched_ref_unattributable\|"status": *"[a-z_]*"\|No patches in this project' | sort -u | tr '\n' ' ')"
  for undo in "rollback --yes" "remove pkg:pypi/six@1.16.0 --yes"; do
    u=u-$fx-$mode; rm -rf $u; cp -a $d $u
    out=$(sp $u $undo); code=$?
    echo "$undo: exit=$code left: $(changed $u) $(printf '%s\n' "$out" | grep -o 'patched_ref_unattributable' | head -1)"
  done
  if pnpm_project $fx && [ -n "$(changed $d)" ]; then
    n=n-$fx-$mode; rm -rf $n; cp -a $d $n
    (cd $n && rm -rf .venv; CI=1 "$PN" install --no-frozen-lockfile > ../$n.install.log 2>&1; code=$?
     echo "pnpm install (not frozen) after the scan: exit=$code six=$(six .) changed: $(changed .) pylock names the patch: $(grep -c "127.0.0.1:$PORT" pylock.toml)")
  fi
done; done
if [ "${REMEDY:-}" = 1 ] && [ -d r-pipfile-hosted ]; then
  m=m-pipfile-hosted; rm -rf $m; cp -a r-pipfile-hosted $m
  echo "=== pipfile, the warning's remedy after the hosted scan: pipenv lock, then the scan again"
  (cd $m && PIPENV_VENV_IN_PROJECT=0 uvx pipenv lock > ../$m.pipenv.log 2>&1; echo "pipenv lock: exit=$? $(ls Pipfile.lock 2>/dev/null)")
  out=$(sp $m scan --mode hosted --yes --json); code=$?
  echo "exit=$code $(printf '%s' "$out" | envelope)"
  echo "changed: $(changed $m)"
  (cd $m && rm -rf .venv; CI=1 "$PN" install --frozen-lockfile > ../$m.frozen.log 2>&1; echo "pnpm install --frozen-lockfile: exit=$? six=$(six .)")
  out=$(sp $m rollback --yes); code=$?; echo "rollback --yes: exit=$code left: $(changed $m)"
fi

#!/bin/bash
# rows.sh <work-dir> <cli> <clone|copy|hardlink|symlink>: a uv project on six==1.16.0 installed with
# UV_LINK_MODE=<mode> from a cache of its own, a second project B on the same cache, an agent record
# for six.py staged by ../stage.py, then `apply --offline`, what Python imports, the cache's copy of
# the file, `apply --check`, `vex`, a new environment for B from the same cache, `rollback`, and the
# same reads again. No network after the first install; no patch service.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; MODE=$3; HERE=$(cd "$(dirname "$0")" && pwd)
export UV_CACHE_DIR=$W/cache UV_LINK_MODE=$MODE SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
unset VIRTUAL_ENV
mk() { mkdir -p $W/$1 && cd $W/$1 && printf '[project]\nname = "demo%s"\nversion = "0.1.0"\nrequires-python = ">=3.12"\ndependencies = ["six==1.16.0"]\n' $1 > pyproject.toml && uv lock -q --python 3.12 && uv sync -q --python 3.12; echo "  $1: uv sync exit $?"; }
F=.venv/lib/python3.12/site-packages/six.py
state() { local f=$W/$1/$F; printf '    %-28s %s, %s, links=%s, imports: %s\n' "$1 $2" "$([ -L $f ] && echo "symlink -> ${f:+$(readlink $f | sed "s|$W|<W>|")}" || echo regular)" "$(grep -q SOCKET_PATCHED $f && echo PATCHED || echo upstream)" "$(stat -c %h $(readlink -f $f))" "$(cd $W/$1 && .venv/bin/python -c 'import six; print(getattr(six, "SOCKET_PATCHED", "upstream code"))' 2>&1 | tail -1)"; }
cachecopy() { local n=0 p=0; for c in $(find $W/cache -name six.py -type f); do n=$((n+1)); grep -q SOCKET_PATCHED $c && p=$((p+1)); done; echo "    the cache: $n copies of six.py, $p hold the patch"; }
step() { echo "  \$ socket-patch $*"; (cd $W/A && "$BIN" "$@" > $W/o.txt 2> $W/e.txt; echo "    exit $?"); python3 - $W/o.txt <<'P'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception: print('    ' + raw.strip()[-400:].replace('\n','\n    ')); sys.exit()
if 'statements' in e: print('    vex:', [(s.get('status'), s.get('justification')) for s in e['statements']]); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:300]))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('detail') or '')[:300]))
P
grep -v '^$' $W/e.txt | head -3 | cut -c1-300 | sed "s|$W|<W>|g; s/^/    stderr: /"; }
echo "== uv $(uv --version | cut -d' ' -f2), UV_LINK_MODE=$MODE"
mk A; mk B; state A "installed"; state B "installed"; cachecopy
cd $W/A && git init -q . && printf '.venv/\n' > .gitignore
python3 $HERE/../stage.py $W/A "eeeeeeee-0000-4000-8000-0000000000c1=pkg:pypi/six@1.16.0=six.py=$W/A/$F=\nSOCKET_PATCHED = \"patched code\"\n" | sed 's/^/  staged: /'
step apply --offline --json; state A "after apply"; state B "after A's apply"; cachecopy
step apply --check --json
step vex --product pkg:generic/app@1 -O -
rm -rf $W/B/.venv; (cd $W/B && uv sync -q --python 3.12 --offline; echo "  B: a new environment from the cache: exit $?"); state B "new environment"
step rollback --offline --yes --json; state A "after rollback"; cachecopy
rm -rf $W/A/.venv; (cd $W/A && uv sync -q --python 3.12 --offline; echo "  A: a new environment from the cache: exit $?"); state A "new environment"

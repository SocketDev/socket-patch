#!/bin/bash
# dialects.sh <work-dir> <cli> <version>...: `pipenv lock` of one Pipfile (six, idna, use_pylock) under each
# release (`uvx pipenv==<v>`), then, with pyapi.py on 8473 serving six 1.16.0, a hosted scan and each undo in
# a git checkout: what `git status` and `git diff` show afterwards. The CLI reads files only, so
# SOCKET_PIPENV_MAJOR stands in for the installer.
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; shift 2
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_PIPENV_MAJOR=2026
API="--api-url http://127.0.0.1:8473 --api-token tok --org o --patch-server-url http://127.0.0.1:8473"
for v in "$@"; do d=$W/dialect-$v; rm -rf $d; mkdir -p $d
  printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "==1.16.0"\nidna = "==3.7"\n\n[dev-packages]\n\n[pipenv]\nuse_pylock = true\n' > $d/Pipfile
  (cd $d && env PIPENV_VENV_IN_PROJECT=1 PIPENV_YES=1 PIPENV_NOSPIN=1 PIPENV_IGNORE_VIRTUALENVS=1 uvx --python 3.12 pipenv==$v lock > lock.log 2>&1; echo "pipenv $v: lock exit $?")
  for undo in "rollback --yes" "remove pkg:pypi/six@1.16.0 --yes"; do w=$W/restore-$v-${undo%% *}; rm -rf $w; mkdir -p $w; cp $d/Pipfile $d/Pipfile.lock $d/pylock.toml $w/
    (cd $w && git init -q . && git add -A && git -c user.email=a@b -c user.name=a commit -qm locked
     $SP scan --mode hosted --yes --json $API > ../scan.json 2>/dev/null; echo "  scan: exit $? [$(git status --porcelain | tr '\n' ' ')]"
     $SP $undo --json $API > ../undo.json 2>/dev/null; echo "  $undo: exit $?  git status: [$(git status --porcelain | tr '\n' ' ')]"
     git diff -U0 | grep '^[-+]' | grep -v '^+++\|^---' | cut -c1-150 | sed 's/^/    /'); done; done

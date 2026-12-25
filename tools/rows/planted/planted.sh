#!/bin/bash
# usage: planted.sh <label>
# core `utils/process.rs` says every tool the CLI spawns is looked up on
# ABSOLUTE PATH entries only, so a tool planted in the scanned project never
# runs. This plants an executable under 44 tool names in the project root
# and in ./bin, each of which records its name and arguments, and runs the
# commands under four PATH shapes: `.` first, an empty entry first, an empty
# entry last, a relative `bin` first. The control puts the same directory
# on PATH by its absolute name, which shows what the CLI does spawn.
# ROWS_HOME holds sp-main; PIPENV is the real pipenv (the lock is made with
# it before the planting); the patch service is ../pypi/pyapi.py on 8473.
S=${ROWS_HOME:?}; label=$1; PORT=${PORT:-8473}; PIPENV=${PIPENV:-pipenv}
w=$S/planted/$label; rm -rf $w; mkdir -p $w/proj $w/marks; cd $w/proj
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
export PIPENV_VENV_IN_PROJECT=1 PIPENV_IGNORE_VIRTUALENVS=1 PIPENV_NOSPIN=1 PIPENV_YES=1 PIPENV_CACHE_DIR=$w/pipenvcache
export PIP_CACHE_DIR=$w/pipcache NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
unset VIRTUAL_ENV
SP="$S/sp-main"; API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
TOOLS="git vlt node nodejs pipenv hatch pdm bun ruby go gem npm npx yarn pnpm python python3 python3.12 pip pip3 uv poetry composer php cargo rustc dotnet mvn gradle java bundle bundler sbt deno corepack rush sh bash env uname id which true touch"
git init -q .
printf '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nidna = "==3.7"\nsix = "==1.16.0"\n\n[requires]\npython_version = "3.12"\n' > Pipfile
$PIPENV lock > $w/lock.log 2>&1 || { echo "pipenv lock failed"; tail -3 $w/lock.log; exit 1; }
$PIPENV sync > $w/sync.log 2>&1
# Other ecosystems' manifests, so their probes have something to ask about.
printf '{"name":"demo","version":"1.0.0","dependencies":{"ms":"2.1.3"}}\n' > package.json
npm install --ignore-scripts --no-audit --no-fund > $w/npm.log 2>&1
printf 'source "https://rubygems.org"\ngem "rack", "3.1.8"\n' > Gemfile
printf 'GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.1.8)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (= 3.1.8)\n\nBUNDLED WITH\n   2.5.22\n' > Gemfile.lock
printf 'module example.com/demo\n\ngo 1.22\n' > go.mod
printf '.venv/\nnode_modules/\n' > .gitignore
git add -A > /dev/null 2>&1; git -c user.name=t -c user.email=t@example.invalid commit -qm init
mkdir -p bin
for t in $TOOLS; do for d in . bin; do
  printf '#!/bin/sh\necho "%s $*" >> "%s/marks/$PLANT_TAG"\nexit 1\n' "$t" "$w" > $d/$t; chmod +x $d/$t
done; done
REAL=$PATH
cmds=(
  "scan --mode hosted --yes"
  "scan --mode hosted --yes --json"
  "list"
  "vex --output $w/vex.json"
  "rollback --yes --dry-run"
  "rollback --yes"
  "scan --mode vendored --yes"
  "vendor --check"
  "vex --output $w/vex.json"
  "vendor --revert --yes"
  "scan --mode agent --yes --dry-run"
  "scan --dry-run --yes"
  "scan -g --dry-run --yes"
  "apply --dry-run"
  "repair --dry-run"
)
shape() { case $1 in
  dot)      echo ".:$REAL";;
  empty1)   echo ":$REAL";;
  emptyend) echo "$REAL:";;
  relbin)   echo "bin:$REAL";;
  control)  echo "$w/proj/bin:$REAL";;
esac; }
for s in dot empty1 emptyend relbin control; do
  git checkout -q -- . 2>/dev/null; rm -rf .socket   # the tracked files back to the commit; the planted files stay
  n=0; exits=""
  for c in "${cmds[@]}"; do
    n=$((n+1))
    PLANT_TAG="$s-$n" PATH="$(shape $s)" $SP $c $API > $w/$s-$n.out 2> $w/$s-$n.err; exits="$exits $?"
  done
  marks=$(ls $w/marks 2>/dev/null | grep -c "^$s-")
  echo "== PATH shape $s: exits$exits; commands that ran a planted tool: $marks of ${#cmds[@]}"
  for f in $(ls $w/marks 2>/dev/null | grep "^$s-" | sort -t- -k2 -n); do i=${f#$s-}; echo "   [${cmds[$((i-1))]}] ran: $(sort $w/marks/$f | uniq -c | sed 's/^ *//' | tr '\n' ';' | cut -c1-230)"; done
done

#!/bin/bash
# usage: rows.sh <socket-patch binary> <work dir> <npm-cli.js> <label>    env: PORT (19100), TOOLS (tools/rows)
# Vendored npm under `allow-file`: does the scan's `vendor_npm_allow_file` warning appear exactly when
# `npm ci` of the scan's commit fails (EALLOWFILE)?  Rows: the patched package a direct dependency
# (is-odd@3.0.1) or a transitive one (is-number@6.0.0 under it) x allow-file unset, all, root, none
# in the project .npmrc, plus `root` from the environment.  Each row: npm install, the scan, a fresh
# clone under `npm ci`, `vendor --check`.  ROWS="trans:root direct:none" runs those rows alone.
BIN=$1; W=$2; NPMJS=$3; LABEL=$4; PORT=${PORT:-19100}; TOOLS=${TOOLS:?}
NPM="node $NPMJS"
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 XDG_CACHE_HOME=$W/xdg XDG_CONFIG_HOME=$W/xdgc npm_config_cache=$W/npmcache npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
unset NPM_CONFIG_USERCONFIG npm_config_userconfig
G="git -c user.name=t -c user.email=t@example.invalid"
env_() { python3 -c "
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception: print('not json'); sys.exit()
codes=sorted({ev.get('errorCode') for ev in e.get('events',[]) if ev.get('errorCode')} | {w.get('code') for w in (e.get('warnings') or [])} | {w.get('code') for ev in e.get('events',[]) for w in (ev.get('warnings') or []) if isinstance(w,dict)})
print(e.get('status'), 'allow_file_warning=' + str(any('allow_file' in (c or '') for c in codes)), [c for c in codes if c])" $1; }
mkdir -p $W; 
python3 $TOOLS/hapi.py $PORT $W/hapi-direct.log is-odd@3.0.1 > $W/hapi-direct.out 2>&1 & H1=$!
python3 $TOOLS/hapi.py $((PORT+1)) $W/hapi-trans.log is-number@6.0.0 > $W/hapi-trans.out 2>&1 & H2=$!
for i in $(seq 120); do [ -s $W/hapi-direct.out ] && [ -s $W/hapi-trans.out ] && break; sleep 0.5; done; sleep 1
row() { # shape(direct|trans) setting(unset|all|root|none|env-root|env-none)
  local shape=$1 set=$2 port=$PORT; [ $shape = trans ] && port=$((PORT+1))
  local API="--api-url http://127.0.0.1:$port --api-token tok --org o --patch-server-url http://127.0.0.1:$port"
  local d=$W/$LABEL-$shape-$set; rm -rf $d $d-clone; mkdir -p $d; cd $d
  printf '{\n  "name": "demo",\n  "version": "1.0.0",\n  "private": true,\n  "dependencies": {\n    "is-odd": "3.0.1"\n  }\n}\n' > package.json
  local ENVV=""
  case $set in all|root|none) echo "allow-file=$set" > .npmrc;; env-root) ENVV="npm_config_allow_file=root";; env-none) ENVV="npm_config_allow_file=none";; esac
  env $ENVV $NPM install > $d.i0.log 2>&1; local i0=$?
  git init -q .; printf 'node_modules/\n' > .gitignore; $G add -A; $G commit -qm base
  env $ENVV $BIN scan --mode vendored --yes --json $API > $d.scan.json 2> $d.scan.err; local sc=$?
  $G add -A; $G commit -qm vendored -q
  git clone -q $d $d-clone
  ( cd $d-clone; env $ENVV $NPM ci > $d.ci.log 2>&1; echo $? > $d.ci.exit )
  local ci=$(cat $d.ci.exit) eallow=$(grep -c EALLOWFILE $d.ci.log)
  local marker="unpatched"; grep -qs "socket-patched" $d-clone/node_modules/is-odd/index.js $d-clone/node_modules/is-number/index.js && marker="patched"
  [ -d $d-clone/node_modules ] || marker="nothing installed"
  env $ENVV $BIN vendor --check --json $API > $d.check.json 2>/dev/null; local ck=$?
  printf '%-8s %-7s %-9s install %s | scan exit %s %s | npm ci exit %s EALLOWFILE:%s %s | vendor --check exit %s\n' "$LABEL" $shape $set $i0 $sc "$(env_ $d.scan.json)" $ci $eallow "$marker" $ck
}
if [ -n "$ROWS" ]; then for r in $ROWS; do row ${r%%:*} ${r##*:}; done; else for shape in direct trans; do for set in unset all root none env-root; do row $shape $set; done; done; fi
kill $H1 $H2 2>/dev/null; wait $H1 $H2 2>/dev/null; exit 0

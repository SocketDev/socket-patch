#!/bin/bash
# usage: lockopts.sh <dir holding v<version>/node_modules/vlt> <work dir>
#   env: VERS (the releases), HOWS (the ways of naming the registry), REGISTRY (https://registry.npmjs.org/)
# What each vlt release writes under the lock's "options", and the id of the dependency's node, for each way of
# naming the registry: none, cli (--registry=), env (VLT_REGISTRY), user (`vlt config set registry=… --config=user`),
# json-registry (vlt.json config.registry), json-registries-npm, json-both.
ROOT=$1; W=$(mkdir -p "$2" && cd "$2" && pwd); R=${REGISTRY:-https://registry.npmjs.org/}
for v in ${VERS:-1.0.4 1.0.8 1.5.0 1.7.0 1.8.0 1.9.0 1.10.0 1.10.1}; do VLT="node $ROOT/v$v/node_modules/vlt/vlt.js"
 for how in ${HOWS:-none cli env user json-registry json-registries-npm json-both}; do
  export XDG_CACHE_HOME=$W/xdg XDG_CONFIG_HOME=$W/xdgc-$v-$how XDG_DATA_HOME=$W/xdgd XDG_STATE_HOME=$W/xdgs
  P=$W/$v-$how; rm -rf $P $XDG_CONFIG_HOME; mkdir -p $P; cd $P; ARGS=; unset VLT_REGISTRY
  printf '{\n  "name": "demo",\n  "version": "1.0.0",\n  "private": true,\n  "dependencies": {\n    "is-odd": "3.0.1"\n  }\n}\n' > package.json
  case $how in
   cli) ARGS="--registry=$R";;
   env) export VLT_REGISTRY=$R;;
   user) timeout 60 $VLT config set registry=$R --config=user > cfg.log 2>&1;;
   json-registry) echo "{\"config\":{\"registry\":\"$R\"}}" > vlt.json;;
   json-registries-npm) echo "{\"config\":{\"registries\":{\"npm\":\"$R\"}}}" > vlt.json;;
   json-both) echo "{\"config\":{\"registry\":\"$R\",\"registries\":{\"npm\":\"$R\"}}}" > vlt.json;;
  esac
  timeout 120 $VLT install $ARGS > install.log 2>&1; rc=$?
  echo "vlt $v  $how: install exit $rc; $(python3 -c "
import json
l=json.load(open('vlt-lock.json'))
print('lockfileVersion',l.get('lockfileVersion'),'options',json.dumps(l.get('options')),'node',[k for k in l.get('nodes',{}) if 'is-odd' in k])" 2>/dev/null || echo "no lock: $(grep -m2 -i 'error\|URL:' install.log | tr '\n' ' ' | cut -c1-140)")"
 done
done

#!/bin/bash
# yarn1files.sh <cli> <hapi-port> <work-dir> [pub-port]: a package with a `files` allowlist, locked by Yarn 1,
# vendored, then packed by Yarn 1's own packer. `yarn pack` before and after `scan --mode vendored`; the same
# with the uuid directory's .gitignore moved away (the cause); `yarn publish` to pubstub.py (beside this script) on
# [pub-port] with out-dir <work-dir>/pubout (what a registry receives); a root .npmignore and .yarnignore that
# name .socket/; then an .npmignore of `*` beside that .gitignore, and `vendor --check` over it.
# Needs ../hapi.py <hapi-port> <log> left-pad@1.3.0.
SP=$1; PORT=$2; W=$3/yarn1files; PUB=$4; OUT=$3/pubout
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_PROXY=127.0.0.1,localhost
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
files() { python3 -c "
import tarfile,sys
n=sorted(m.name for m in tarfile.open(sys.argv[1]).getmembers() if m.isfile())
print('%d files, %d B:' % (len(n), __import__('os').path.getsize(sys.argv[1])), ' '.join(x.replace('package/','',1) for x in n))" "$1"; }
pack() { rm -f $W/$1.tgz; yarn pack --filename $W/$1.tgz > $W/$1.log 2>&1 || echo "yarn pack FAILED"; files $W/$1.tgz; }
rm -rf $W; mkdir -p $W/proj $W/home; cd $W/proj
echo '{"name":"@acme/lib","version":"1.0.0","main":"index.js","files":["index.js"],"dependencies":{"left-pad":"1.3.0"}}' > package.json
echo 'module.exports = require("left-pad")' > index.js
yarn install --cache-folder $W/cache > $W/i.log 2>&1 || { echo "INSTALL FAILED"; exit 1; }
echo "yarn $(yarn --version), files: [\"index.js\"]"
echo "before the scan:                yarn pack: $(pack before)"
$SP scan --mode vendored --yes --json $API > $W/s.json 2> $W/s.err; echo "scan --mode vendored: exit $?, warnings $(python3 -c "import json;print(sorted({w.get('code') for w in json.load(open('$W/s.json')).get('warnings',[])}))")"
U=$(ls -d .socket/vendor/npm/*/ | head -1); U=${U%/}
echo "after the scan:                 yarn pack: $(pack after)"
mv $U/.gitignore $W/gi.bak
echo "the uuid .gitignore moved away: yarn pack: $(pack nogi)"
mv $W/gi.bak $U/.gitignore
if [ -n "$PUB" ]; then
  printf '//127.0.0.1:%s/:_authToken=stub\n' $PUB > $W/home/.npmrc
  HOME=$W/home yarn publish --non-interactive --new-version 1.0.0 --no-git-tag-version --registry http://127.0.0.1:$PUB > $W/pub.log 2>&1; echo "yarn publish: exit $?"
  t=$(ls -t $OUT/* 2>/dev/null | head -1); [ -n "$t" ] && echo "the registry received:          $(files $t)" || { echo "nothing received"; tail -5 $W/pub.log; }
fi
printf '.socket/\n' > .npmignore
echo "a root .npmignore, .socket/:    yarn pack: $(pack rootnpm)"; rm .npmignore
printf '.socket/\n' > .yarnignore
echo "a root .yarnignore, .socket/:   yarn pack: $(pack rootyarn)"; rm .yarnignore
printf '*\n' > $U/.npmignore
echo "an .npmignore of '*' beside it: yarn pack: $(pack remedy)"
$SP vendor --check --json $API > $W/chk.json 2> $W/chk.err; echo "vendor --check with that file: exit $?"

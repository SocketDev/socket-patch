#!/bin/bash
# remote.sh <work dir> [port]: a git remote of left-pad over loopback HTTP,
# tagged v1.3.0 (the registry's files) and v1.3.1 (a fork: only the version
# differs), and the fork's tarball beside it. Any userinfo is accepted, so a
# URL can carry a made-up credential.
set -eu
W=$1; PORT=${2:-18440}; mkdir -p "$W/src" "$W/www"; cd "$W"
npm pack left-pad@1.3.0 --silent --pack-destination . >/dev/null
tar -xzf left-pad-1.3.0.tgz -C src --strip-components=1
cd src; G="git -c user.name=t -c user.email=t@example.invalid"
git init -q -b main .; $G add -A; $G commit -q -m "left-pad 1.3.0"; git tag v1.3.0
sed -i 's/"version": "1.3.0"/"version": "1.3.1"/' package.json
$G commit -q -am "fork 1.3.1"; git tag v1.3.1
npm pack --silent --pack-destination "$W/www" >/dev/null
git clone -q --bare . "$W/www/left-pad.git"; (cd "$W/www/left-pad.git" && git update-server-info)
cd "$W/www"; nohup python3 -m http.server "$PORT" --bind 127.0.0.1 > "$W/http.log" 2>&1 &
echo "serving $W/www on 127.0.0.1:$PORT (pid $!)"

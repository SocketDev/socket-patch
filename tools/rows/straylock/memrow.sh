#!/bin/sh
# usage: memrow.sh <work> <cli> <port> <npm|bun|yarn1|pnpm> <stray|control>
# The same checkout as row.sh, handed to the in-memory hosted engine as a
# file list (its stdin harness), to see which project roots it finds and
# which files it would rewrite. Needs hapi.py on <port>. Deletes nothing.
W=$1; SP=$2; PORT=$3; TOOL=$4; KIND=$5; HERE=$(cd "$(dirname "$0")" && pwd)
case $TOOL in
  npm)   LOCK=package-lock.json; alone() { npm install --package-lock-only --silent; };    inst() { npm install --silent; };;
  bun)   LOCK=bun.lock;          alone() { bun install --lockfile-only >/dev/null 2>&1; }; inst() { bun install >/dev/null 2>&1; };;
  yarn1) LOCK=yarn.lock;         alone() { yarn install --silent >/dev/null 2>&1; };       inst() { yarn install --silent >/dev/null 2>&1; };;
  pnpm)  LOCK=pnpm-lock.yaml;    alone() { pnpm install --lockfile-only --silent; };       inst() { pnpm install --silent; };;
esac
mkdir -p "$W"; D=$(mktemp -d "$W/mem-$TOOL-$KIND.XXXXXX")
mkdir -p "$D/alone" "$D/repo/packages/a"
echo '{"name":"a","version":"1.0.0","dependencies":{"ms":"2.1.3"}}' > "$D/alone/package.json"
(cd "$D/alone" && alone)
cd "$D/repo" || exit 1
echo '{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"],"dependencies":{"left-pad":"1.3.0"}}' > package.json
[ "$TOOL" = pnpm ] && printf 'packages:\n  - packages/*\n' > pnpm-workspace.yaml
cp "$D/alone/package.json" packages/a/package.json
inst
[ "$KIND" = stray ] && cp "$D/alone/$LOCK" "packages/a/$LOCK"
printf 'node_modules/\n' > .gitignore
git init -q; git add -A; git -c user.email=a@b -c user.name=a commit -qm base
python3 "$HERE/bundle.py" "$D/repo" > "$D/bundle.json"
SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 "$SP" hosted-bundle --api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT < "$D/bundle.json" > "$D/result.json" 2> "$D/result.err"
echo "== $TOOL $KIND, the in-memory engine: exit=$?  ($D)"
python3 "$HERE/memshow.py" "$D/result.json"

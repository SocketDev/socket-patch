#!/bin/sh
# usage: row.sh <work> <cli> <port> <npm|bun|yarn1|pnpm> <hosted|vendored|agent> <stray|control>
# A workspace whose member keeps a lock of its own that the tool never
# reads (the member was locked alone before it joined the workspace), in
# a git checkout. A bare scan from the workspace ROOT, then the tool's
# frozen install, a second scan, the printed remedy, and the scan again
# with the stray lock moved away. #3069 ran this shape for vlt alone.
# Needs hapi.py on <port> serving left-pad@1.3.0 and ms@2.1.3, and CI=1.
# Each run takes a new directory under <work>; nothing is deleted.
W=$1; SP=$2; PORT=$3; TOOL=$4; MODE=$5; KIND=$6
case $TOOL in
  npm)   LOCK=package-lock.json; alone() { npm install --package-lock-only --silent; };       inst() { npm install --silent; };          frozen() { npm ci --silent; };;
  bun)   LOCK=bun.lock;          alone() { bun install --lockfile-only >/dev/null 2>&1; };    inst() { bun install >/dev/null 2>&1; };   frozen() { bun install --frozen-lockfile; };;
  yarn1) LOCK=yarn.lock;         alone() { yarn install --silent >/dev/null 2>&1; };          inst() { yarn install --silent >/dev/null 2>&1; }; frozen() { yarn install --frozen-lockfile --silent; };;
  pnpm)  LOCK=pnpm-lock.yaml;    alone() { pnpm install --lockfile-only --silent; };          inst() { pnpm install --silent; };         frozen() { pnpm install --frozen-lockfile --silent; };;
esac
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
sp() { SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 "$SP" "$@" $API; }
mkdir -p "$W"; D=$(mktemp -d "$W/$TOOL-$MODE-$KIND.XXXXXX"); echo "== $TOOL $MODE $KIND: $D"
mkdir -p "$D/alone" "$D/repo/packages/a"
echo '{"name":"a","version":"1.0.0","dependencies":{"ms":"2.1.3"}}' > "$D/alone/package.json"
(cd "$D/alone" && alone) || echo "  (the member's own lock: the tool failed)"
cd "$D/repo" || exit 1
echo '{"name":"root","version":"1.0.0","private":true,"workspaces":["packages/*"],"dependencies":{"left-pad":"1.3.0"}}' > package.json
[ "$TOOL" = pnpm ] && printf 'packages:\n  - packages/*\n' > pnpm-workspace.yaml
cp "$D/alone/package.json" packages/a/package.json
inst || echo "  (the workspace install failed)"
[ "$KIND" = stray ] && cp "$D/alone/$LOCK" "packages/a/$LOCK"
printf 'node_modules/\n' > .gitignore
git init -q; git add -A; git -c user.email=a@b -c user.name=a commit -qm base
marks() { for f in node_modules/left-pad/index.js node_modules/ms/index.js packages/a/node_modules/ms/index.js; do [ -f "$f" ] && printf '%s=%s ' "$(echo $f | sed 's,.*node_modules/,,; s,/index.js,,')" "$(head -1 "$f" | grep -q socket-patched && echo patched || echo upstream)"; done; }
changed() { git status --porcelain | sed 's/^...//' | tr '\n' ' '; }
scan() { out=$(sp scan --mode "$MODE" --yes 2>&1); rc=$?; echo "  $1: exit=$rc"; printf '%s\n' "$out" | grep -E '^(== |Error|Patched|\[error\]|.*(not_scanned|lockfile_elsewhere|lockfile_missing|unread_lock)|Applied|.*[Ss]kipped)' | cut -c1-420 | sed 's/^/      /'; }
scan "bare scan --mode $MODE --yes from the root"
echo "  changed: [$(changed)]"
out=$(sp scan --mode "$MODE" --yes --json 2>/dev/null); rc=$?
printf '%s' "$out" | python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception as e: print("  --json: not one document:", e); sys.exit()
w=[x.get("code") for x in d.get("warnings",[])]
print("  the same with --json: exit=%s status=%s summary=%s warnings=%s error=%s" % (sys.argv[1], d.get("status"), {k:v for k,v in (d.get("summary") or {}).items() if v}, w, (d.get("error") or {}).get("code")))
for x in d.get("warnings",[]):
    if x.get("code")=="projects_not_scanned": print("      "+x.get("message","")[:300])' "$rc"
if [ "$MODE" = agent ]; then :; else
  ( frozen >/dev/null 2>&1; echo "  the tool's frozen install at the root: exit=$?; $(marks)" )
fi
out=$(sp vex --product pkg:generic/app 2>&1); rc=$?; echo "  vex at the root: exit=$rc, $(printf '%s' "$out" | grep -c '"not_affected"') not_affected line(s)"
scan "a second bare scan"
if [ "$KIND" = stray ]; then
  out=$(sp scan --mode "$MODE" --yes --cwd packages/a 2>&1); rc=$?; echo "  scan --cwd packages/a (what --json names): exit=$rc"; printf '%s\n' "$out" | grep -E '^(Error|\[error\])' | cut -c1-420 | sed 's/^/      /'
  mkdir -p "$D/moved"; mv "packages/a/$LOCK" "$D/moved/$LOCK"
  scan "the bare scan with the member's lock moved away"
fi

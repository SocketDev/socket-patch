#!/bin/sh
# usage: y1member.sh <work> <cli> [rootlock|norootlock] [app|packages/a]
# A Yarn 1 workspace whose member holds a classic yarn.lock of its own (a
# package that was locked alone and then moved into the monorepo). Prints
# what each mode does from the member, what Yarn then installs, and the
# controls from the workspace root. Needs hapi.py on :18431 serving
# left-pad@1.3.0.
W=$1; SP=$2; ROOTLOCK=${3:-rootlock}; M=${4:-app}
S=$(cd "$(dirname "$0")" && pwd)
sp() { SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 "$SP" "$@" --api-url http://127.0.0.1:18431 --api-token tok --org o --patch-server-url http://127.0.0.1:18431 2>&1; }
spj() { SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 "$SP" "$@" --api-url http://127.0.0.1:18431 --api-token tok --org o --patch-server-url http://127.0.0.1:18431 2>/dev/null; }
rm -rf "$W"; mkdir -p "$W/repo/$M"; cd "$W/repo" || exit 1
git init -q; printf 'node_modules/\n' > .gitignore
echo '{"name":"app","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}' > "$M/package.json"
(cd "$M" && yarn install --silent >/dev/null 2>&1; rm -rf node_modules)
case $M in app) echo '{"name":"root","private":true,"workspaces":["app"]}' > package.json;; *) echo '{"name":"root","private":true,"workspaces":["packages/*"]}' > package.json;; esac
yarn install --silent >/dev/null 2>&1
[ "$ROOTLOCK" = norootlock ] && rm -f yarn.lock
git add -A; git -c user.email=a@b -c user.name=a commit -qm init
fresh() { rm -rf "$W/$1"; cp -a "$W/repo" "$W/$1"; cd "$W/$1"; }
patched() { if head -1 node_modules/left-pad/index.js | grep -q socket-patched; then echo patched; else echo "the registry's file"; fi; }
changed() { git status --porcelain | sed 's/^...//' | tr '\n' ' '; }
for mode in hosted vendored; do
  fresh "$mode-member"
  out=$(spj scan --mode $mode --yes --json --cwd "$M"); rc=$?
  echo "scan --mode $mode, from the member: exit=$rc $(printf '%s' "$out" | python3 -c 'import json,sys
d=json.load(sys.stdin); e=d.get("error") or {}
print("status=%s applied=%s %s" % (d.get("status"), d.get("summary",{}).get("applied"), e.get("code","")))') changed=[$(changed)]"
done
cd "$W/vendored-member"
sp scan --mode vendored --yes --cwd "$M" >/dev/null; echo "  a second vendored scan: exit=$?"
rm -rf node_modules "$M/node_modules"
(cd "$M" && yarn install --frozen-lockfile >/dev/null 2>&1; echo "  yarn install --frozen-lockfile in the member: exit=$? left-pad is $(cd "$W/vendored-member" && patched)")
rm -rf node_modules "$M/node_modules"
(yarn install --frozen-lockfile >/dev/null 2>&1; echo "  yarn install --frozen-lockfile at the root: exit=$? left-pad is $(patched)")
out=$(sp vex --product pkg:generic/app --cwd "$M"); rc=$?; echo "  vex, from the member: exit=$rc $(printf '%s' "$out" | grep -c 'not attested') 'not attested' warnings; $(printf '%s' "$out" | grep '^Error' | head -1)"
out=$(sp vendor --check --cwd "$M"); rc=$?; echo "  vendor --check, from the member: exit=$rc $(printf '%s' "$out" | tail -1 | cut -c1-160)"
out=$(sp vendor --revert --yes --cwd "$M"); rc=$?; echo "  vendor --revert, from the member: exit=$rc changed=[$(changed)]"
fresh vendored-root
out=$(spj scan --mode vendored --yes --json --cwd .); rc=$?
echo "control, scan --mode vendored at the root: exit=$rc changed=[$(changed)]"
rm -rf node_modules "$M/node_modules"
(yarn install --frozen-lockfile >/dev/null 2>&1; echo "  yarn install --frozen-lockfile at the root: exit=$? left-pad is $(patched)")
out=$(sp vex --product pkg:generic/app --cwd .); rc=$?; echo "  vex at the root: exit=$rc $(printf '%s' "$out" | grep -c '"status": *"not_affected"') not_affected statement(s)"

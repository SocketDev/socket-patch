#!/bin/bash
# usage: symrows3.sh <new work dir> <cli> <port> <yarn.js (berry)> <vlt.js> [part...]
# #3161's "Not run" lines: the vendored undo over a project file that became a link, for the tools and the
# commands the issue's body did not run. `HAPI_BERRY=<yarn.js> ../hapi.py <port> <log> has-flag@4.0.0` running.
# Parts (default: all, in this order; `controls` always runs first):
#   keep     each tool's own install through a linked lock: does the tool leave the link?
#   undo     Yarn berry and vlt (three undos and the dry run); pnpm with package.json or
#            pnpm-workspace.yaml the link (three undos); npm with the link's target outside the checkout
#   prune    npm: the dependency left the linked lock, then `scan --prune`; an entry vendored by `vendor`
#            from a manifest entry, the patch dropped from the manifest by hand, then `vendor` (its
#            reconcile), `scan --prune` and its dry run, each beside a control with a regular lock
#   repair   `repair` with the lock a link: the artifact intact, deleted, corrupted, its directory deleted
#   copy     no link: a regular copy of the vendored lock in locks/, then `vendor --revert`
# The undo rows go through symrevert.sh beside this script. Each row captures $? on the line of its command.
set -u
[ -e "$1" ] && { echo "refusing: $1 exists"; exit 2; }
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; PORT=$3; YB="node $4"; VLT="node $5"; shift 5
PARTS=${*:-keep undo prune repair copy}; HERE=$(cd "$(dirname "$0")" && pwd)
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 CI=1
export XDG_CACHE_HOME=$W/xdg XDG_CONFIG_HOME=$W/xdgc XDG_DATA_HOME=$W/xdgd XDG_STATE_HOME=$W/xdgs
export API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
G="git -c user.name=t -c user.email=t@example.invalid"
PKG='{"name":"app","version":"1.0.0","private":true,"dependencies":{"has-flag":"4.0.0"}}\n'
cat > "$W/env.py" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('   no JSON:', x); sys.exit()
err=e.get('error')
print('   status', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, ('top-level error %s: %s' % (err.get('code'), (err.get('message') or '')[:200]) if isinstance(err,dict) else err) if err else '')
for o in e.get('events') or []:
    print('   event', o.get('action'), 'errorCode=%s'%o.get('errorCode'), '|', (o.get('error') or o.get('reason') or '')[:170])
PY
ev() { python3 "$W/env.py" "$1"; }
link() { mkdir -p locks; mv "$1" "locks/$1"; ln -s "locks/$1" "$1"; }   # in the current directory
islink() { [ -L "$1" ] && echo "still a link" || echo "REPLACED by a $(stat -c %F "$1" 2>/dev/null || echo nothing)"; }

# controls: installed by the tool, vendored by the scan, committed twice (base, vendored)
mk() { mkdir -p "$W/$1"; printf "$PKG" > "$W/$1/package.json"; }
mk npm;   ( cd "$W/npm";   npm install --silent >/dev/null 2>&1 )
mk pnpm;  ( cd "$W/pnpm";  pnpm install --silent >/dev/null 2>&1 )
mk berry; ( cd "$W/berry"; printf 'nodeLinker: node-modules\nenableGlobalCache: false\nunsafeHttpWhitelist: ["127.0.0.1"]\n' > .yarnrc.yml; $YB install --no-immutable >/dev/null 2>&1 )
mk vlt;   ( cd "$W/vlt";   echo '{"config":{"registry":"https://registry.npmjs.org/"}}' > vlt.json; $VLT install >/dev/null 2>&1 )
for p in npm pnpm berry vlt; do ( cd "$W/$p"; printf 'node_modules\n.yarn\n' > .gitignore; git init -q .; $G add -A; $G commit -qm base
  "$BIN" scan --mode vendored --yes --json $API > "$W/$p.scan.json" 2> "$W/$p.scan.err"; rc=$?; echo "control $p: scan --mode vendored exit $rc; changed: $(git status --short | tr '\n' ' ')"; $G add -A; $G commit -qm vendored ); done

for part in $PARTS; do case $part in
keep)
  keep() { local p=$1 lock=$2; shift 2; local d=$W/keep-$p; git clone -q "$W/$p" "$d"; ( cd "$d"; git checkout -q HEAD~1; link "$lock"; "$@" > "$d.log" 2>&1; rc=$?
    echo "keep $p: $(echo "$*" | sed 's|.*/||') exit $rc; $lock $(islink "$lock"); its target names is-odd: $(grep -c is-odd "locks/$lock")" ); }
  keep npm package-lock.json npm install is-odd@3.0.1 --silent
  keep pnpm pnpm-lock.yaml pnpm add is-odd@3.0.1 --silent
  keep berry yarn.lock $YB add is-odd@3.0.1
  keep vlt vlt-lock.json $VLT install is-odd@3.0.1
  for t in "yarn1 yarn.lock yarn" "bun bun.lock bun"; do set -- $t; d=$W/keep-$1; mkdir -p "$d"; ( cd "$d"; printf "$PKG" > package.json; $3 install >/dev/null 2>&1; link "$2"; $3 add is-odd@3.0.1 > "$d.log" 2>&1; rc=$?
    echo "keep $1: $3 add exit $rc; $2 $(islink "$2"); its target names is-odd: $(grep -c is-odd "locks/$2")" ); done;;
undo)
  for p in "berry yarn.lock" "vlt vlt-lock.json" "pnpm package.json" "pnpm pnpm-workspace.yaml"; do set -- $p
    TAG=-$2 bash "$HERE/symrevert.sh" "$W/$1" "$BIN" "$2" vendor --revert
    TAG=-$2 bash "$HERE/symrevert.sh" "$W/$1" "$BIN" "$2" rollback
    TAG=-$2 bash "$HERE/symrevert.sh" "$W/$1" "$BIN" "$2" remove pkg:npm/has-flag@4.0.0 --yes
    case $1 in berry|vlt) TAG=-$2 bash "$HERE/symrevert.sh" "$W/$1" "$BIN" "$2" vendor --revert --dry-run;; esac
  done 2>&1 | sed 's/ D \.socket[^ ]*//g'
  d=$W/npm-outside; cp -a "$W/npm" "$d"; mkdir "$d-shared"; ( cd "$d"; mv package-lock.json "$d-shared/"; ln -s ../npm-outside-shared/package-lock.json package-lock.json; $G add -A; $G commit -qm linked
    "$BIN" vendor --revert --yes --json $API > "$d.json" 2> "$d.err"; rc=$?; echo "npm, package-lock.json -> a file outside the checkout, vendor --revert: exit $rc"; ev "$d.json"
    echo "   package-lock.json $(islink package-lock.json); the target's vendored references: $(grep -c socket/vendor "$d-shared/package-lock.json"); tarballs left: $(find .socket/vendor -name '*.tgz' 2>/dev/null | wc -l)" );;
prune)
  d=$W/npm-pruneb; cp -a "$W/npm" "$d"; ( cd "$d"; link package-lock.json; $G add -A; $G commit -qm linked; npm uninstall has-flag --silent >/dev/null 2>&1; $G add -A; $G commit -qm uninstalled
    "$BIN" scan --mode vendored --prune --yes --json $API > "$d.json" 2> "$d.err"; rc=$?; echo "npm, the dependency left the linked lock, scan --mode vendored --prune: exit $rc"; ev "$d.json"
    echo "   package-lock.json $(islink package-lock.json); changed: $(git status --short | sed 's/ D \.socket\/vendor\/npm[^ ]*//' | tr '\n' ' '); .socket/vendor: $(ls .socket/vendor 2>/dev/null | tr '\n' ' ')" )
  # an entry `vendor` made from a manifest entry (the agent `get` fails at its blobs against hapi.py and keeps the manifest)
  d=$W/npm-agent; git clone -q "$W/npm" "$d"; ( cd "$d"; git checkout -q HEAD~1; npm ci --silent >/dev/null 2>&1
    "$BIN" get pkg:npm/has-flag@4.0.0 --mode agent --yes --json $API > "$d.get.json" 2>/dev/null; echo "npm-agent: get --mode agent exit $?"
    "$BIN" vendor --yes --json $API > "$d.vendor.json" 2>/dev/null; echo "npm-agent: vendor exit $?; detached: $(python3 -c "import json;print([v.get('detached') for v in json.load(open('.socket/vendor/state.json'))['entries'].values()])")"
    rm -rf node_modules; printf 'node_modules\n' > .gitignore; $G add -A; $G commit -qm vendored-from-manifest )
  dropped() { local tag=$1 linked=$2; shift 2; local d=$W/npm-agent-$tag; cp -a "$W/npm-agent" "$d"; ( cd "$d"; [ "$linked" = 1 ] && link package-lock.json
    python3 -c "import json;d=json.load(open('.socket/manifest.json'));d['patches']={};json.dump(d,open('.socket/manifest.json','w'),indent=2)"
    $G add -A; $G commit -qm dropped; "$BIN" "$@" --json $API > "$d.json" 2> "$d.err"; rc=$?; echo "npm, the patch dropped from the manifest, lock $([ "$linked" = 1 ] && echo a link || echo regular '(control)'): $*: exit $rc"; ev "$d.json"
    t=package-lock.json; [ "$linked" = 1 ] && t=locks/package-lock.json
    echo "   package-lock.json $([ "$linked" = 1 ] && islink package-lock.json || echo regular); vendored references in $t: $(grep -c socket/vendor "$t"); tarballs left: $(find .socket/vendor -name '*.tgz' 2>/dev/null | wc -l)" ); }
  dropped reconcile 1 vendor --yes; dropped prune 1 scan --mode vendored --prune --yes; dropped prunedry 1 scan --mode vendored --prune --yes --dry-run
  dropped reconcile-ctl 0 vendor --yes; dropped prune-ctl 0 scan --mode vendored --prune --yes;;
repair)
  rrow() { local p=$1 lock=$2 how=$3; local d=$W/$p-repair-$how; cp -a "$W/$p" "$d"; ( cd "$d"; link "$lock"; $G add -A; $G commit -qm linked
    art=$(find .socket/vendor/npm -name '*.tgz' | head -1)
    case $how in missing) rm -f "$art";; corrupt) printf 'x' >> "$art";; gone) rm -rf .socket/vendor/npm;; esac
    before=$(sha256sum "locks/$lock" | cut -c1-16)
    "$BIN" repair --json $API > "$d.json" 2> "$d.err"; rc=$?; echo "$p, $lock a link, the artifact $how: repair exit $rc"; ev "$d.json"
    [ "$before" = "$(sha256sum "locks/$lock" | cut -c1-16)" ] && t="target as it was" || t="target changed"
    echo "   $lock $(islink "$lock"); $t; changed: $(git status --short | tr '\n' ' ')" ); }
  for how in intact missing corrupt gone; do rrow npm package-lock.json $how; done; rrow pnpm pnpm-lock.yaml missing; rrow berry yarn.lock missing;;
copy)
  for p in "npm package-lock.json" "pnpm pnpm-lock.yaml" "berry yarn.lock"; do set -- $p; d=$W/$1-copy; cp -a "$W/$1" "$d"; ( cd "$d"; mkdir locks; cp "$2" "locks/$2"; $G add -A; $G commit -qm copy
    "$BIN" vendor --revert --yes --json $API > "$d.json" 2> "$d.err"; rc=$?; echo "$1, a regular copy of $2 in locks/, vendor --revert: exit $rc"; ev "$d.json"
    echo "   vendored references: $2 $(grep -c socket/vendor "$2"), locks/$2 $(grep -c socket/vendor "locks/$2"); tarballs left: $(find .socket/vendor -name '*.tgz' 2>/dev/null | wc -l); ledger: $([ -f .socket/vendor/state.json ] && echo kept || echo gone)" ); done;;
*) echo "unknown part: $part";;
esac; done

#!/bin/bash
# vrows.sh <project-with-a-formatted-vendored-Gemfile> <service-url> <purl>
# The project is a git checkout whose first commit is the pre-scan state
# and whose head is the vendored state after a formatter. Each row runs in
# a fresh copy: a rescan, the check, vex, and the three undos; after an
# undo, the Gemfile and lock against the first commit, `ruby -c`, and a
# plain `bundle install`.
: "${SP_BIN:?}"
proj=$1; url=$2; purl=$3
svc="--api-url $url --org nokogiri-e2e --api-token fake --patch-server-url $url"
export SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_TELEMETRY_DISABLED=1
first=$(git -C "$proj" rev-list --max-parents=0 HEAD)
row() { # label, command...
  label=$1; shift
  d=$proj.row-$label; rm -rf "$d"; cp -a "$proj" "$d"
  out=$(cd "$d" && "$SP_BIN" "$@" 2>&1); code=$?
  echo "== $(basename $proj) / $label: exit $code"
  echo "$out" | grep -v '^$' | tail -${TAILN:-6} | cut -c1-900 | sed 's/^/     /'
  case $label in revert|rollback|remove)
    for f in Gemfile Gemfile.lock; do
      if git -C "$d" diff --quiet "$first" -- $f; then echo "     $f: as before the scan"; else echo "     $f: DIFFERS from the pre-scan file"; git -C "$d" diff "$first" -- $f | tail -n +5 | sed 's/^/        /'; fi
    done
    echo "     ruby -c: $(ruby -c "$d/Gemfile" 2>&1 | head -1)"
    echo "     bundle install: $(cd "$d" && bundle install 2>&1 | tail -1)"
    echo "     left under .socket: $(cd "$d" && find .socket -type f 2>/dev/null | wc -l) files";;
  esac
}
row rescan scan --mode vendored --yes $svc
row check vendor --check
row vex vex --offline
row revert vendor --revert --yes
row rollback rollback --yes $svc
row remove remove "$purl" --yes $svc

#!/bin/bash
# row.sh <mono> <label> <subdir> <command...>: one socket-patch command in a
# fresh copy of the monorepo, from <subdir>. GEM=<name-version> and
# MARK=<the patch's marker text> name the gem (default rack-3.2.9,
# "socket-patched 1").
: "${SP:?the socket-patch binary}"
mono=$1; label=$2; sub=$3; shift 3
gem=${GEM:-rack-3.2.9}; name=${gem%-*}; mark=${MARK:-socket-patched 1}
d=$mono.row-$label; rm -rf "$d"; cp -a "$mono" "$d"
out=$(cd "$d/$sub" && "$SP" "$@" 2>&1); code=$?
echo "== $label ($sub): socket-patch $(echo "$@" | sed "s|$SVC|<svc>|") -> exit $code"
echo "$out" | grep -v '^$' | grep -v 'does not look like a Socket API token\|Got: fake' | tail -"${TAILN:-12}" | cut -c1-"${CUT:-700}" | sed 's/^/     /'
(cd "$d" && git status --short | sed 's/^/     changed: /')
for p in . services/api; do
  f=$(ls "$d/$p"/vendor/bundle/ruby/*/gems/"$gem"/lib/"$name".rb 2>/dev/null | head -1)
  echo "     installed $name in $p: $(tail -c 20 "$f" 2>/dev/null | tr '\n' '|')"
done
if [ -n "$POST" ]; then
  for p in . services/api; do
    o=$(cd "$d/$p" && BUNDLE_FROZEN=true bundle install 2>&1); c=$?
    echo "     frozen install in $p: exit $c: $(echo "$o" | grep -v '^$' | tail -2 | tr '\n' ' ' | cut -c1-330)"
    echo "     $name loaded in $p: $(cd "$d/$p" && NAME=$name MARK=$mark bundle exec ruby -e 'require ENV["NAME"]; f=$LOADED_FEATURES.grep(/\/#{ENV["NAME"]}\.rb$/).first; puts File.read(f).end_with?(ENV["MARK"] + "\n") ? "patched" : "upstream"' 2>&1 | tail -1 | cut -c1-200)"
  done
  files="Gemfile Gemfile.lock services/api/Gemfile services/api/Gemfile.lock"
  (cd "$d" && git diff --stat HEAD -- $files | sed 's/^/     vs wired: /')
  (cd "$d" && git diff --stat HEAD~2 -- $files | sed 's/^/     vs pre-scan: /')
fi

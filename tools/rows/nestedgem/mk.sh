#!/bin/bash
# mk.sh <dir> [loads-line]: a monorepo in a git checkout. The root pair is
# $BASE's; services/api/Gemfile is the one line (default: a literal
# eval_gemfile of the root Gemfile) and has a lock of its own. Both are
# installed into a vendor/bundle of their own.
: "${BASE:?the directory with the base Gemfile and Gemfile.lock}"
dir=$1; loads=${2:-eval_gemfile \"../../Gemfile\"}
rm -rf "$dir"; mkdir -p "$dir/services/api"
cp "$BASE/Gemfile" "$BASE/Gemfile.lock" "$dir/"
printf '%s\n' "$loads" > "$dir/services/api/Gemfile"
cp "$BASE/Gemfile.lock" "$dir/services/api/Gemfile.lock"
# Anchored: the root's gem home is ignored, the nested one is tracked, so
# `git status` shows a replaced copy there.
printf 'vendor/bundle/\n.bundle/\n' > "$dir/.gitignore"
for p in "$dir" "$dir/services/api"; do
  (cd "$p" && bundle config set --local path vendor/bundle >/dev/null && bundle install 2>&1 | tail -1 | sed "s|^|   install $(basename "$p"): |")
done
(cd "$dir" && git init -q && git add -A && git -c user.name=rows -c user.email=rows@example.invalid commit -q -m start)

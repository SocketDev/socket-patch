#!/bin/bash
# mkshared.sh <dir>: the nested monorepo (direct load), both projects installing into ONE gem home
# (<dir>.home, through BUNDLE_PATH in each .bundle/config), as a machine with no per-project path has.
dir=$1
rm -rf "$dir" "$dir.home"; mkdir -p "$dir/services/api"
cp "$BASE/Gemfile" "$BASE/Gemfile.lock" "$dir/"
printf 'eval_gemfile "../../Gemfile"\n' > "$dir/services/api/Gemfile"
cp "$BASE/Gemfile.lock" "$dir/services/api/Gemfile.lock"
printf '.bundle/\n' > "$dir/.gitignore"
for p in "$dir" "$dir/services/api"; do
  (cd "$p" && bundle config set --local path "$dir.home" >/dev/null && bundle install 2>&1 | tail -1 | sed "s|^|   install $(basename "$p"): |")
done
(cd "$dir" && git init -q && git add -A && git -c user.name=rows -c user.email=rows@example.invalid commit -q -m start)

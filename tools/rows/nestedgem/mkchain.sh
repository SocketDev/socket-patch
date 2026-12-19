#!/bin/bash
# mkchain.sh <dir>: services/api/Gemfile loads services/Gemfile.shared, which loads the root Gemfile.
dir=$1
rm -rf "$dir"; mkdir -p "$dir/services/api"
cp "$BASE/Gemfile" "$BASE/Gemfile.lock" "$dir/"
printf 'eval_gemfile "../Gemfile.shared"\n' > "$dir/services/api/Gemfile"
printf 'eval_gemfile "../Gemfile"\n' > "$dir/services/Gemfile.shared"
cp "$BASE/Gemfile.lock" "$dir/services/api/Gemfile.lock"
printf 'vendor/bundle/\n.bundle/\n' > "$dir/.gitignore"
for p in "$dir" "$dir/services/api"; do
  (cd "$p" && bundle config set --local path vendor/bundle >/dev/null && bundle install 2>&1 | tail -1 | sed "s|^|   install $(basename "$p"): |")
done
(cd "$dir" && git init -q && git add -A && git -c user.name=rows -c user.email=rows@example.invalid commit -q -m start)

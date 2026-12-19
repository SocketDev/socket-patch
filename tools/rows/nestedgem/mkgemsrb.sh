#!/bin/bash
# mkgemsrb.sh <dir>: the nested monorepo with gems.rb / gems.locked in both projects.
dir=$1
rm -rf "$dir"; mkdir -p "$dir/services/api"
cp "$BASE/Gemfile" "$dir/gems.rb"; cp "$BASE/Gemfile.lock" "$dir/gems.locked"
printf 'eval_gemfile "../../gems.rb"\n' > "$dir/services/api/gems.rb"
cp "$BASE/Gemfile.lock" "$dir/services/api/gems.locked"
printf 'vendor/bundle/\n.bundle/\n' > "$dir/.gitignore"
for p in "$dir" "$dir/services/api"; do
  (cd "$p" && bundle config set --local path vendor/bundle >/dev/null && bundle install 2>&1 | tail -1 | sed "s|^|   install $(basename "$p"): |")
done
(cd "$dir" && git init -q && git add -A && git -c user.name=rows -c user.email=rows@example.invalid commit -q -m start)

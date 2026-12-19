#!/bin/bash
# mkmatrix.sh <dir> chain|direct: a root project with a second manifest gemfiles/rails_next.gemfile
# and its lock. direct: it loads ../Gemfile. chain: it loads gemfiles/common.gemfile, which loads ../Gemfile.
dir=$1; kind=$2
rm -rf "$dir"; mkdir -p "$dir/gemfiles"
cp "$BASE/Gemfile" "$BASE/Gemfile.lock" "$dir/"
if [ "$kind" = chain ]; then
  printf 'eval_gemfile "common.gemfile"\n' > "$dir/gemfiles/rails_next.gemfile"
  printf 'eval_gemfile "../Gemfile"\n' > "$dir/gemfiles/common.gemfile"
else
  printf 'eval_gemfile "../Gemfile"\n' > "$dir/gemfiles/rails_next.gemfile"
fi
cp "$BASE/Gemfile.lock" "$dir/gemfiles/rails_next.gemfile.lock"
printf 'vendor/bundle/\n.bundle/\n' > "$dir/.gitignore"
(cd "$dir" && bundle config set --local path vendor/bundle >/dev/null && bundle install 2>&1 | tail -1 | sed 's/^/   install: /' && BUNDLE_GEMFILE=gemfiles/rails_next.gemfile BUNDLE_FROZEN=true bundle install 2>&1 | tail -1 | sed 's/^/   frozen install (rails_next), before: /')
(cd "$dir" && git init -q && git add -A && git -c user.name=rows -c user.email=rows@example.invalid commit -q -m start)

#!/bin/bash
# gembuild.sh <work-dir> <cli> <url> <hosted|vendored> <old|new>: what `gem build` ships after a pin.
# The gem `mono` (Gemfile: `gemspec`; add_dependency "rack", "3.2.9"; a committed Gemfile.lock) with
# the `files` list of a `bundle gem` template: `old` (Bundler 1.x to 2.1: git ls-files minus
# test|spec|features) or `new` (Bundler 2.2+: also minus bin/, Gemfile*, .gitignore, .github/).
# Needs `ruby ../wrapgem/svc.rb <repo>/tests/nokogiri/patch_service.rb rack 3.2.9 <uuid> <dir> 'socket-patched 1'`
# at <url>, and BUNDLE_USER_HOME / GEM_HOME in a work directory.
W=$1; SP=$2; URL=$3; MODE=$4; TPL=$5
export SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_TELEMETRY_DISABLED=1; unset BUNDLE_APP_CONFIG
SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"
d=$W/build-$MODE-$TPL; rm -rf $d; mkdir -p $d/lib
case $TPL in
  old) FILES='`git ls-files -z`.split("\x0").reject { |f| f.match(%r{^(test|spec|features)/}) }' ;;
  new) FILES='IO.popen(%w[git ls-files -z], chdir: __dir__, err: IO::NULL) { |ls| ls.readlines("\x0", chomp: true).reject { |f| (f == "mono.gemspec") || f.start_with?(*%w[bin/ Gemfile .gitignore test/ spec/ features/ .git .github appveyor]) } }' ;;
esac
cat > $d/mono.gemspec <<G
Gem::Specification.new do |s|
  s.name = "mono"
  s.version = "0.1.0"
  s.summary = "mono"
  s.authors = ["rows"]
  s.files = $FILES
  s.add_dependency "rack", "3.2.9"
end
G
printf 'require "rack"\nmodule Mono; end\n' > $d/lib/mono.rb; printf 'source "https://rubygems.org"\n\ngemspec\n' > $d/Gemfile
printf 'vendor/bundle/\n.bundle/\n*.gem\n' > $d/.gitignore
(cd $d && bundle config set --local path vendor/bundle > /dev/null && bundle install 2>&1 | tail -1 | sed "s|^|   install: |")
(cd $d && git init -q && git add -A && git -c user.name=rows -c user.email=rows@example.invalid commit -q -m start)
build() { (cd $d && rm -f *.gem && o=$(gem build mono.gemspec 2>&1); echo "   [$1] gem build: exit $?: $(echo "$o" | grep -i 'warn\|error' | head -3 | tr '\n' ' ' | cut -c1-300)"
  rm -rf $d.$1; mkdir -p $d.$1; cp mono-0.1.0.gem $d.$1/; cd $d.$1 && tar xf mono-0.1.0.gem && mkdir data && tar xzf data.tar.gz -C data
  echo "   [$1] files in the gem: $(cd data && find . -type f | sed 's|^\./||' | sort | tr '\n' ' ' | cut -c1-700)"
  echo "   [$1] bytes of data: $(du -sb data | cut -f1); files: $(find data -type f | wc -l)"
  echo "   [$1] metadata dependency: $(gunzip -c metadata.gz | grep -A12 '^dependencies:' | grep -E 'name:|version: [0-9]' | tr -s ' ' | tr '\n' ' ')"
  echo "   [$1] a file that names the patch URL: $(grep -rl -F "${URL#http://}" data 2>/dev/null | sed 's|^data/||' | tr '\n' ' ')"
  grep -rh -F "${URL#http://}" data 2>/dev/null | head -3 | cut -c1-260 | sed 's/^/        /'
  rm -rf $d.$1/gh; o=$(GEM_HOME=$d.$1/gh GEM_PATH=$d.$1/gh gem install --no-document ./mono-0.1.0.gem 2>&1); echo "   [$1] gem install of the built gem into an empty home: exit $?: $(echo "$o" | tail -2 | tr '\n' ' ' | cut -c1-240)"
  echo "   [$1] the rack it installs: $(tail -c 20 $d.$1/gh/gems/rack-3.2.9/lib/rack.rb 2>/dev/null | grep -q 'socket-patched' && echo PATCHED || echo upstream)") ; }
echo "== bundler $(bundle --version | tr -d '\n'), rubygems $(gem --version), $MODE, the $TPL template"; build before
out=$(cd $d && $SP scan --mode $MODE --yes $SVC 2>&1); echo " scan --mode $MODE: exit $?"; echo "$out" | grep -v '^$' | grep -v 'does not look like a Socket API token\|Got: fake' | tail -${TAILN:-8} | cut -c1-500 | sed 's/^/     /'
(cd $d && git status --short | sed 's/^/     changed: /'; git add -A; git -c user.name=rows -c user.email=rows@example.invalid commit -q -m scanned)
build after

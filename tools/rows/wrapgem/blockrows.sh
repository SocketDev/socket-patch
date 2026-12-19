#!/bin/bash
# blockrows.sh: run inside a finished `KEEP=1 ../update/wdt.sh bundler`
# directory. The pinned gem as a `source "<registry>" do … end` block
# whose `gem` line carries each requirement, with the lock's DEPENDENCIES
# entry as Bundler writes it for that requirement (edited by hand: the
# bench's gems are synthetic, and `bundle lock` cannot resolve them). Each
# row: the frozen install before, a rescan with the same patch, the entry
# and the frozen install after.
d=$PWD; cmd=$(cat cmd.sh); work=$(echo "$cmd" | grep -o 'GIT_CEILING_DIRECTORIES=[^ ]*' | cut -d= -f2)
gem=${GEM:-daaran1}; echo plain > mode
url=$(grep -o 'source: "[^"]*"' w1/project/Gemfile | cut -d'"' -f2)
frozen() { (cd "$work/project" && env -i PATH="$PATH" HOME="$work/home" BUNDLE_FROZEN=true bundle install 2>&1 | grep -v 'as root\|non-root\|^$' | head -2 | tr '\n' ' '; echo "(exit ${PIPESTATUS[0]})"); }
row() { # label, the arguments after the name, the DEPENDENCIES entry
  find "$work" -mindepth 1 -delete; cp -a w1/. "$work/"
  python3 - "$work/project" "$url" "$gem" "$2" "$3" <<'PY'
import re, sys
proj, url, gem, args, entry = sys.argv[1:6]
p = proj + "/Gemfile"; t = open(p).read()
t = re.sub(r'^gem "%s".*\n' % gem, 'source "%s" do\n  gem "%s"%s\nend\n' % (url, gem, args), t, flags=re.M); open(p, "w").write(t)
p = proj + "/Gemfile.lock"; t = open(p).read()
t = re.sub(r'^  %s( \([^)]*\))?!$' % gem, "  " + entry, t, flags=re.M); open(p, "w").write(t)
PY
  echo "== block: gem \"$gem\"$2"
  echo "   before: [$(grep "^  $gem" "$work/project/Gemfile.lock" | head -1 | sed 's/^ *//')] frozen install: $(frozen)"
  bash cmd.sh > "block-$1.json" 2> "block-$1.err"; code=$?
  echo "   rescan: exit $code $(python3 -c "
import json; e=json.load(open('block-$1.json')); print(e['status'], {k:v for k,v in e['summary'].items() if v}, 'warnings', [w.get('code') for w in e.get('warnings',[])], 'rewritten', (e.get('redirect') or {}).get('rewrittenFiles'))")"
  echo "   after:  [$(grep "^  $gem" "$work/project/Gemfile.lock" | head -1 | sed 's/^ *//')] frozen install: $(frozen)"
}
v=$(grep -o "^    $gem ([^)]*)" w1/project/Gemfile.lock | head -1 | sed 's/.*(\(.*\))/\1/')
row exact ", \"$v\"" "$gem (= $v)!"
row eq ", \"= $v\"" "$gem (= $v)!"
row range ", \"~> $v\"" "$gem (~> $v)!"
row none "" "$gem!"
row two ", \">= ${v%.*}\", \"< 9\"" "$gem (>= ${v%.*}, < 9)!"

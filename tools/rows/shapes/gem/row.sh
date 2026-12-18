#!/bin/bash
# usage: row.sh <name> <gemfile-variant-file> [mode]
# One scan over a copy of the project with that Gemfile: the envelope, the
# Gemfile diff, and what Bundler's own DSL reads before and after.
S=${ROWS_HOME:?a work dir holding sp-main and fx/bundler.serve.log (see ../../bench/README.md)}; HERE=$(cd "$(dirname "$0")" && pwd)
W=$S/shapes/gem; PRISTINE=$S/fx/bundler/bundler-hosted/work/project
name="$1"; variant="$2"; mode="${3:-hosted}"
d=$W/run/$name-$mode; mkdir -p $W/run; cp -a $PRISTINE $d
cp "$variant" $d/Gemfile
cp $d/Gemfile $d/../$name-$mode.Gemfile.before
before=$(cd $d && env BUNDLE_GEMFILE=$d/Gemfile ruby $HERE/dsl.rb $d/Gemfile 2>&1)
"$HERE/../../bench/sp.sh" bundler $d scan --mode $mode --yes --json > $d/../$name-$mode.json 2> $d/../$name-$mode.err; code=$?
after=$(cd $d && env BUNDLE_GEMFILE=$d/Gemfile ruby $HERE/dsl.rb $d/Gemfile 2>&1)
echo "=== $name [$mode] exit=$code $(python3 - "$d/../$name-$mode.json" <<'PY'
import json,sys
try:
    d=json.load(open(sys.argv[1]))
except Exception as e:
    print('no json', e); sys.exit()
s=d.get('summary',{})
ev=[(e.get('action'),e.get('purl','').replace('pkg:gem/','')) for e in d.get('events',[])]
w=[(x.get('code'), (x.get('message') or x.get('detail') or '')[:260]) for x in d.get('warnings',[])]
print('status=%s applied=%s skipped=%s events=%s' % (d.get('status'), s.get('applied'), s.get('skipped'), ev))
for c,m in w: print('   warn', c, '|', m)
if d.get('error'): print('   error', json.dumps(d['error'])[:400])
PY
)"
syntax=$(ruby -c $d/Gemfile 2>&1 | head -2 | tr '\n' ' ')
echo "   syntax: $syntax"
echo "   Gemfile diff:"; diff $d/../$name-$mode.Gemfile.before $d/Gemfile | sed 's#http://127.0.0.1:[0-9]*/patch-registry/gem/[0-9a-f-]*/[0-9a-f-]*/#PATCH/#g; s/^/      /'
echo "   DSL diff (before <, after >):"; diff <(echo "$before") <(echo "$after") | sed 's/^/      /'

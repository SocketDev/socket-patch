#!/bin/bash
# usage: row.sh <name> <variant dir (files to overlay on the project)> [mode]
# One scan over a copy of the project with those files: the envelope, the
# file diff, and what pip's own requirements parser reads before and after.
S=${ROWS_HOME:?a work dir holding sp-main and fx/pip.serve.log (see ../../bench/README.md)}; HERE=$(cd "$(dirname "$0")" && pwd)
W=$S/shapes/req; PRISTINE=$S/fx/pip/pip-hosted/work/project
name="$1"; variant="$2"; mode="${3:-hosted}"
d=$W/run/$name-$mode; rm -rf $d; mkdir -p $W/run; cp -a $PRISTINE $d
cp -a "$variant"/. $d/
mkdir -p $d.before; for f in $(cd "$variant" && find . -type f); do mkdir -p $d.before/$(dirname $f); cp $d/$f $d.before/$f; done
before=$(cd $d && python3 $HERE/oracle.py requirements.txt 2>&1 | sort)
"$HERE/../../bench/sp.sh" pip $d scan --mode $mode --yes --json > $d.json 2> $d.err; code=$?
after=$(cd $d && python3 $HERE/oracle.py requirements.txt 2>&1 | sort)
echo "=== $name [$mode] exit=$code $(python3 - "$d.json" <<'PY'
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception as e: print('no json', e); sys.exit()
s=d.get('summary',{})
ev=[(e.get('action'),e.get('purl','').replace('pkg:pypi/',''),e.get('errorCode')) for e in d.get('events',[])]
print('status=%s applied=%s skipped=%s events=%s' % (d.get('status'), s.get('applied'), s.get('skipped'), ev))
for x in d.get('warnings',[]):
    if x.get('code')!='redirect_pypi_stale_install': print('   warn', x.get('code'), '|', (x.get('message') or x.get('detail') or '')[:300])
for e in d.get('events',[]):
    if e.get('reason') or e.get('error'): print('   event', (e.get('reason') or e.get('error'))[:300])
if d.get('error'): print('   error', json.dumps(d['error'])[:400])
PY
)"
echo "   file diff:"; (cd $d.before && for f in $(find . -type f); do diff $f $d/$f | sed "s#http://127.0.0.1:[0-9]*/patch/pypi/[^/]*/[^/]*/[0-9a-f-]*/[0-9a-f-]*/#PATCH/#g; s/sha256:[0-9a-f]\{56\}/sha256:…/g; s|^|      |"; done)
echo "   pip-parser diff (before <, after >):"; diff <(echo "$before") <(echo "$after") | grep '^[<>]' | sed 's/^/      /'

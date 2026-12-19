#!/bin/bash
# rows.sh <variant>...: run inside a finished `KEEP=1 ../update/wdt.sh bundler`
# directory (w0, w1, wfb, cmd.sh, mode, the proxy still up). For each
# spelling of the pinned line (variants/<name>.Gemfile from variants.py):
#   same   a rescan with the same patch on offer
#   newer  a scan with a newer patch on offer, the old one still granted
#   flip   a scan with the old patch not_found and the newer one on offer
#   undo   rollback
# Each row starts from w1 with the variant's Gemfile, and prints the exit
# code, the envelope's summary and warnings, the Gemfile diff, whether the
# lock and the installed gem equal the reference (w1 for same, wfb for
# newer and flip, w0 for undo), and what Bundler's DSL reads afterwards.
# GEMREG is the port of `gemreg.py <port> w0/project/Gemfile.lock`, the
# registry stand-in the undo restores the lock entry from.
here=$(cd "$(dirname "$0")" && pwd); d=$PWD
cmd=$(cat cmd.sh); work=$(echo "$cmd" | grep -o 'GIT_CEILING_DIRECTORIES=[^ ]*' | cut -d= -f2)
reset() { find "$work" -mindepth 1 -delete; cp -a "$d/$1/." "$work/"; }
dsl() { (cd "$work/project" && env BUNDLE_GEMFILE=$work/project/Gemfile ruby "$here/../shapes/gem/dsl.rb" "$work/project/Gemfile" 2>&1 | grep -E "daaran1|DSL ERROR"); }
gemfile_of() { find "$1" -path '*gems/daaran1-8.10.6/lib/daaran1.rb' | head -1; }
mkdir -p out
for v in "$@"; do
  for row in same newer flip undo; do
    reset w1; cp "variants/$v.Gemfile" "$work/project/Gemfile"; cp "$work/project/Gemfile" "out/$v.$row.before"
    b=$(dsl)
    case $row in
      same) echo plain > mode; c="$cmd"; ref=w1;;
      newer) echo newerB > mode; c="$cmd"; ref=wfb;;
      flip) echo flipB > mode; c="$cmd"; ref=wfb;;
      undo) echo plain > mode; c="${cmd/ scan --json/ rollback --json}"; c="${c/ SOCKET_API_URL=/ SOCKET_RUBYGEMS_URL=http://127.0.0.1:${GEMREG:?the port of gemreg.py} SOCKET_API_URL=}"; ref=w0;;
    esac
    bash -c "$c" > "out/$v.$row.json" 2> "out/$v.$row.err"; code=$?
    a=$(dsl)
    lock=differs; cmp -s "$work/project/Gemfile.lock" "$d/$ref/project/Gemfile.lock" && lock=same
    inst=differs; cmp -s "$(gemfile_of "$work/project")" "$(gemfile_of "$d/$ref/project")" && inst=same
    echo "== $v/$row exit=$code lock-vs-$ref=$lock installed-vs-$ref=$inst $(python3 - "out/$v.$row.json" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('no json', x); sys.exit()
s={k:v for k,v in (e.get('summary') or {}).items() if v}
print(e.get('status'), s, [ (v.get('action'), v.get('errorCode') or v.get('reason')) for v in e.get('events',[])])
for w in e.get('warnings',[]): print('     warn', w.get('code'), '|', (w.get('message') or w.get('detail') or '')[:330])
if e.get('error'): print('     error', json.dumps(e['error'])[:500])
PY
)"
    diff "out/$v.$row.before" "$work/project/Gemfile" | sed -E 's#/patch-registry/gem/([0-9a-f])[0-9a-f-]*/[0-9a-f-]*/#/PATCH-\1/#g; s/^/     /'
    [ "$b" = "$a" ] && echo "     dsl unchanged: $a" || { echo "     dsl before: $b"; echo "     dsl after:  $a"; }
    cp "$work/project/Gemfile" "out/$v.$row.after"
  done
done

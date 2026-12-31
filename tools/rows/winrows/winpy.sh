#!/bin/bash
# winpy.sh <scratch> <pm>...: agent mode on a bench Python fixture (<scratch>/wv/fx/<pm>, built by
# winfold.py), once as built with the Linux binary and once with its environment moved to the
# Windows layout (.venv\Lib\site-packages) with the Windows binary under Wine (winbin.py).
# One staged record (../stage.py) for the first installed package; apply, check, vex, list,
# rollback, all --offline. Prints the summaries, and whether the package's files and dist-info
# after apply and after rollback are byte for byte the same in both copies.
S=$1; shift
E="SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 CI=1"
summ='import json,sys
try: d=json.load(sys.stdin)
except Exception: print("NOT JSON"); sys.exit()
s=d["summary"]; print("status=%s applied=%s verified=%s rolledBack=%s skipped=%s removed=%s failed=%s [%s]" % (d["status"], s["applied"], s["verified"], s["rolledBack"], s["skipped"], s["removed"], s["failed"], "; ".join(sorted("%s %s" % (e.get("action"), e.get("errorCode") or (e.get("details") or {}).get("reason") or "") for e in d.get("events", [])))))'
for pm in "$@"; do
  H=$S/wpy/$pm; rm -rf $H; mkdir -p $H
  src=$(ls -d $S/wv/fx/$pm/*-hosted/work/project); cp -a $src $H/lin; cp -a $src $H/win
  venv=$(cd $H/lin && find . -maxdepth 2 -name pyvenv.cfg | head -1 | xargs dirname); [ -n "$venv" ] || { echo "== $pm: no environment in the project"; continue; }
  (cd $H/win/$venv && py=$(ls lib) && mv lib lib.old && mkdir Lib && mv lib.old/$py/site-packages Lib/site-packages && rm -rf lib.old && sed -i 's#^home = .*#home = C:\\Python312#' pyvenv.cfg)
  lsp=$H/lin/$venv/lib/$(ls $H/lin/$venv/lib)/site-packages; wsp=$H/win/$venv/Lib/site-packages
  di=$(ls -d $lsp/*.dist-info | head -1); nv=$(basename $di .dist-info); mod=${nv%-*}; ver=${nv##*-}; name=$(echo $mod | tr '_' '-')
  f=$(cd $lsp && ls $mod/*.py | head -1)
  echo "== $pm: pkg:pypi/$name@$ver, $f, environment $venv"
  for k in lin win; do sp=$([ $k = lin ] && echo $lsp || echo $wsp); python3 $S/ledger/tools/rows/stage.py $H/$k "a0000000-1111-4111-8111-00000000000b=pkg:pypi/$name@$ver=$f=$sp/$f=\n# socket-patched\n" >/dev/null; done
  lin() { (cd / && env -i HOME=/root PATH=/usr/bin:/bin $E $S/bin/socket-patch "$@" --cwd $H/lin); }
  win() { (cd / && env -i HOME=/root PATH=/usr/bin:/bin $E $S/winrows/winbin.py "$@" --cwd "Z:$(echo $H/win | sed 's#/#\\#g')"); }
  digest() { (cd "$1" && find $mod $nv.dist-info -type f | sort | xargs sha256sum | sha256sum | cut -c1-12); }
  d0l=$(digest $lsp); d0w=$(digest $wsp)
  for cmd in "apply --offline --json" "apply --check --offline --json" "list --json" "rollback --offline --json --dry-run" "rollback --offline --json"; do
    for who in lin win; do printf '  %-4s %-36s ' $who "$cmd"; $who $cmd 2>$H/$who.err > $H/$who.out; c=$?; printf 'exit=%s ' $c; python3 -c "$summ" < $H/$who.out 2>&1 | cut -c1-200; grep -q panicked $H/$who.err && echo "    PANIC"; done
    case "$cmd" in "apply --offline --json") echo "    package files after apply: lin $(digest $lsp) win $(digest $wsp) $([ "$(digest $lsp)" = "$(digest $wsp)" ] && echo same || echo DIFFERENT)";; "rollback --offline --json") echo "    package files after rollback: $([ "$(digest $lsp)" = "$d0l" ] && echo lin-restored || echo LIN-NOT-RESTORED) $([ "$(digest $wsp)" = "$d0w" ] && echo win-restored || echo WIN-NOT-RESTORED)";; esac
  done
done

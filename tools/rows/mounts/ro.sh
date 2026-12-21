#!/bin/bash
# ro.sh <work> <cli> <state-dir> <ro-subdir> <command...>: the command on a copy of <state-dir> at <work>/proj,
# once writable and once with <ro-subdir> on a read-only bind mount. Prints exit, status, events, and the files
# of the copy that differ from the state afterwards. Run as root.
W=$1; BIN=$2; STATE=$3; SUB=$4; shift 4
export GEM_HOME=$W/gemhome SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
summ() { python3 - "$1" <<'P'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception:
    print('    ' + '\n    '.join(raw.strip().splitlines()[-6:])[:900]); sys.exit()
if 'statements' in e:
    print('    vex:', [(s.get('status'), s.get('justification')) for s in e['statements']]); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, e.get('error') or '')
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:420]))
for w in e.get('warnings', []): print('      warning', w.get('code'), repr(str(w.get('detail',''))[:300]))
for s in e.get('sidecars') or []:
    a=s.get('advisory') or {}; print('      sidecar', s.get('purl'), a.get('code'), a.get('severity'), [f.get('action') for f in s.get('files',[])])
P
}
for mode in writable read-only; do
  rm -rf $W/proj; cp -a $STATE $W/proj; cd $W/proj
  if [ $mode = read-only ]; then mount --bind $W/proj/$SUB $W/proj/$SUB && mount -o remount,ro,bind $W/proj/$SUB || { echo "mount failed"; exit 1; }; fi
  $BIN "$@" > $W/out.txt 2> $W/err.txt; code=$?
  echo "  [$mode] exit $code"; summ $W/out.txt; grep -v '^$' $W/err.txt | head -${ERRLINES:-4} | cut -c1-400 | sed 's/^/    stderr: /'
  if [ -n "$THEN" ]; then $BIN $THEN > $W/out2.txt 2> $W/err2.txt; echo "  [$mode] then $THEN: exit $?"; summ $W/out2.txt; fi
  if [ $mode = read-only ]; then umount $W/proj/$SUB; fi
  cd $W; diff -rq $STATE proj 2>&1 | sed "s#$W/##g" | head -8 | sed 's/^/    changed: /'
done

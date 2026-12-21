#!/bin/bash
# row.sh <work> <cli> <both|none|stale>: an agent apply of a pom patch in a local Maven repository, then each
# no-op command once writable and once with the repository on a read-only bind mount. Run as root.
W=$1; BIN=$2; K=$3; HERE=$(cd "$(dirname "$0")" && pwd); R=$W/$K; rm -rf $R; python3 $HERE/mvnmk.py $R $K
export HOME=$R/home MAVEN_REPO_LOCAL=$R/m2 SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1; unset M2_HOME MAVEN_OPTS MAVEN_ARGS
summ() { python3 - "$1" <<'P'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception:
    print('      ' + '\n      '.join(raw.strip().splitlines()[-5:])[:700]); sys.exit()
if 'statements' in e:
    print('      vex:', [(s.get('status'), s.get('justification')) for s in e['statements']]); sys.exit()
print('     ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v}, e.get('error') or '')
for ev in e.get('events',[]): print('       ', ev.get('action'), ev.get('purl'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:420]))
for w in e.get('warnings', []): print('        warning', w.get('code'), repr(str(w.get('detail',''))[:300]))
for s in e.get('sidecars') or []:
    a=s.get('advisory') or {}; print('        sidecar', a.get('code'), a.get('severity'), [(f.get('path','').split('/')[-1], f.get('action')) for f in s.get('files',[])], repr((a.get('message') or '')[:200]))
P
}
cd $R/proj; $BIN apply --offline --json > $R/a1.json 2> $R/a1.err; echo "== $K: first apply exit $?"; summ $R/a1.json
cp -a $R/m2 $R/m2-patched; cp -a $R/proj $R/proj-patched
for c in "apply --offline --json" "apply --check --json" "vex --product pkg:generic/app@1 -O -" "repair --offline --json" "rollback --offline --yes --json"; do
  for mode in writable read-only; do
    rm -rf $R/m2 $R/proj; cp -a $R/m2-patched $R/m2; cp -a $R/proj-patched $R/proj; cd $R/proj
    [ $mode = read-only ] && { mount --bind $R/m2 $R/m2 && mount -o remount,ro,bind $R/m2 || exit 1; }
    $BIN $c > $R/o.txt 2> $R/e.txt; echo "  $c [$mode] exit $?"; summ $R/o.txt
    [ $mode = read-only ] && umount $R/m2
    cd $R; diff -rq m2-patched m2 | sed "s#$R/##g; s/^/      changed: /" | head -5
  done
done

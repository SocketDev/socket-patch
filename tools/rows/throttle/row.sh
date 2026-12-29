#!/bin/bash
# row.sh <label> <rules, `;` between lines> <project> <args...>: one row
# through spp.sh. Clears the proxy's counts and log, writes the rules, runs,
# prints the exit and seconds, a digest of stdout (a JSON envelope's status,
# error, events and warnings, else its text), stderr's first lines, and the
# requests the proxy saw. CMP=<prefix> compares both streams with an earlier
# run's.
label=$1; rules=$2; proj=$3; shift 3
H=$(cd "$(dirname "$0")" && pwd)
: "${PROXY_PORT:=8794}" "${T:=$H}"
printf '%s\n' "$rules" | tr ';' '\n' | sed 's/^ *//' > "$T/rules.txt"
curl -s --noproxy '*' "http://127.0.0.1:$PROXY_PORT/__reset" > /dev/null; : > "$T/proxy.log"
echo "== $label   [$(tr '\n' ';' < "$T/rules.txt")]"
echo "   \$ socket-patch $*"
OUT="$T/out" "$H/spp.sh" "$proj" "$@" | sed 's/^/   /'
python3 - "$T/out.stdout" <<'PY'
import json,sys
raw=open(sys.argv[1]).read()
try: e=json.loads(raw)
except Exception:
    t=raw.strip()
    print('   stdout: ' + (t[-900:].replace('\n','\n   stdout: ') if t else '(empty)')); sys.exit()
s={k:v for k,v in (e.get('summary') or {}).items() if v}
print('   json:', e.get('status'), s, ('error=' + json.dumps(e.get('error'))[:420]) if e.get('error') else '')
for ev in e.get('events',[]): print('     ', ev.get('action'), ev.get('purl'), ev.get('errorCode') or '', repr((ev.get('error') or ev.get('reason') or '')[:260]) if (ev.get('error') or ev.get('reason')) else '')
for w in e.get('warnings',[]):
    if w.get('code')!='redirect_npm_allow_remote': print('      warning', w.get('code'), repr((w.get('detail') or '')[:420]))
PY
grep -v '^$' "$T/out.stderr" | head -${ERRLINES:-6} | cut -c1-460 | sed 's/^/   stderr: /'
if [ -n "${CMP:-}" ]; then cmp -s "$CMP.stdout" "$T/out.stdout" && echo "   stdout: the same bytes as $(basename $CMP)" || echo "   stdout: DIFFERS from $(basename $CMP)"; cmp -s "$CMP.stderr" "$T/out.stderr" && echo "   stderr: the same bytes" || echo "   stderr: DIFFERS"; fi
echo "   requests: $(wc -l < "$T/proxy.log") ($(grep -c THROTTLE "$T/proxy.log") answered by a rule): $(cut -d' ' -f2- "$T/proxy.log" | sed 's/ Authorization: no//; s/pkg%3Anpm%2F//; s/%40/@/' | awk '{k=$0; c[k]++; if(!(k in o)){o[k]=++n; l[n]=k}} END{for(i=1;i<=n;i++) printf "%s%s x%d", (i>1?" | ":""), l[i], c[l[i]]}')"

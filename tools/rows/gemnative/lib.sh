# lib.sh: sourced by the rows of this directory. Needs W (work dir), BIN (the CLI), HERE.
export GEM_HOME=$W/gemhome SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1
RB=vendor/bundle/ruby/3.3.0
# step <command…>: run it in the current directory, print the exit code and a summary of its JSON (or the tail of
# its text), then the first lines of stderr. ERRLEN is how much of an event's error is printed (default 600).
step() { echo "  \$ $(echo "$*" | sed "s#$W/##g; s#$BIN#socket-patch#")"; "$@" > $W/o.txt 2> $W/e.txt; echo "    exit $?"; ERRLEN=${ERRLEN:-600} python3 - $W/o.txt "$W" <<'P'
import json,os,sys
raw=open(sys.argv[1]).read(); W=sys.argv[2]; n=int(os.environ.get('ERRLEN','600'))
try: e=json.loads(raw)
except Exception: print('    ' + raw.strip()[-n:].replace(W+'/','').replace('\n','\n    ')); sys.exit()
if 'statements' in e:
    print('    vex:', [(s.get('status'), s.get('justification')) for s in e['statements']]); sys.exit()
print('   ', e.get('status'), {k:v for k,v in (e.get('summary') or {}).items() if v})
for ev in e.get('events',[]):
    print('     ', ev.get('action'), ev.get('errorCode'), repr((ev.get('error') or ev.get('reason') or '')[:n]).replace(W+'/',''))
for w in e.get('warnings',[]): print('      warning', w.get('code'), repr((w.get('message') or '')[:n]).replace(W+'/',''))
if e.get('error'): print('      error', repr(str(e.get('error'))[:n]).replace(W+'/',''))
P
grep -v '^$' $W/e.txt | head -${ERRHEAD:-3} | cut -c1-${ERRLEN:-600} | sed "s#$W/##g; s/^/    stderr: /"; }

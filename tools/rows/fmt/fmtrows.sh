#!/bin/bash
# fmtrows.sh <tool> <label> <files...> -- <formatter command; {} is each file>
# Run on a finished `KEEP=1 ../update/wdb.sh <tool>` directory ($W/<tool>,
# proxy still up; `../update/up.sh` restarts it). The files a hosted scan
# wrote (w1) go through a formatter, then four rows start from that state:
#   same   a rescan, the same patch on offer   -> the tree should not change
#   newer  a newer patch on offer (newerb)     -> the formatter's view of wfb
#   flip   the pin not_found, a newer on offer -> the same
#   undo   rollback (UNDO_ENV adds the registry stand-in's variable)
#                                              -> the formatter's view of w0
# "The formatter's view" of a reference tree is that tree with the same
# files through the same formatter, so a row is `same` when the CLI left
# what a first scan of that state plus the formatter would.
: "${W:?}"
tool=$1; label=$2; shift 2
files=(); while [ "$1" != "--" ]; do files+=("$1"); shift; done; shift
fmt="$*"
d=$W/$tool; cd "$d" || exit 1
cmd=$(cat cmd.sh); work=$(echo "$cmd" | grep -o 'GIT_CEILING_DIRECTORIES=[^ ]*' | cut -d= -f2)
view() { # snapshot -> snapshot.<label> with the files formatted
  rm -rf "$d/$1.$label"; cp -a "$d/$1" "$d/$1.$label"
  for f in "${files[@]}"; do [ -f "$d/$1.$label/project/$f" ] && (cd "$d/$1.$label/project" && eval "${fmt//\{\}/$f}" >/dev/null 2>"$d/$1.$label.fmt.err"); done
}
for s in w0 w1 wfb; do view $s; done
echo "## $tool / $label: what the formatter changes in the scanned project"
for f in "${files[@]}"; do diff "$d/w1/project/$f" "$d/w1.$label/project/$f" | grep -c '^[<>]' | sed "s/^/   $f: changed lines: /"; done
row() { # name, mode, command, reference snapshot
  find "$work" -mindepth 1 -delete; cp -a "$d/w1.$label/." "$work/"
  echo "$2" > mode
  bash -c "$3" > "$label.$1.json" 2> "$label.$1.err"; code=$?
  out=$(diff -rq --no-dereference "$work/project" "$d/$4/project" 2>&1 | sed "s#$work/project/##g; s#$d/$4/project/##g" | grep -v '\.socket/\(tmp\|cache\)' )
  echo "== $tool/$label/$1 exit=$code vs $4: $([ -z "$out" ] && echo same || echo "DIFFERS ($(echo "$out" | wc -l) paths)") $(python3 - "$label.$1.json" <<'PY'
import json,sys
try: e=json.load(open(sys.argv[1]))
except Exception as x: print('no json', x); sys.exit()
s={k:v for k,v in (e.get('summary') or {}).items() if v}
print(e.get('status'), s, sorted(set((v.get('action'), v.get('errorCode')) for v in e.get('events',[])), key=str), 'warnings', sorted(set(w.get('code') for w in e.get('warnings',[]))))
if e.get('error'): print('     error', json.dumps(e['error'])[:300])
PY
)"
  [ -n "$out" ] && echo "$out" | head -6 | sed 's/^/     /'
  rm -rf "$d/w-$label-$1"; cp -a "$work" "$d/w-$label-$1"
}
undo="${cmd/ scan --json/ rollback --json}"; [ -n "$UNDO_ENV" ] && undo="${undo/ SOCKET_API_URL=/ $UNDO_ENV SOCKET_API_URL=}"
row same plain "$cmd" "w1.$label"
row newer newerb "$cmd" "wfb.$label"
row flip flipb "$cmd" "wfb.$label"
row undo plain "$undo" "w0.$label"
echo plain > mode

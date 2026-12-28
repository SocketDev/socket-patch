# lib.sh: shared by the trivyrows scripts. after <label> <project> [extra env for the CLI...]:
# Trivy over the patched project, `socket-patch vex --output socket.vex.json` (docs/usage.md's
# command, run in the project), the document's statements, and Trivy with the document.
TV="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/tv.sh"
vexdoc() { python3 - "$1" <<'PY'
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception as e: print('    no document:', str(e)[:120]); sys.exit()
for s in d.get('statements',[]):
    v=s.get('vulnerability',{})
    print('    statement:', s.get('status'), v.get('name'), v.get('aliases'), 'products:', [p.get('@id') for p in s.get('products',[])])
PY
}
after() { # after <label> <project>   (SPENV: extra `env` words for the CLI; VEXARGS: more arguments, such as --product where none is detected)
  local l=$1 p=$2 out rc
  "$TV" "$l" "$p"
  rm -f "$p/socket.vex.json"
  out=$(cd "$p" && env ${SPENV:-} "$BIN" vex --output socket.vex.json ${VEXARGS:-} 2>&1); rc=$?
  echo "  [$l] \$ socket-patch vex --output socket.vex.json ${VEXARGS:-}  exit $rc; $(printf '%s' "$out" | tr '\n' ' ' | sed "s|$W|<W>|g" | cut -c1-420)"
  [ -e "$p/socket.vex.json" ] && { vexdoc "$p/socket.vex.json"; "$TV" "$l, with the document" "$p" socket.vex.json; }
}

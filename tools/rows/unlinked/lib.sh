# Helpers for rows over a real pnpm project with staged agent records (../stage.py).
# Set R (a work directory), T (this tools/rows directory) and BIN (the CLI) first.
# mk <name>: a fresh copy of $R/fx/pn at $R/w/<name>. stage <project>: records for left-pad@1.3.0 and ms@2.1.3.
# peer <project> <n>: a second entry of left-pad@1.3.0 (`_peerx@<n>.0.0`), linked by nothing.
# run <name> <args...>: the CLI in $p, its envelope summarized, stdout and stderr kept under $R/out.
mk() { rm -rf $R/w/$1; mkdir -p $R/w $R/out; cp -a $R/fx/pn $R/w/$1; }
stage() { p=$1; python3 $T/stage.py $p \
 "a0000000-2222-4222-8222-000000000000=pkg:npm/left-pad@1.3.0=package/index.js=$p/node_modules/.pnpm/left-pad@1.3.0/node_modules/left-pad/index.js=\\n/* row patch */\\n" \
 "a0000001-2222-4222-8222-000000000001=pkg:npm/ms@2.1.3=package/index.js=$p/node_modules/.pnpm/ms@2.1.3/node_modules/ms/index.js=\\n/* row patch */\\n" >/dev/null; }
peer() { cp -a "$1/node_modules/.pnpm/left-pad@1.3.0" "$1/node_modules/.pnpm/left-pad@1.3.0_peerx@$2.0.0"; }
show() { python3 - "$1" <<'PY'
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception: print("  not json:", open(sys.argv[1]).read()[:300]); sys.exit()
print(" ", d["status"], {k:v for k,v in d["summary"].items() if v}, "warnings:", [w.get("code") for w in d.get("warnings",[])], "error:", d.get("error"))
for e in d["events"]:
    print("   ", e["action"], e.get("purl"), e.get("errorCode"), e.get("cause"), (e.get("error") or e.get("reason") or "")[:230], [f["path"][-70:] for f in e.get("files",[])])
PY
}
run() { name=$1; shift; (cd $p && "$BIN" "$@" > $R/out/$name.json 2> $R/out/$name.err); echo "== $name: $* -> exit $?"; show $R/out/$name.json; head -c 600 $R/out/$name.err | sed 's/^/   stderr: /'; }

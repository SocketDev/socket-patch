#!/bin/bash
# usage: vite_agent.sh <work-dir> <socket-patch binary> <vite version> <base port>
# A Vite project that imports left-pad 1.3.0, an agent-mode record staged by
# ../stage.py and applied offline. Prints what a browser renders from the dev
# server before the patch, after it with node_modules/.vite kept, with
# --force, and after a rollback; and whether `vite build` emits the patch.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; V=$3; P=$4
HERE=$(cd "$(dirname "$0")" && pwd); STAGE=${STAGE:-$HERE/../stage.py}
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1
cd "$W"
cat > package.json <<J
{"name":"vite-app","version":"1.0.0","private":true,"type":"module","dependencies":{"left-pad":"1.3.0"},"devDependencies":{"vite":"$V"}}
J
echo '<!doctype html><html><head><title>t</title></head><body><div id="out"></div><script type="module" src="/main.js"></script></body></html>' > index.html
printf "import leftPad from 'left-pad';\ndocument.getElementById('out').textContent = leftPad('7', 3, '0');\n" > main.js
printf 'node_modules\ndist\n' > .gitignore; git init -q . 2>/dev/null
npm install --no-audit --no-fund >/dev/null 2>&1
echo "== vite $(node node_modules/vite/bin/vite.js --version)"
"$HERE/devrow.sh" "$W" $P "dev, before any patch"
python3 "$STAGE" "$W" "aaaaaaaa-0000-4000-8000-0000000000a1=pkg:npm/left-pad@1.3.0=package/index.js=$W/node_modules/left-pad/index.js=\nmodule.exports = function () { return 'socket-patched-1'; };\n" >/dev/null
"$SP" apply --offline 2>&1 | grep Summary; echo "   apply exit $?"
echo "   installed copy: $(node -e 'import("left-pad").then(m=>console.log(m.default("7",3,"0")))')"
"$HERE/devrow.sh" "$W" $((P+1)) "dev, after the patch (node_modules/.vite kept)"
echo "   apply --check: $("$SP" apply --check 2>&1 | tail -1)"
echo "   vex: $("$SP" vex --product pkg:npm/vite-app@1.0.0 -O - 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print([[s["vulnerability"]["name"],s["status"]] for s in d["statements"]])')"
node node_modules/vite/bin/vite.js build >/dev/null 2>&1
echo "   vite build: patched function in $(grep -l 'socket-patched-1' dist/assets/*.js 2>/dev/null | wc -l) emitted file(s)"
"$HERE/devrow.sh" "$W" $((P+2)) "dev --force (control)" --force
"$SP" rollback --yes --offline 2>&1 | grep -i 'rolled' ; echo "   installed copy: $(node -e 'import("left-pad").then(m=>console.log(m.default("7",3,"0")))')"
"$HERE/devrow.sh" "$W" $((P+3)) "dev, after the rollback (node_modules/.vite kept)"

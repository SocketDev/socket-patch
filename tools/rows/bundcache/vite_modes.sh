#!/bin/bash
# usage: vite_modes.sh <work-dir> <socket-patch binary> <port of ../hapi.py serving left-pad@1.3.0> <vite version> <base port>
# The Vite project with `cacheDir: '.vite-cache'` (outside node_modules, so
# `npm ci` keeps it): the dev server before, a hosted and a vendored scan,
# `npm ci`, the dev server again. The stand-in is started as rspack_modes.sh says.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); SP=$2; PORT=$3; V=$4; P=$5
HERE=$(cd "$(dirname "$0")" && pwd)
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_PROXY=127.0.0.1,localhost
API="--api-url http://127.0.0.1:$PORT --api-token tok --org o --patch-server-url http://127.0.0.1:$PORT"
for m in hosted vendored; do
  D=$W/$m; rm -rf "$D"; mkdir -p "$D"; cd "$D"
  echo "{\"name\":\"vite-app\",\"version\":\"1.0.0\",\"private\":true,\"type\":\"module\",\"dependencies\":{\"left-pad\":\"1.3.0\"},\"devDependencies\":{\"vite\":\"$V\"}}" > package.json
  echo '<!doctype html><html><head><title>t</title></head><body><div id="out"></div><script type="module" src="/main.js"></script></body></html>' > index.html
  printf "import leftPad from 'left-pad';\ndocument.getElementById('out').textContent = leftPad('7', 3, '0');\n" > main.js
  echo "export default { cacheDir: '.vite-cache' };" > vite.config.js
  printf 'node_modules\ndist\n.vite-cache\n' > .gitignore; git init -q .
  npm install --no-audit --no-fund >/dev/null 2>&1; git add -A >/dev/null 2>&1; git -c user.email=a@b -c user.name=n commit -qm init
  P=$((P+1)); "$HERE/devrow.sh" "$D" $P "[$m] dev, before"
  "$SP" scan --mode $m --yes $API >/dev/null 2>&1; echo "[$m] scan exit $?"
  npm ci --no-audit --no-fund >/dev/null 2>&1
  echo "[$m] installed copy after npm ci: $(node -e 'import("left-pad").then(m=>console.log(m.default("7",3,"0")))')"
  P=$((P+1)); "$HERE/devrow.sh" "$D" $P "[$m] dev, after scan and npm ci (.vite-cache kept)"
done

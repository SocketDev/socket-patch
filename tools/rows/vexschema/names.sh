#!/bin/bash
# usage: names.sh <cli> <schema> <agent project dir (staged, applied)>
# One row per package.json name/version spelling: the vex exit code, the product @id, the schema verdict.
BIN=$1; SCHEMA=$2; SRC=$3; HERE=$(cd "$(dirname "$0")" && pwd)
export SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1
row() { # label, name json, version json (or - to drop)
  local W; W=$(mktemp -d "$HERE/row.XXXX"); cp -a "$SRC/." "$W/"
  python3 -I - "$W/package.json" "$2" "$3" <<'PY'
import json, sys
p, name, ver = sys.argv[1:]
d = json.load(open(p))
if name == "-": d.pop("name", None)
else: d["name"] = json.loads(name)
if ver == "-": d.pop("version", None)
else: d["version"] = json.loads(ver)
json.dump(d, open(p, "w"))
PY
  (cd "$W" && "$BIN" vex --offline -O out.vex.json >out.txt 2>err.txt; echo $? >rc)
  local id="-" verdict="-"
  if [ -s "$W/out.vex.json" ]; then
    id=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["statements"][0]["products"][0]["@id"])' "$W/out.vex.json")
    verdict=$("$HERE/venv/bin/python" "$HERE/validate.py" "$SCHEMA" "$W/out.vex.json" | sed -n '1s/.*: //p;2,$p' | tr '\n' ' ' | cut -c1-200)
  fi
  printf '%-28s exit %s  @id=%s  schema: %s  %s\n' "$1" "$(cat "$W/rc")" "$id" "$verdict" "$(grep -o '"code":"[a-z_]*"\|[a-z_]*_not_iri\|product_[a-z_]*' "$W/err.txt" | sort -u | tr '\n' ' ')"
}
row plain              '"vex-row"'            '"1.0.0"'
row scoped             '"@acme/web"'          '"1.0.0"'
row space              '"My App"'             '"1.0.0"'
row upper              '"MyApp"'              '"1.0.0"'
row hash               '"app#1"'              '"1.0.0"'
row question           '"app?x=1"'            '"1.0.0"'
row percent            '"100%app"'            '"1.0.0"'
row unicode            '"приложение"'         '"1.0.0"'
row quote              '"a\"b"'               '"1.0.0"'
row angle              '"a<b>"'               '"1.0.0"'
row backslash          '"a\\\\b"'             '"1.0.0"'
row version-space      '"vex-row"'            '"1.0.0 beta"'
row version-plus       '"vex-row"'            '"1.0.0+build.5"'
row version-hash       '"vex-row"'            '"1.0.0#x"'
row no-version         '"vex-row"'            -
row no-name            -                      '"1.0.0"'
row empty-name         '""'                   '"1.0.0"'
row name-slash         '"a/b/c"'              '"1.0.0"'
row newline            '"a\nb"'               '"1.0.0"'
row tab                '"a\tb"'               '"1.0.0"'

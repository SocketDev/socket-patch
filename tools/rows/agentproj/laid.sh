#!/bin/bash
# laid.sh <work-dir> <cli> <rows-dir>: what an agent-mode scan and apply see of
# a hand-laid NuGet restore, by the name of the project file and by the
# directory a second project is in. No .NET SDK.
# Each project restores into one packages folder (NUGET_PACKAGES); the
# scan talks to emptyapi.py and the row prints the purls its batch asked.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; ROWS=$3
PORT=${PORT:-18471}; LOG=$W/api.log; : > "$LOG"
python3 "$ROWS/emptyapi.py" "$PORT" "$LOG" & API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 0.7
pkg() { # pkg <folder> <id> <version>
  local d=$1/$(echo "$2" | tr A-Z a-z)/$3; mkdir -p "$d/lib/net6.0"
  echo '<package/>' > "$d/$(echo "$2" | tr A-Z a-z).nuspec"; echo '{"contentHash":"deadbeef"}' > "$d/.nupkg.metadata"
  printf 'MZ the vulnerable code' > "$d/lib/net6.0/$2.dll"; }
proj() { # proj <dir> <project file name> <folder> <id> <version>
  mkdir -p "$1/obj"; echo '<Project Sdk="Microsoft.NET.Sdk" />' > "$1/$2"
  printf '{"version":3,"targets":{},"libraries":{"%s/%s":{"type":"package","path":"x"}},"packageFolders":{"%s":{}}}' "$4" "$5" "$3" > "$1/obj/project.assets.json"; }
sp() { (cd "$P" && env NUGET_PACKAGES="$F" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
row() { # row <label> ; the layout is laid by the caller into $P, packages in $F
  : > "$LOG"
  out=$(sp scan --json --ecosystems nuget --api-url "http://127.0.0.1:$PORT" --api-token tok --org o 2>"$W/scan.err"); c=$?
  asked=$(grep -o 'pkg:nuget/[^"\\]*' "$LOG" | sort -u | tr '\n' ' ')
  st=$(printf '%s' "$out" | python3 -c 'import json,sys
try:
  d=json.load(sys.stdin); print("status=%s scanned=%s" % (d.get("status"), d.get("scannedPackages", d.get("scanned", "?"))))
except Exception as e: print("no json")')
  python3 "$ROWS/stage.py" "$P" "20000008-0000-4008-8008-000000000008=pkg:nuget/Newtonsoft.Json@13.0.3=package/lib/net6.0/Newtonsoft.Json.dll=$F/newtonsoft.json/13.0.3/lib/net6.0/Newtonsoft.Json.dll= patched" >/dev/null
  aout=$(sp apply --offline --json 2>"$W/apply.err"); ac=$?
  ast=$(printf '%s' "$aout" | python3 -c 'import json,sys
try:
  d=json.load(sys.stdin); print("status=%s applied=%s notFound=%s" % (d.get("status"), d.get("applied", d.get("patchesApplied","?")), d.get("notFound", "?")))
except Exception as e: print("no json")')
  dll=$(grep -c patched "$F/newtonsoft.json/13.0.3/lib/net6.0/Newtonsoft.Json.dll" | sed 's/1/PATCHED/;s/0/unpatched/')
  printf '%-44s scan: exit=%s %s asked=[%s]\n%-44s apply --offline: exit=%s %s dll=%s\n' "$1" "$c" "$st" "$asked" "" "$ac" "$ast" "$dll"
  [ -n "${KEEP:-}" ] && { mkdir -p "$KEEP/$1"; printf '%s' "$out" > "$KEEP/$1/scan.json"; cp "$W/scan.err" "$KEEP/$1/scan.err"; printf '%s' "$aout" > "$KEEP/$1/apply.json"; cp "$W/apply.err" "$KEEP/$1/apply.err"; cp "$LOG" "$KEEP/$1/api.log"; }
}
new() { P=$W/$1; F=$W/$1.pkgs; rm -rf "$P" "$F"; mkdir -p "$P" "$F"; pkg "$F" Newtonsoft.Json 13.0.3; pkg "$F" Serilog 3.1.1; pkg "$F" Stray.Other 1.0.0; }
for ext in ${EXTS:-csproj proj fsproj vbproj wixproj sqlproj esproj msbuildproj}; do
  new only-$ext; proj "$P" tools.$ext "$F" Newtonsoft.Json 13.0.3; row "only tools.$ext at the root"
done
for ext in ${SUBEXTS:-csproj proj wixproj}; do
  new sub-$ext; proj "$P" app.csproj "$F" Serilog 3.1.1; proj "$P/tools" tools.$ext "$F" Newtonsoft.Json 13.0.3; row "app.csproj + tools/tools.$ext"
done
for d in ${SUBDIRS:-tools packages/Lib .build bin/Tools node_modules/rnw/Lib}; do
  new dir-$(echo "$d" | tr '/.' '__'); proj "$P" app.csproj "$F" Serilog 3.1.1; proj "$P/$d" lib.csproj "$F" Newtonsoft.Json 13.0.3; row "app.csproj + $d/lib.csproj"
done
for m in ${MARKERS:-Directory.Build.props Directory.Packages.props global.json none app.slnf}; do
  new marker-$m; [ "$m" = none ] || echo '<Project/>' > "$P/$m"; proj "$P/src/App" app.csproj "$F" Newtonsoft.Json 13.0.3; row "root: $m; src/App/app.csproj"
done
new sln-proj; echo > "$P/app.sln"; proj "$P/tools" tools.proj "$F" Newtonsoft.Json 13.0.3; row "app.sln + tools/tools.proj"
new cfg-proj; echo '<configuration/>' > "$P/nuget.config"; proj "$P" tools.proj "$F" Newtonsoft.Json 13.0.3; row "nuget.config + tools.proj at the root"

#!/bin/bash
# laid.sh <work-dir> <cli>: an agent-mode NuGet patch over a hand-laid
# restore (the layout of the repository's own suite,
# tests/apply/nuget_output_and_signing.rs: a project file, the
# obj/project.assets.json of a restore into <project>/pkgs, one package
# with one assembly) and a bin/ tree a build before the patch left. No .NET
# SDK. Prints what `apply`, `apply --check` and `vex` say while bin/ holds
# the unpatched file, and again once it holds the patched one.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
P=$W/app; rm -rf "$P"; mkdir -p "$P/obj" "$P/pkgs/newtonsoft.json/13.0.3/lib/net6.0" "$P/bin/Debug/net6.0"
echo '<Project Sdk="Microsoft.NET.Sdk" />' > "$P/app.csproj"
printf '{"version":3,"targets":{},"libraries":{"Newtonsoft.Json/13.0.3":{"type":"package","path":"newtonsoft.json/13.0.3"}},"packageFolders":{"%s":{}}}' "$P/pkgs" > "$P/obj/project.assets.json"
echo '<package/>' > "$P/pkgs/newtonsoft.json/13.0.3/newtonsoft.json.nuspec"
echo '{"contentHash":"deadbeef"}' > "$P/pkgs/newtonsoft.json/13.0.3/.nupkg.metadata"
DLL=$P/pkgs/newtonsoft.json/13.0.3/lib/net6.0/Newtonsoft.Json.dll
printf 'MZ the vulnerable code' > "$DLL"; cp "$DLL" "$P/bin/Debug/net6.0/Newtonsoft.Json.dll"
python3 "$HERE/../stage.py" "$P" "20000008-0000-4008-8008-000000000008=pkg:nuget/Newtonsoft.Json@13.0.3=package/lib/net6.0/Newtonsoft.Json.dll=$DLL= patched" >/dev/null
sp() { (cd "$P" && env NUGET_PACKAGES="$P/pkgs" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-560 | sed 's/^/    /'; }
state() { echo "  the package folder: $(grep -c patched "$DLL" | sed 's/1/patched/;s/0/unpatched/')   bin/Debug/net6.0: $(grep -c patched "$P/bin/Debug/net6.0/Newtonsoft.Json.dll" | sed 's/1/patched/;s/0/unpatched/')"; }
rows() {
  out=$(sp apply --offline 2>&1); echo "  apply --offline: exit=$?"; printf '%s\n' "$out" | short | head -8
  out=$(sp apply --check --offline 2>&1); echo "  apply --check: exit=$?"; printf '%s\n' "$out" | short | head -4
  v=$(sp vex --offline --product pkg:generic/app@1 -O - 2>"$W/vex.err"); c=$?
  echo "  vex: exit=$c $(printf '%s' "$v" | python3 -c 'import json,sys
try: print("; ".join(s["status"]+" "+s.get("justification","")+" "+",".join(v for v in [s["vulnerability"].get("name","")]) for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; short < "$W/vex.err" | head -6
  state
}
echo "== built before the patch (bin/ holds the original file)"; rows
echo "== after the remedy (a build copies the package's file into bin/)"; cp "$DLL" "$P/bin/Debug/net6.0/Newtonsoft.Json.dll"; rows
# The embedded document: one run that prints the warning and writes the statement.
echo "== apply --vex in one run (bin/ holds the original file again)"
printf 'MZ the vulnerable code' > "$DLL"; cp "$DLL" "$P/bin/Debug/net6.0/Newtonsoft.Json.dll"; rm -rf "$P/.socket"
python3 "$HERE/../stage.py" "$P" "20000008-0000-4008-8008-000000000008=pkg:nuget/Newtonsoft.Json@13.0.3=package/lib/net6.0/Newtonsoft.Json.dll=$DLL= patched" >/dev/null
out=$(sp apply --offline --vex "$W/embedded.json" --vex-product pkg:generic/app@1 2>&1); echo "  apply --offline --vex embedded.json: exit=$?"; printf '%s\n' "$out" | short | cut -c1-260 | head -8
echo "  embedded.json: $(python3 -c 'import json,sys; print("; ".join(s["status"]+" "+s.get("justification","") for s in json.load(open(sys.argv[1]))["statements"]))' "$W/embedded.json" 2>&1 | tail -1)"; state

#!/bin/bash
# real.sh <work-dir> <cli> <rows-dir> <dotnet>: the rows of laid.sh with a
# real `dotnet restore` from nuget.org (one packages folder per row, set
# with NUGET_PACKAGES for the restore and for socket-patch).
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; ROWS=$3; DN=$4
PORT=${PORT:-18472}; LOG=$W/api.log; : > "$LOG"
python3 "$ROWS/emptyapi.py" "$PORT" "$LOG" & API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 0.7
TFM=${TFM:-net8.0}
body() { # body <sdk> <id> <version>
  printf '<Project Sdk="%s">\n  <PropertyGroup>\n    <TargetFramework>%s</TargetFramework>\n    <NuGetAudit>false</NuGetAudit>%s\n  </PropertyGroup>\n  <ItemGroup>\n    <PackageReference Include="%s" Version="%s" />\n  </ItemGroup>\n</Project>\n' "$1" "$TFM" "${LOCK:+\n    <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>}" "$2" "$3" | sed 's/\\n/\n/'; }
dn() { (cd "$1" && shift && env -u NUGET_HTTP_CACHE_PATH DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false DOTNET_MULTILEVEL_LOOKUP=0 DOTNET_CLI_HOME="$W/home" HOME="$W/home" NUGET_PACKAGES="$F" NUGET_HTTP_CACHE_PATH="$W/http-cache" DOTNET_ROOT="$(dirname "$DN")" "$DN" "$@"); }
sp() { (cd "$P" && env HOME="$W/home" NUGET_PACKAGES="$F" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
row() {
  : > "$LOG"
  out=$(sp scan ${MODE:+--mode $MODE} --json --ecosystems nuget --api-url "http://127.0.0.1:$PORT" --api-token tok --org o 2>"$W/scan.err"); c=$?
  asked=$(grep -o 'pkg:nuget/[^"\\]*' "$LOG" | sort -u | tr '\n' ' ')
  n=$(printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("status=%s scannedPackages=%s lockfileOnly=%s" % (d.get("status"), d.get("scannedPackages"), d.get("lockfileOnlyPackages")))' 2>/dev/null || echo "no json")
  DLL=$(ls "$F"/newtonsoft.json/13.0.3/lib/net6.0/Newtonsoft.Json.dll 2>/dev/null)
  if [ -n "$DLL" ]; then
    before=$(sha256sum "$DLL" | cut -c1-12)
    python3 "$ROWS/agentproj/stage_bin.py" "$P" "20000008-0000-4008-8008-000000000008" "pkg:nuget/Newtonsoft.Json@13.0.3" "package/lib/net6.0/Newtonsoft.Json.dll" "$DLL" >/dev/null
    aout=$(sp apply --offline --json 2>"$W/apply.err"); ac=$?
    ast=$(printf '%s' "$aout" | python3 -c 'import json,sys
d=json.load(sys.stdin); print("status=%s %s" % (d.get("status"), "; ".join("%s %s" % (e.get("action"), e.get("errorCode") or "") for e in d.get("events", []))))' 2>/dev/null || echo "no json")
    after=$(sha256sum "$DLL" | cut -c1-12); [ "$before" = "$after" ] && dll=unpatched || dll=PATCHED
    reason=$(printf '%s' "$aout" | python3 -c 'import json,sys
d=json.load(sys.stdin); print(" | ".join(e.get("reason","") for e in d.get("events", []) if e.get("reason")))' 2>/dev/null)
  else ac=-; ast="(no Newtonsoft.Json 13.0.3 in the packages folder)"; dll=-; reason=; fi
  printf '%-40s restore: %s; assets: %s\n%-40s scan: exit=%s %s asked=[%s]\n%-40s apply --offline: exit=%s %s dll=%s %s\n' "$1" "$RST" "$(cd "$P" && find . -name project.assets.json | tr '\n' ' ')" "" "$c" "$n" "$asked" "" "$ac" "$ast" "$dll" "${reason:+reason: $reason}"
  [ -n "${KEEP:-}" ] && { mkdir -p "$KEEP/$1"; printf '%s' "$out" > "$KEEP/$1/scan.json"; cp "$W/scan.err" "$KEEP/$1/scan.err"; printf '%s' "${aout:-}" > "$KEEP/$1/apply.json"; cp "$LOG" "$KEEP/$1/api.log"; }
}
new() { P=$W/$1; F=$W/$1.pkgs; rm -rf "$P" "$F"; mkdir -p "$P" "$F"; RST=; }
rst() { o=$(dn "$1" restore 2>&1); RST="$RST$(basename "$1")=exit $?"; printf '%s\n' "$o" > "$W/restore.$(basename "$P").$(basename "$1").txt"; RST="$RST "; }
for kind in ${KINDS:-csproj proj notargets sub-csproj sub-proj sln-proj}; do
  case $kind in
    csproj) new only-csproj; body Microsoft.NET.Sdk Newtonsoft.Json 13.0.3 > "$P/tools.csproj"; rst "$P"; row "only tools.csproj at the root";;
    proj) new only-proj; body Microsoft.NET.Sdk Newtonsoft.Json 13.0.3 > "$P/tools.proj"; rst "$P"; row "only tools.proj at the root";;
    notargets) new only-notargets; body Microsoft.Build.NoTargets/3.7.56 Newtonsoft.Json 13.0.3 > "$P/build.proj"; rst "$P"; row "only build.proj (NoTargets) at the root";;
    sub-csproj) new sub-csproj; body Microsoft.NET.Sdk Serilog 3.1.1 > "$P/app.csproj"; mkdir "$P/tools"; body Microsoft.NET.Sdk Newtonsoft.Json 13.0.3 > "$P/tools/tools.csproj"; rst "$P/tools"; (cd "$P" && rm -rf obj); o=$(dn "$P" restore app.csproj 2>&1); RST="$RST app=exit $?"; row "app.csproj + tools/tools.csproj";;
    sub-proj) new sub-proj; body Microsoft.NET.Sdk Serilog 3.1.1 > "$P/app.csproj"; mkdir "$P/tools"; body Microsoft.NET.Sdk Newtonsoft.Json 13.0.3 > "$P/tools/tools.proj"; rst "$P/tools"; o=$(dn "$P" restore app.csproj 2>&1); RST="$RST app=exit $?"; row "app.csproj + tools/tools.proj";;
    sln-proj) new sln-proj; mkdir "$P/tools"; body Microsoft.NET.Sdk Newtonsoft.Json 13.0.3 > "$P/tools/tools.proj"; rst "$P/tools"; : > "$P/app.sln"; row "app.sln + tools/tools.proj";;
  esac
done

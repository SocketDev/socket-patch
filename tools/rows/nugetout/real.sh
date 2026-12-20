#!/bin/bash
# real.sh <work-dir> <cli>: the same question with the real .NET SDK 8
# (mcr.microsoft.com/dotnet/sdk:8.0 in Docker, no network). A one-class
# library `Vuln` 1.0.0 packed into a folder feed, an application that prints
# its marker and is built before the patch, and an agent record that
# replaces the library's assembly with a build whose marker is PATCHED!.
# Prints what the application prints, and what `apply`, `apply --check`
# and `vex` say, before and after `dotnet build`.
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; HERE=$(cd "$(dirname "$0")" && pwd)
rm -rf "$W"/{lib,libp,app,feed,pkgs,home,out}; mkdir -p "$W"/{lib,libp,app,feed,pkgs,home}
dn() { docker run --rm --network none -v "$W:$W" -e NUGET_PACKAGES="$W/pkgs" -e HOME="$W/home" -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 -w "$1" mcr.microsoft.com/dotnet/sdk:8.0 "${@:2}"; }
for d in lib libp; do
  cat > "$W/$d/Vuln.csproj" <<XML
<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><PackageId>Vuln</PackageId><AssemblyName>Vuln</AssemblyName><Version>1.0.0</Version></PropertyGroup></Project>
XML
done
echo 'namespace Vuln; public static class Marker { public static string Value => "ORIGINAL"; }' > "$W/lib/Marker.cs"
echo 'namespace Vuln; public static class Marker { public static string Value => "PATCHED!"; }' > "$W/libp/Marker.cs"
printf '<configuration><packageSources><clear /><add key="feed" value="%s" /></packageSources></configuration>\n' "$W/feed" > "$W/nuget.config"
cat > "$W/app/App.csproj" <<XML
<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Vuln" Version="1.0.0" /></ItemGroup></Project>
XML
echo 'System.Console.WriteLine("marker=" + Vuln.Marker.Value);' > "$W/app/Program.cs"
dn "$W/lib" dotnet pack -c Release -o "$W/feed" >"$W/pack.log" 2>&1 || { tail -5 "$W/pack.log"; exit 1; }
dn "$W/libp" dotnet build -c Release -o "$W/out" >"$W/buildp.log" 2>&1 || { tail -5 "$W/buildp.log"; exit 1; }
dn "$W/app" dotnet build >"$W/build1.log" 2>&1 || { tail -8 "$W/build1.log"; exit 1; }
dn "$W/app" dotnet publish -c Release >"$W/publish1.log" 2>&1 || { tail -8 "$W/publish1.log"; exit 1; }
DLL=$W/pkgs/vuln/1.0.0/lib/net8.0/Vuln.dll
python3 "$HERE/stage_file.py" "$W/app" 20000008-0000-4008-8008-000000000008 pkg:nuget/Vuln@1.0.0 package/lib/net8.0/Vuln.dll "$DLL" "$W/out/Vuln.dll" >/dev/null
sp() { (cd "$W/app" && env NUGET_PACKAGES="$W/pkgs" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$BIN" "$@"); }
short() { sed "s#$W/##g" | grep -v '^$' | cut -c1-620 | sed 's/^/    /'; }
runs() { echo "  \$ dotnet bin/Debug/net8.0/App.dll                -> $(dn "$W/app" dotnet bin/Debug/net8.0/App.dll 2>&1 | tail -1)"
         echo "  \$ dotnet bin/Release/net8.0/publish/App.dll      -> $(dn "$W/app" dotnet bin/Release/net8.0/publish/App.dll 2>&1 | tail -1)"; }
says() {
  out=$(sp apply --check --offline 2>&1); echo "  \$ socket-patch apply --check --offline   exit=$?"; printf '%s\n' "$out" | short | head -4
  v=$(sp vex --offline --product pkg:generic/app@1 -O - 2>"$W/vex.err"); c=$?
  echo "  \$ socket-patch vex --offline --product pkg:generic/app@1 -O -   exit=$c   $(printf '%s' "$v" | python3 -c 'import json,sys
try: print("; ".join(s["status"]+" "+s.get("justification","")+" "+s["vulnerability"].get("name","") for s in json.load(sys.stdin)["statements"]) or "no statement")
except Exception: print("no document")')"; short < "$W/vex.err" | head -6; }
echo "== built and published before the patch"; runs
out=$(sp apply --offline 2>&1); echo "  \$ socket-patch apply --offline   exit=$?"; printf '%s\n' "$out" | short | head -8
runs; says
echo "== after dotnet build (Debug) alone"
dn "$W/app" dotnet build >"$W/build2.log" 2>&1; runs; says
echo "== after dotnet publish -c Release too"
dn "$W/app" dotnet publish -c Release >"$W/publish2.log" 2>&1; runs
out=$(sp apply --offline 2>&1); echo "  \$ socket-patch apply --offline   exit=$?"; printf '%s\n' "$out" | short | head -6; says

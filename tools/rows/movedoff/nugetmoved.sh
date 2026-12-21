#!/bin/bash
# nugetmoved.sh <cli> <work>: the NuGet half of movedoff.sh in three shapes of one project that moved from
# Fx.Alpha 1.0.0 (patched, recorded) to 1.1.0: a packages.lock.json and a cold packages folder; the restore's
# obj/project.assets.json only (no lock file) and a cold folder; the lock and a warm folder that still holds
# the patched 1.0.0.
SP=$(realpath "$1"); W=$(realpath -m "$2"); rm -rf "$W"; mkdir -p "$W/home"
pkg() { d=$1/fx.alpha/$2; mkdir -p "$d/lib/net8.0"; printf 'fx.alpha license\n' > "$d/LICENSE.md"; printf 'MZ' > "$d/lib/net8.0/x.dll"
  printf '<?xml version="1.0"?><package><metadata><id>Fx.Alpha</id><version>%s</version></metadata></package>' "$2" > "$d/fx.alpha.nuspec"; }
proj() { mkdir -p "$1"; printf '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="Fx.Alpha" Version="1.1.0" /></ItemGroup></Project>' > "$1/app.csproj"; }
lock() { printf '{"version":1,"dependencies":{"net8.0":{"Fx.Alpha":{"type":"Direct","requested":"[1.1.0, )","resolved":"1.1.0","contentHash":"aGFzaA=="}}}}' > "$1/packages.lock.json"; }
assets() { mkdir -p "$1/obj"; printf '{"version":3,"targets":{"net8.0":{"Fx.Alpha/1.1.0":{"type":"package"}}},"libraries":{"Fx.Alpha/1.1.0":{"type":"package","path":"fx.alpha/1.1.0","files":["LICENSE.md"]}},"packageFolders":{"%s/":{}},"project":{"version":"1.0.0"}}' "$2" > "$1/obj/project.assets.json"; }
rec() { python3 - "$1" <<'P'
import hashlib, json, os, sys
proj = sys.argv[1]
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
before = b"fx.alpha license\n"; after = before + b"patched\n"
os.makedirs(f"{proj}/.socket/blobs", exist_ok=True)
for b in (before, after): open(f"{proj}/.socket/blobs/{gsha(b)}", "wb").write(b)
json.dump({"patches": {"pkg:nuget/Fx.Alpha@1.0.0": {"uuid": "11111111-1111-4111-8111-111111111111", "exportedAt": "2026-01-01T00:00:00Z",
    "files": {"LICENSE.md": {"beforeHash": gsha(before), "afterHash": gsha(after)}},
    "vulnerabilities": {"GHSA-aaaa-bbbb-cccc": {"cves": ["CVE-2026-0001"], "summary": "s", "severity": "high", "description": "d"}},
    "description": "row patch", "license": "MIT", "tier": "free"}}}, open(f"{proj}/.socket/manifest.json", "w"))
P
}
run() { (cd "$P" && env -i PATH="$PATH" HOME="$W/home" NUGET_PACKAGES="$N" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 CI=1 "$SP" "$@" > "$W/out.txt" 2> "$W/err.txt"; echo "    \$ socket-patch $*   -> exit $?")
  python3 - "$W/out.txt" <<'P'
import json, sys
e = json.load(open(sys.argv[1]))
print("      status:", e.get("status"), "| summary:", {k: v for k, v in (e.get("summary") or {}).items() if v})
for ev in e.get("events", []): print("      event:", ev.get("action"), ev.get("purl"), ev.get("errorCode"), "|", (ev.get("reason") or ev.get("error") or "")[:200])
P
}
echo "== a packages.lock.json that resolves 1.1.0; the packages folder holds 1.1.0 only"
P=$W/a/proj; N=$W/a/pk; proj "$P"; lock "$P"; pkg "$N" 1.1.0; rec "$P"; run apply --offline --json
echo "== no lock file; obj/project.assets.json (the restore) lists 1.1.0; the packages folder holds 1.1.0 only"
P=$W/b/proj; N=$W/b/pk; proj "$P"; assets "$P" "$N"; pkg "$N" 1.1.0; rec "$P"; run apply --offline --json
echo "== the lock resolves 1.1.0; the packages folder still holds 1.0.0 beside 1.1.0"
P=$W/c/proj; N=$W/c/pk; proj "$P"; lock "$P"; pkg "$N" 1.1.0; pkg "$N" 1.0.0; rec "$P"; run apply --offline --json; run apply --offline --json
echo "    [1.0.0/LICENSE.md: $(tr '\n' ' ' < $N/fx.alpha/1.0.0/LICENSE.md)| 1.1.0/LICENSE.md: $(tr '\n' ' ' < $N/fx.alpha/1.1.0/LICENSE.md)]"

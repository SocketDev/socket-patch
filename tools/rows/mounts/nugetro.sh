#!/bin/bash
# nugetro.sh <cli>: an agent `apply` over an already-patched NuGet package
# whose packages folder is on a read-only mount. Run as root on Linux (it
# calls `mount`). Files only: a packages folder with one extracted package,
# a project that locks it, and an offline record for one of its files.
set -e
SP=$(realpath "$1"); W=$(mktemp -d); P=$W/proj; N=$W/nuget/fx.alpha/1.0.0
mkdir -p "$P/.socket/blobs" "$N/lib/net8.0" "$W/home"
printf 'Fx.Alpha license\n' > "$N/LICENSE.md"
printf 'MZ dll' > "$N/lib/net8.0/Fx.dll"
printf '<?xml version="1.0"?><package><metadata><id>Fx.Alpha</id><version>1.0.0</version></metadata></package>' > "$N/fx.alpha.nuspec"
printf '{"version":2,"contentHash":"aGFzaA==","source":"https://api.nuget.org/v3/index.json"}' > "$N/.nupkg.metadata"
printf '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><RestorePackagesWithLockFile>true</RestorePackagesWithLockFile></PropertyGroup><ItemGroup><PackageReference Include="Fx.Alpha" Version="1.0.0" /></ItemGroup></Project>' > "$P/app.csproj"
printf '{"version":1,"dependencies":{"net8.0":{"Fx.Alpha":{"type":"Direct","requested":"[1.0.0, )","resolved":"1.0.0","contentHash":"aGFzaA=="}}}}' > "$P/packages.lock.json"
python3 - "$P" <<'EOF'
import hashlib, json, os, sys
root = sys.argv[1]
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
before, after = b"Fx.Alpha license\n", b"Fx.Alpha license (patched)\n"
for b in (before, after): open(os.path.join(root, ".socket/blobs", gsha(b)), "wb").write(b)
json.dump({"patches": {"pkg:nuget/Fx.Alpha@1.0.0": {"uuid": "11111111-1111-4111-8111-111111111111", "exportedAt": "2026-01-01T00:00:00Z",
    "files": {"LICENSE.md": {"beforeHash": gsha(before), "afterHash": gsha(after)}},
    "vulnerabilities": {"GHSA-aaaa-bbbb-cccc": {"cves": ["CVE-2026-0001"], "summary": "s", "severity": "high", "description": "d"}},
    "description": "row patch", "license": "MIT", "tier": "free"}}}, open(os.path.join(root, ".socket/manifest.json"), "w"))
EOF
run() { echo "\$ socket-patch $*"; (cd "$P" && env -i PATH="$PATH" HOME="$W/home" NUGET_PACKAGES="$W/nuget" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 "$SP" "$@" 2>&1 | sed "s#$W#<tmp>#g; s/^/    /"; echo "    (exit ${PIPESTATUS[0]})"); }
state() { echo "    [LICENSE.md: $(cat "$N/LICENSE.md"); .nupkg.metadata: $([ -e "$N/.nupkg.metadata" ] && echo present || echo absent)]"; }
echo "== the packages folder writable"; state
run apply --offline; state
run apply --offline
echo "== the packages folder on a read-only mount"
mount --bind "$W/nuget" "$W/nuget"; mount -o remount,ro,bind "$W/nuget"
trap 'umount -l "$W/nuget" 2>/dev/null; rm -rf "$W"' EXIT
run apply --offline; state
run apply --offline --json | grep -v '^    *"\(discovered\|downloaded\|updated\|removed\|verified\|rebuilt\|rolledBack\|bytesFreed\)"' | head -40
run apply --check --offline
run vex --product pkg:generic/app@1.0.0 2>/dev/null | grep -c '"status": "not_affected"' | sed 's/^/    vex statements not_affected: /'

#!/bin/bash
# movedoff.sh <cli> <work>: a project that moved off the version a manifest record patches, with a cold
# package cache (only the new version is installed), in agent mode: NuGet (packages.lock.json), Maven
# (pom.xml), Cargo (Cargo.lock) and gem (Gemfile.lock). One record, then two (one of them still current).
SP=$(realpath "$1"); W=$(realpath -m "$2"); rm -rf "$W"; mkdir -p "$W/home"
gsha() { python3 -c 'import hashlib,sys; b=open(sys.argv[1],"rb").read(); print(hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest())' "$1"; }
rec() { # rec <proj> <purl> <key> <before file>: add one record with its blobs
python3 - "$@" <<'P'
import hashlib, json, os, sys
proj, purl, key, path = sys.argv[1:5]
def gsha(b): return hashlib.sha256(b"blob %d\0" % len(b) + b).hexdigest()
before = open(path, "rb").read(); after = before + b"patched\n"
os.makedirs(f"{proj}/.socket/blobs", exist_ok=True)
for b in (before, after): open(f"{proj}/.socket/blobs/{gsha(b)}", "wb").write(b)
mp = f"{proj}/.socket/manifest.json"; man = json.load(open(mp)) if os.path.exists(mp) else {"patches": {}}
man["patches"][purl] = {"uuid": "11111111-1111-4111-8111-%012d" % (len(man["patches"]) + 1), "exportedAt": "2026-01-01T00:00:00Z",
    "files": {key: {"beforeHash": gsha(before), "afterHash": gsha(after)}},
    "vulnerabilities": {"GHSA-aaaa-bbbb-cccc": {"cves": ["CVE-2026-0001"], "summary": "s", "severity": "high", "description": "d"}},
    "description": "row patch", "license": "MIT", "tier": "free"}
json.dump(man, open(mp, "w"))
P
}
run() { local p=$1; shift; (cd "$p" && env -i PATH="$PATH" HOME="$W/home" ${EXTRA} SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 CI=1 "$SP" "$@" > "$W/out.txt" 2> "$W/err.txt"; echo "    \$ socket-patch $*   -> exit $?")
  if grep -q '^{' "$W/out.txt"; then python3 - "$W/out.txt" <<'P'
import json, sys
e = json.load(open(sys.argv[1]))
print("      status:", e.get("status"), "| summary:", {k: v for k, v in (e.get("summary") or {}).items() if v}, "| error:", (e.get("error") or {}).get("code"))
for ev in e.get("events", []): print("      event:", ev.get("action"), ev.get("purl"), ev.get("errorCode"), "|", (ev.get("reason") or ev.get("error") or "")[:330])
for w in e.get("warnings") or []: print("      warning:", w.get("code"), "|", str(w.get("detail"))[:330])
P
  else sed "s#$W#<W>#g; s/^/      /" "$W/out.txt" "$W/err.txt" | cut -c1-420 | head -14; fi; }
tmpf() { printf '%s' "$2" > "$W/$1"; echo "$W/$1"; }

echo "== NuGet: packages.lock.json resolves Fx.Alpha 1.1.0 (and Fx.Beta 2.0.0); the packages folder holds those only"
P=$W/nuget/proj; N=$W/nuget/pk; mkdir -p "$P"
for pv in fx.alpha/1.1.0 fx.beta/2.0.0; do d=$N/$pv; mkdir -p "$d/lib/net8.0"; id=$(dirname $pv); v=$(basename $pv)
  printf '%s license\n' "$id" > "$d/LICENSE.md"; printf 'MZ' > "$d/lib/net8.0/x.dll"
  printf '<?xml version="1.0"?><package><metadata><id>%s</id><version>%s</version></metadata></package>' "$id" "$v" > "$d/$id.nuspec"; done
printf '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><RestorePackagesWithLockFile>true</RestorePackagesWithLockFile></PropertyGroup><ItemGroup><PackageReference Include="Fx.Alpha" Version="1.1.0" /><PackageReference Include="Fx.Beta" Version="2.0.0" /></ItemGroup></Project>' > "$P/app.csproj"
printf '{"version":1,"dependencies":{"net8.0":{"Fx.Alpha":{"type":"Direct","requested":"[1.1.0, )","resolved":"1.1.0","contentHash":"aGFzaA=="},"Fx.Beta":{"type":"Direct","requested":"[2.0.0, )","resolved":"2.0.0","contentHash":"aGFzaA=="}}}}' > "$P/packages.lock.json"
rec "$P" pkg:nuget/Fx.Alpha@1.0.0 LICENSE.md "$(tmpf a 'fx.alpha license
')"
EXTRA="NUGET_PACKAGES=$N"
echo "  one record, for Fx.Alpha@1.0.0:"; run "$P" apply --offline --json; run "$P" apply --offline; run "$P" apply --check --offline --json
cp -r "$P/.socket" "$W/nuget/socket-one"
rec "$P" pkg:nuget/Fx.Beta@2.0.0 LICENSE.md "$N/fx.beta/2.0.0/LICENSE.md"
echo "  two records, Fx.Alpha@1.0.0 and Fx.Beta@2.0.0 (installed):"; run "$P" apply --offline --json
rm -rf "$P/.socket"; cp -r "$W/nuget/socket-one" "$P/.socket"
echo "  the remedy the stale rule names elsewhere:"; run "$P" scan --prune --dry-run --offline --json

echo "== Maven: pom.xml declares com.example:lib 2.1; the local repository holds 2.1 only"
P=$W/maven/proj; M=$W/maven/m2; d=$M/com/example/lib/2.1; mkdir -p "$P" "$d"
printf '<project><groupId>com.example</groupId><artifactId>lib</artifactId><version>2.1</version></project>\n' > "$d/lib-2.1.pom"; printf 'PK' > "$d/lib-2.1.jar"
printf '<project><modelVersion>4.0.0</modelVersion><groupId>com.x</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>com.example</groupId><artifactId>lib</artifactId><version>2.1</version></dependency></dependencies></project>\n' > "$P/pom.xml"
rec "$P" pkg:maven/com.example/lib@2.0 package/lib-2.0.pom "$(tmpf m '<project><groupId>com.example</groupId><artifactId>lib</artifactId><version>2.0</version></project>
')"
EXTRA="MAVEN_REPO_LOCAL=$M"
echo "  one record, for lib@2.0:"; run "$P" apply --offline --json; run "$P" apply --offline

echo "== Cargo: Cargo.lock resolves evil 1.1.0; the registry holds 1.1.0 only"
P=$W/cargo/proj; R=$P/.cargo/registry/src/index.crates.io-test/evil-1.1.0; mkdir -p "$R/src" "$P/src"
printf '[package]\nname = "evil"\nversion = "1.1.0"\n' > "$R/Cargo.toml"; printf 'pub fn f() {}\n' > "$R/src/lib.rs"; printf 'fn main() {}\n' > "$P/src/main.rs"
printf '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nevil = "1.1.0"\n' > "$P/Cargo.toml"
printf 'version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "evil",\n]\n\n[[package]]\nname = "evil"\nversion = "1.1.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "%064d"\n' 0 > "$P/Cargo.lock"
rec "$P" pkg:cargo/evil@1.0.0 src/lib.rs "$R/src/lib.rs"
EXTRA="CARGO_HOME=$P/.cargo"
echo "  one record, for evil@1.0.0:"; run "$P" apply --offline --json; run "$P" apply --offline

echo "== gem: Gemfile.lock resolves evil 1.1.0; vendor/bundle holds 1.1.0 only"
P=$W/gem/proj; H=$P/vendor/bundle/ruby/3.3.0; mkdir -p "$H/gems/evil-1.1.0/lib" "$H/specifications" "$P/.bundle"
printf 'module Evil; end\n' > "$H/gems/evil-1.1.0/lib/evil.rb"
printf 'Gem::Specification.new do |s|\n  s.name = "evil"\n  s.version = "1.1.0"\n  s.require_paths = ["lib"]\nend\n' > "$H/specifications/evil-1.1.0.gemspec"
printf 'source "https://rubygems.org"\ngem "evil", "1.1.0"\n' > "$P/Gemfile"
printf 'GEM\n  remote: https://rubygems.org/\n  specs:\n    evil (1.1.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  evil (= 1.1.0)\n\nBUNDLED WITH\n   2.5.22\n' > "$P/Gemfile.lock"
printf -- '---\nBUNDLE_PATH: "vendor/bundle"\n' > "$P/.bundle/config"
rec "$P" pkg:gem/evil@1.0.0 lib/evil.rb "$H/gems/evil-1.1.0/lib/evil.rb"
EXTRA=""
echo "  one record, for evil@1.0.0:"; run "$P" apply --offline --json; run "$P" apply --offline

#!/bin/bash
# mkvend.sh <dir> [flavor-of-second]: a project with two vendored versions of one
# npm package: 1.0.0 reverts (empty wiring), 2.0.0 carries an unknown flavor.
set -e
d=$1; rm -rf "$d"; mkdir -p "$d/.socket/vendor/npm"
U1=11111111-1111-4111-8111-111111111111; U2=22222222-2222-4222-8222-222222222222
for u in $U1 $U2; do mkdir -p "$d/.socket/vendor/npm/$u"; printf tgz > "$d/.socket/vendor/npm/$u/package.tgz"; done
cat > "$d/.socket/manifest.json" <<JSON
{
  "patches": {
    "pkg:npm/vpartial@1.0.0": {
      "uuid": "$U1", "exportedAt": "2024-01-01T00:00:00Z", "files": {},
      "vulnerabilities": {}, "description": "one", "license": "MIT", "tier": "free"
    },
    "pkg:npm/vpartial@2.0.0": {
      "uuid": "$U2", "exportedAt": "2024-01-02T00:00:00Z", "files": {},
      "vulnerabilities": {}, "description": "two", "license": "MIT", "tier": "free"
    }
  }
}
JSON
cat > "$d/.socket/vendor/state.json" <<JSON
{
  "version": 1,
  "entries": {
    "pkg:npm/vpartial@1.0.0": {
      "ecosystem": "npm", "basePurl": "pkg:npm/vpartial@1.0.0", "uuid": "$U1",
      "artifact": { "path": ".socket/vendor/npm/$U1/package.tgz" },
      "wiring": []
    },
    "pkg:npm/vpartial@2.0.0": {
      "ecosystem": "npm", "basePurl": "pkg:npm/vpartial@2.0.0", "uuid": "$U2",
      "flavor": "${2:-no-such-flavor}",
      "artifact": { "path": ".socket/vendor/npm/$U2/package.tgz" },
      "wiring": []
    }
  }
}
JSON
printf '{"name":"proj","version":"1.0.0"}\n' > "$d/package.json"

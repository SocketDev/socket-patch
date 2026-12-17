#!/bin/bash
# mk.sh <dir> [purl ...]: a project with a manifest holding the given patches.
set -e
d=$1; shift
mkdir -p "$d/.socket"
python3 - "$d" "$@" <<'PY'
import json, sys
d = sys.argv[1]
patches = {}
for purl in sys.argv[2:]:
    patches[purl] = {
        "uuid": "11111111-1111-4111-8111-111111111111",
        "exportedAt": "2024-01-01T00:00:00Z",
        "files": {"package/index.js": {"beforeHash": "a"*64, "afterHash": "b"*64}},
        "vulnerabilities": {"GHSA-aaaa-bbbb-cccc": {"cves": ["CVE-2024-1111"], "summary": "s", "severity": "high", "description": "d"}},
        "description": "test", "license": "MIT", "tier": "free",
    }
json.dump({"patches": patches}, open(f"{d}/.socket/manifest.json", "w"), indent=2)
PY

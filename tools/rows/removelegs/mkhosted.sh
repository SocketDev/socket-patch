#!/bin/bash
# mkhosted.sh <dir>: an npm lock with two hosted pins of one package (1.2.0 nested, 1.3.0 at the top), no manifest.
set -e
d=$1; rm -rf "$d"; mkdir -p "$d"
U=9f6b2c4e-1d3a-4f6b-8c2d-7e5a9b1c3d5f; V=8e5a1b3d-2c4f-4a6b-9d1e-6f4b8a0c2e4d
cat > "$d/package-lock.json" <<JSON
{
  "name": "hosted-fixture",
  "version": "0.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "hosted-fixture", "version": "0.0.0" },
    "node_modules/left-pad": {
      "name": "left-pad",
      "version": "1.3.0",
      "resolved": "https://patch.socket.dev/patch/npm/left-pad/1.3.0/$U/left-pad-1.3.0.tgz",
      "integrity": "sha512-PATCHED130=="
    },
    "node_modules/x/node_modules/left-pad": {
      "name": "left-pad",
      "version": "1.2.0",
      "resolved": "https://patch.socket.dev/patch/npm/left-pad/1.2.0/$V/left-pad-1.2.0.tgz",
      "integrity": "sha512-PATCHED120=="
    }
  }
}
JSON
printf '{"name":"hosted-fixture","version":"0.0.0"}\n' > "$d/package.json"

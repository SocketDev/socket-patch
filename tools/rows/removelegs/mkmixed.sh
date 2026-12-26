#!/bin/bash
# mkmixed.sh <dir>: an agent record (apkg 1.0.0, applied, before-blob deleted) beside one vendored entry (vpartial 1.0.0, empty wiring)
set -e
d=$1; rm -rf "$d"; mkdir -p "$d/node_modules/apkg" "$d/.socket/vendor/npm"
printf '{"name":"proj","version":"1.0.0","dependencies":{"apkg":"1.0.0"}}\n' > "$d/package.json"
printf '{"name":"apkg","version":"1.0.0"}\n' > "$d/node_modules/apkg/package.json"
printf 'module.exports = 1;\n' > "$d/node_modules/apkg/index.js"

#!/bin/bash
# row.sh <label> <pyproject [tool.uv] body or -> <uv.toml text or -> [parent uv.toml text or -]
# Prints where uv locks sp-foo-pkg from: the wired path source, or the registry (find-links) wheel.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
label=$1; tool=$2; uvtoml=$3; parent=${4:--}
W=$(mktemp -d "$HERE/w.XXXXXX")
mkdir -p "$W/home" "$W/top/proj/vendor"
python3 "$HERE/mkwheel.py" "$W/links" sp-foo-pkg 1.0.0 REGISTRY >/dev/null
python3 "$HERE/mkwheel.py" "$W/top/proj/vendor" sp-foo-pkg 1.0.0 PATCHED >/dev/null
P="$W/top/proj"
{
  printf '[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["sp-foo-pkg==1.0.0"]\n\n'
  if [ "$tool" != "-" ]; then printf '[tool.uv]\n%b\n\n' "$tool"; fi
  printf '[tool.uv.sources]\nsp-foo-pkg = { path = "vendor/sp_foo_pkg-1.0.0-py3-none-any.whl" }\n'
} > "$P/pyproject.toml"
[ "$uvtoml" != "-" ] && printf '%b' "$uvtoml" > "$P/uv.toml"
[ "$parent" != "-" ] && printf '%b' "$parent" > "$W/top/uv.toml"
out=$(cd "$P" && env -u UV_NO_SOURCES HOME="$W/home" XDG_CONFIG_HOME="$W/home/.config" UV_CACHE_DIR="$W/cache" UV_OFFLINE=1 \
      ${UV_BIN:-uv} lock --no-index --find-links "$W/links" ${UV_EXTRA:-} 2>&1); rc=$?
src=$(awk '/^name = "sp-foo-pkg"/{f=1} f&&/^source/{print; exit}' "$P/uv.lock" 2>/dev/null)
case "$src" in
  *path*) verdict="PATH (source honored)";;
  *registry*) verdict="REGISTRY (source ignored)";;
  *) verdict="no lock: $(printf '%s' "$out" | grep -iE 'error|warning' | head -2 | tr '\n' ' ' | cut -c1-200)";;
esac
warn=$(printf '%s' "$out" | grep -i 'warning' | head -1 | cut -c1-160)
printf '%-44s rc=%s  %s%s\n' "$label" "$rc" "$verdict" "${warn:+   [$warn]}"
[ -n "${KEEP:-}" ] && echo "  kept: $W" || rm -rf "$W"

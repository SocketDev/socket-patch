#!/bin/bash
# scriptrow.sh <label> <script [tool.uv] body or -> <project pyproject [tool.uv] body or - or NONE(no pyproject)> <uv.toml or -> [parent uv.toml or -]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
label=$1; stool=$2; ptool=$3; uvtoml=$4; parent=${5:--}
W=$(mktemp -d "$HERE/w.XXXXXX")
mkdir -p "$W/home" "$W/top/proj/vendor"
python3 "$HERE/mkwheel.py" "$W/links" sp-foo-pkg 1.0.0 REGISTRY >/dev/null
python3 "$HERE/mkwheel.py" "$W/top/proj/vendor" sp-foo-pkg 1.0.0 PATCHED >/dev/null
P="$W/top/proj"
if [ "$ptool" != "NONE" ]; then
  { printf '[project]\nname = "app"\nversion = "0.1.0"\nrequires-python = ">=3.9"\n\n'
    [ "$ptool" != "-" ] && printf '[tool.uv]\n%b\n' "$ptool"; } > "$P/pyproject.toml"
fi
{
  printf '# /// script\n# requires-python = ">=3.9"\n# dependencies = ["sp-foo-pkg==1.0.0"]\n#\n'
  if [ "$stool" != "-" ]; then printf '[tool.uv]\n%b\n' "$stool" | sed 's/^/# /; s/^# $/#/'; printf '#\n'; fi
  printf '# [tool.uv.sources]\n# sp-foo-pkg = { path = "vendor/sp_foo_pkg-1.0.0-py3-none-any.whl" }\n# ///\nprint("hi")\n'
} > "$P/tool.py"
[ "$uvtoml" != "-" ] && printf '%b' "$uvtoml" > "$P/uv.toml"
[ "$parent" != "-" ] && printf '%b' "$parent" > "$W/top/uv.toml"
out=$(cd "$P" && env -u UV_NO_SOURCES HOME="$W/home" XDG_CONFIG_HOME="$W/home/.config" UV_CACHE_DIR="$W/cache" UV_OFFLINE=1 \
      ${UV_BIN:-uv} lock --script tool.py --no-index --find-links "$W/links" 2>&1); rc=$?
src=$(awk '/^name = "sp-foo-pkg"/{f=1} f&&/^source/{print; exit}' "$P/tool.py.lock" 2>/dev/null)
case "$src" in
  *path*) verdict="PATH (source honored)";;
  *registry*) verdict="REGISTRY (source ignored)";;
  *) verdict="no lock: $(printf '%s' "$out" | grep -v NATIVE_TLS | head -3 | tr '\n' ' ' | cut -c1-220)";;
esac
printf '%-46s rc=%s  %s\n' "$label" "$rc" "$verdict"
[ -n "${KEEP:-}" ] && echo "  kept: $W" || rm -rf "$W"

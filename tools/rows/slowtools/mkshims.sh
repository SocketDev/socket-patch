#!/bin/sh
# mkshims.sh <dir> <log> <seconds> [name...]
# Fills <dir> with one wrapper per tool found on PATH: it appends "<name> <args>" to <log>,
# sleeps <seconds> (0: a log only, the control) and then runs the real tool. Put <dir> first on
# the PATH of the socket-patch under test, never on the PATH of the package manager steps.
# A probe of socket-patch is killed at 10 s (core `utils/process.rs`, PROBE_TIMEOUT), so 12 is
# a tool that works and is slower than the limit: a cold JVM, a version-manager shim that
# resolves or downloads the tool first, a loaded runner.
D="$1"; LOG="$2"; SECS="$3"; shift 3
[ $# -gt 0 ] || set -- git npm npx node pnpm yarn yarnpkg bun bunx corepack vlt python python3 python3.11 python3.12 pip pip3 uv uvx poetry pdm pipenv hatch pixi conda ruby gem bundle bundler composer php cargo rustc go dotnet nuget mvn mvnw gradle gradlew java javac sbt scala-cli cs coursier bazel bazelisk docker
mkdir -p "$D"
for n in "$@"; do
  real=$(command -v "$n" 2>/dev/null) || continue
  case "$real" in "$D"/*) continue;; esac
  { printf '#!/bin/sh\n'; printf 'printf "%%s %%s\\n" "%s" "$*" >> "%s"\n' "$n" "$LOG"
    [ "$SECS" != 0 ] && printf 'sleep %s\n' "$SECS"
    printf 'exec "%s" "$@"\n' "$real"; } > "$D/$n"
  chmod +x "$D/$n"
done
ls "$D" | tr '\n' ' '; echo

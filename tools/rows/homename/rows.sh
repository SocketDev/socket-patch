#!/bin/bash
# rows.sh <work-dir> <cli> <rows-dir>: real installs whose tool homes sit under a home
# directory with a non-ASCII name, then an agent-mode scan (the purls its batch asks about)
# and apply --offline / apply --check / vex / list / rollback --offline over a record staged
# with ../stage.py. Each row is compared with the same install under a plain home.
#   NAMES   home directory names, '|' separated (default: plain|jörg|ユーザー|josé maría)
#   ECOS    cargo go pypi-user pypi-venv gem-user npm composer maven (default: all)
#   WHERE   aside (the project on an ASCII path, default) or under (the project below the home)
set -u
W=$(mkdir -p "$1" && cd "$1" && pwd); BIN=$2; ROWS=$3
PORT=${PORT:-18611}; LOG=$W/api.log; : > "$LOG"
python3 "$(dirname "$0")/api.py" "$PORT" "$LOG" & API=$!; trap 'kill $API 2>/dev/null' EXIT; sleep 0.7
IFS='|' read -r -a NAMES <<< "${NAMES:-plain|jörg|ユーザー|josé maría}"
ECOS=${ECOS:-cargo go pypi-user pypi-venv gem-user npm composer maven}
WHERE=${WHERE:-aside}
U=a0000000-1111-4111-8111-000000000000
sp() { (cd "$P" && { [ -z "$XK" ] || export "$XK=$XV"; } && env HOME="$H" SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 NO_COLOR=1 CI=1 "$BIN" "$@"); }
js() { python3 -c 'import json,sys
try: d=json.load(sys.stdin)
except Exception as e: print("NOT JSON"); sys.exit()
ev=d.get("events") or []
print("status=%s%s%s" % (d.get("status"), (" scanned=%s" % d.get("scannedPackages")) if "scannedPackages" in d else "", (" [" + "; ".join("%s %s" % (e.get("action"), e.get("errorCode") or "") for e in ev) + "]") if ev else ""))'; }
row() { # row <eco> <purl> <key> <installed file>
  local eco=$1 purl=$2 key=$3 f=$4
  : > "$LOG"
  out=$(sp scan --json --ecosystems "${eco%%-*}" --api-url "http://127.0.0.1:$PORT" --api-token tok --org o 2>"$W/err.txt"); c=$?
  asked=$(sort -u "$LOG" | grep -c .); has=$(grep -c -x -F "$purl" "$LOG")
  pn=$(grep -c 'panicked' "$W/err.txt")
  printf '  %-10s scan: exit=%s %s asked=%s names-the-package=%s panics=%s\n' "$eco" "$c" "$(printf '%s' "$out" | js)" "$asked" "$([ "$has" -gt 0 ] && echo yes || echo NO)" "$pn"
  [ -f "$f" ] || { printf '  %-10s (no installed file: %s)\n' "$eco" "$f"; return; }
  chmod u+w "$f" 2>/dev/null; before=$(sha256sum "$f" | cut -c1-12)
  rm -rf "$P/.socket"; python3 "$ROWS/stage.py" "$P" "$U=$purl=$key=$f=\n// socket-patched\n" > /dev/null
  for cmd in "apply --offline --json" "apply --check --offline --json" "vex --json --output vex.json --product pkg:generic/app@1" "list --json" "rollback --offline --json" ; do
    o=$(sp $cmd 2>"$W/err.txt"); c=$?; pn=$(grep -c 'panicked' "$W/err.txt")
    now=$(sha256sum "$f" | cut -c1-12); [ "$now" = "$before" ] && st=original || st=PATCHED
    extra=
    case $cmd in vex*) extra=" vex=$(python3 -c 'import json,sys
try:
  d=json.load(open(sys.argv[1])); print(",".join(sorted(set(s.get("status","?") for s in d.get("statements",[])))) or "no-statements")
except Exception as e: print("no-document")' "$P/vex.json")"; rm -f "$P/vex.json";; esac
    printf '  %-10s %-32s exit=%s %s file=%s%s%s\n' "$eco" "$cmd" "$c" "$(printf '%s' "$o" | js)" "$st" "$extra" "$([ "$pn" -gt 0 ] && echo " PANIC")"
  done
}
i=0
for name in "${NAMES[@]}"; do
  H="$W/h/$name"; mkdir -p "$H"
  if [ "$WHERE" = under ]; then PR="$H/src"; else PR="$W/p/$i"; fi
  i=$((i+1)); echo "== home: $name   (projects: $PR)"
  for eco in $ECOS; do
    P="$PR/$eco"; rm -rf "$P"; mkdir -p "$P"; XK=; XV=; L="$W/install.$i.$eco.log"
    case $eco in
      cargo)
        mkdir -p "$P/src"; printf '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ncfg-if = "=1.0.0"\n' > "$P/Cargo.toml"; echo 'fn main() {}' > "$P/src/main.rs"
        (cd "$P" && HOME="$H" cargo fetch > "$L" 2>&1) || echo "  cargo fetch failed"
        f=$(ls -d "$H"/.cargo/registry/src/*/cfg-if-1.0.0/src/lib.rs 2>/dev/null | head -1)
        row cargo "pkg:cargo/cfg-if@1.0.0" "src/lib.rs" "${f:-/nonexistent}";;
      go)
        printf 'module example.com/app\n\ngo 1.21\n\nrequire github.com/pkg/errors v0.9.1\n' > "$P/go.mod"
        printf 'package main\n\nimport "github.com/pkg/errors"\n\nfunc main() { _ = errors.New("x") }\n' > "$P/main.go"
        (cd "$P" && HOME="$H" GOFLAGS=-mod=mod go mod download > "$L" 2>&1; HOME="$H" GOFLAGS=-mod=mod go mod tidy >> "$L" 2>&1) || echo "  go mod failed"
        row go "pkg:golang/github.com/pkg/errors@v0.9.1" "errors.go" "$H/go/pkg/mod/github.com/pkg/errors@v0.9.1/errors.go";;
      pypi-user)
        printf 'six==1.17.0\n' > "$P/requirements.txt"
        (cd "$P" && HOME="$H" python3 -m pip install --user --ignore-installed --no-warn-script-location --break-system-packages -q six==1.17.0 > "$L" 2>&1) || echo "  pip --user failed"
        f=$(ls "$H"/.local/lib/python3*/site-packages/six.py 2>/dev/null | head -1)
        row pypi-user "pkg:pypi/six@1.17.0" "six.py" "${f:-/nonexistent}";;
      pypi-venv)
        printf 'six==1.17.0\n' > "$P/requirements.txt"
        (HOME="$H" python3 -m venv "$H/.virtualenvs/app" > "$L" 2>&1 && HOME="$H" "$H/.virtualenvs/app/bin/python" -m pip install -q six==1.17.0 >> "$L" 2>&1) || echo "  venv failed"
        f=$(ls "$H"/.virtualenvs/app/lib/python3*/site-packages/six.py 2>/dev/null | head -1)
        XK=VIRTUAL_ENV; XV="$H/.virtualenvs/app"
        row pypi-venv "pkg:pypi/six@1.17.0" "six.py" "${f:-/nonexistent}";;
      gem-user)
        printf 'source "https://rubygems.org"\ngem "rack", "3.1.8"\n' > "$P/Gemfile"
        (cd "$P" && HOME="$H" gem install --user-install --no-document rack -v 3.1.8 > "$L" 2>&1) || echo "  gem install failed"
        g=$(ls -d "$H"/.local/share/gem/ruby/*/gems/rack-3.1.8 "$H"/.gem/ruby/*/gems/rack-3.1.8 2>/dev/null | head -1)
        (cd "$P" && HOME="$H" bundle lock >> "$L" 2>&1)
        row gem-user "pkg:gem/rack@3.1.8" "package/lib/rack/version.rb" "${g:-/nonexistent}/lib/rack/version.rb";;
      npm)
        printf '{"name":"app","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}\n' > "$P/package.json"
        (cd "$P" && HOME="$H" npm install --no-audit --no-fund > "$L" 2>&1) || echo "  npm install failed"
        row npm "pkg:npm/left-pad@1.3.0" "package/index.js" "$P/node_modules/left-pad/index.js";;
      composer)
        printf '{"require":{"psr/log":"3.0.2"}}\n' > "$P/composer.json"
        (cd "$P" && HOME="$H" COMPOSER_HOME="$H/.config/composer" composer install --no-interaction --no-progress > "$L" 2>&1) || echo "  composer install failed"
        row composer "pkg:composer/psr/log@3.0.2" "src/LoggerInterface.php" "$P/vendor/psr/log/src/LoggerInterface.php";;
      maven)
        cat > "$P/pom.xml" <<'POM'
<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version>
  <dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.14.0</version></dependency></dependencies>
</project>
POM
        case $name in *" "*) echo "  maven      (skipped: MAVEN_OPTS cannot carry a space)"; continue;; esac
        XK=MAVEN_OPTS; XV="-Duser.home=$H"
        (cd "$P" && HOME="$H" MAVEN_OPTS="-Duser.home=$H" mvn -q -B dependency:resolve > "$L" 2>&1) || echo "  mvn failed"
        row maven "pkg:maven/org.apache.commons/commons-lang3@3.14.0" "-" "/nonexistent";;
    esac
  done
done

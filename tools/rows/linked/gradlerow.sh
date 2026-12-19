#!/bin/bash
# gradlerow.sh <work-dir> <shape>: a hosted Gradle scan and rollback in
# `app`, beside a sibling project of the same repository that a hosted scan
# has already pinned. ROWS_HOME holds `sp-main`, `bench-main` and
# fx/gradle.serve.log, the output of
#   bench-main serve gradle/hosted --bin $ROWS_HOME/sp-main --scale 0.02 --work-dir $ROWS_HOME/fx/gradle
#   real       app has a .socket of its own (the control)
#   gradle     app/.socket/gradle -> ../../other-app/.socket/gradle
#   dotsocket  app/.socket -> ../other-app/.socket
# GRADLE=1 also runs `gradle help --offline` in the sibling at the end.
set -uo pipefail
S=${ROWS_HOME:?a work directory}; BIN=$S/${BIN:-sp-main}; d=$1; shape=${2:-gradle}
P=$S/fx/gradle/gradle-hosted/work/project
envpart=$(tail -1 "$S/fx/gradle.serve.log" | sed -E 's# [^ =]+ scan .*$##')
rm -rf "$d"; mkdir -p "$d/repo/app" "$d/repo/other-app"; d=$(cd "$d" && pwd)
for a in app other-app; do (cd "$P" && tar cf - --exclude=.git .) | (cd "$d/repo/$a" && tar xf -); done
(cd "$d/repo" && git init -q .)
run() { eval "$envpart GIT_CEILING_DIRECTORIES=$d \"$BIN\" $2 --cwd $d/repo/$1" 2>&1; }
snap() { (cd "$d/repo/other-app" && find . \( -type f -o -type l \) -not -path './src/*' | sort | while read -r f; do echo "$f $(sha256sum < "$f" | cut -c1-12)"; done); }
echo "\$ (other-app) socket-patch scan --mode hosted --yes"; run other-app "scan --mode hosted --yes" | sed '/^$/d; s/^/  /' | tail -4
case $shape in
  real) ;;
  gradle) mkdir -p "$d/repo/app/.socket"; ln -s ../../other-app/.socket/gradle "$d/repo/app/.socket/gradle" ;;
  dotsocket) ln -s ../other-app/.socket "$d/repo/app/.socket" ;;
esac
snap > "$d/other.before"
for cmd in "scan --mode hosted --yes" "rollback --yes"; do
  out=$(run app "$cmd"); code=$?
  echo "\$ (app) socket-patch $cmd        (exit $code)"; echo "$out" | sed '/^$/d; s/^/  /' | tail -6
  snap > "$d/other.now"
  if diff -q "$d/other.before" "$d/other.now" >/dev/null; then echo "  the sibling: unchanged"; else echo "  the sibling:"; diff "$d/other.before" "$d/other.now" | grep '^[<>]' | sed 's/^/    /'; fi
done
echo "the sibling's settings.gradle: $(tail -1 "$d/repo/other-app/settings.gradle")"
if [ "${GRADLE:-}" = 1 ]; then
  (cd "$d/repo/other-app" && GRADLE_USER_HOME=$S/gradle-home timeout 170 gradle help --offline --no-daemon -q > "$d/gradle.txt" 2>&1; echo "\$ (other-app) gradle help --offline        (exit $?)"); grep -A2 'What went wrong' "$d/gradle.txt" | sed 's/^/  /' | cut -c1-200
fi

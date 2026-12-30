#!/bin/bash
# gradle_rows.sh <fx dir> <cli> <work dir>: a Gradle project whose script ends inside `apply from:`.
# The init-script row writes into the FIXTURE's home (work/home) and moves the file out after:
# run nothing else on the gradle fixture meanwhile (see the README).
# <fx dir> holds gradle.serve.log and gradle/ of
#   socket-patch-bench serve gradle/hosted --bin <cli> --scale 0.02 --work-dir <fx dir>/gradle
# (still running: it is the patch API). Each row starts from a fresh copy of the fixture's
# project (BASE=pinned: of the project after one hosted scan), changes one script, and runs
# the commands in order on that copy. Printed per command: the exit status, and "panic" with
# the site when stderr holds one.
set -u
FX=$1; BIN=$2; W=$(mkdir -p "$3" && cd "$3" && pwd)
line=$(tail -1 "$FX/gradle.serve.log"); envpart=$(printf '%s' "$line" | sed -E 's# [^ =]+ scan .*$##')
PR=$FX/gradle/gradle-hosted/pristine/project; HOMEDIR=$FX/gradle/gradle-hosted/work/home
sp() { (cd "$P" && eval "$envpart \"\$BIN\" \"\$@\" --cwd \"\$P\"") ; }
fresh() { P=$W/p; chmod -R u+w "$P" 2>/dev/null; python3 -c 'import shutil,sys; shutil.rmtree(sys.argv[1], ignore_errors=True); shutil.copytree(sys.argv[2], sys.argv[1], symlinks=True)' "$P" "$PR"
  if [ "${BASE:-fresh}" = pinned ]; then sp scan --json >/dev/null 2>&1; fi; }
cmds() { # the commands, one cell each
  local out=""
  for c in "scan --json --dry-run" "scan --json" "vex --product pkg:generic/bench@1" "list --json" "apply --check --json" "repair --json" "rollback --yes --json" "vendor --check --json"; do
    sp $c >"$W/out" 2>"$W/err"; code=$?
    site=$(grep -o 'panicked at [^ ]*' "$W/err" | head -1 | sed 's#panicked at crates/socket-patch-core/src/##')
    out="$out  [${c%% --*}$(echo "$c" | grep -o -- '--dry-run\|--check' | head -1 | sed 's/^/ /'): $code${site:+ panic $site}]"
  done
  printf '%s\n' "$out"
}
row() { printf '%-58s' "$1"; cmds; }
fresh; row "control"
fresh; printf 'apply from:' >> "$P/settings.gradle"; row "settings.gradle ends 'apply from:' (no newline)"
fresh; printf 'apply from:\n' >> "$P/settings.gradle"; row "settings.gradle ends 'apply from:\\n'"
fresh; printf 'apply from: // TODO the shared script\n' >> "$P/settings.gradle"; row "settings.gradle ends 'apply from: // TODO ...'"
fresh; printf 'apply from: /* later */\n\n' >> "$P/settings.gradle"; row "settings.gradle ends 'apply from: /* later */'"
fresh; printf 'apply from:\n' >> "$P/build.gradle"; row "build.gradle ends 'apply from:\\n'"
fresh; printf 'apply(from:\n' >> "$P/build.gradle"; row "build.gradle ends 'apply(from:\\n'"
fresh; printf 'apply from:\nrootProject.name = "x"\n' >> "$P/settings.gradle"; row "'apply from:' then another statement (not at the end)"
fresh; printf 'apply from: "gradle/extra.gradle"\n' >> "$P/build.gradle"; mkdir -p "$P/gradle"; printf '// shared\napply from:\n' > "$P/gradle/extra.gradle"; row "an applied script (gradle/extra.gradle) ends so"
fresh; rm -f "$P/settings.gradle"; printf 'rootProject.name = "bench-app"\napply(from =\n' > "$P/settings.gradle.kts"; row "settings.gradle.kts ends 'apply(from ='"
fresh; rm -f "$P/settings.gradle"; printf 'rootProject.name = "bench-app"\napply(from = )\n' > "$P/settings.gradle.kts"; row "settings.gradle.kts ends 'apply(from = )'"
fresh; mkdir -p "$HOMEDIR/.gradle/init.d"; printf 'apply from:\n' > "$HOMEDIR/.gradle/init.d/corp.gradle"; row "~/.gradle/init.d/corp.gradle is 'apply from:\\n'"; mv "$HOMEDIR/.gradle/init.d/corp.gradle" "$W/corp.gradle.moved"; rmdir "$HOMEDIR/.gradle/init.d" 2>/dev/null
fresh; row "control again"

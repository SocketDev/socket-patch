#!/bin/bash
# usage: run.sh <repo> <vlt version> <vlt.js> <out dir> <suite> [test filter]
# One real-vlt suite of the repository, as ci.yml's e2e vlt rows run it, on any vlt release.
# Build first:  cargo test -p socket-patch-cli --test e2e_vendor_vlt_build --test e2e_redirect_vlt_build \
#                 --test mode_migration_vlt --test e2e_safety_vlt --no-run
# <vlt.js> is what scripts/install-vlt.sh <version> <prefix> prints. Prints the result line, the failed tests and
# the VLT-LEG counts (ran / skip:<reason>); the whole output is <out dir>/<suite>-<version>.log.
REPO=$1; V=$2; JS=$3; OUT=$4; SUITE=$5; FILTER=${6:-vlt_pinned_matrix}
BIN=$(ls -t $REPO/target/debug/deps/$SUITE-* | grep -v '\.d$' | head -1); mkdir -p $OUT; LOG=$OUT/$SUITE-$V.log
cd $REPO/crates/socket-patch-cli
SOCKET_PATCH_VLT_E2E_JS=$JS SOCKET_PATCH_VLT_E2E_VERSION=$V SOCKET_PATCH_VLT_E2E_REQUIRED=1 LANG=C LC_ALL=C \
  SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 $BIN --include-ignored $FILTER > $LOG 2>&1
echo "$SUITE on vlt $V: exit $?; $(grep '^test result' $LOG | cut -c1-110)"
grep -E '^test .* (FAILED|failed)$' $LOG | sed 's/^/  /' | head -60
echo "  legs: $(grep -o 'VLT-LEG [^ ]* [^ ]* [^ ]* [^ ]* [a-z]*' $LOG | awk '{print $6}' | sort | uniq -c | tr '\n' ' ')"

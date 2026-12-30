#!/bin/bash
# usage: run.sh <repo> <uv version> <uv binary> <out dir> [hosted|vendored ...]
# The repository's two real-uv suites as scripts/uv-vex-matrix.sh runs them, from prebuilt test binaries, on any uv
# release (the script's default list ends at 0.12.17). Build first:
#   cargo test -p socket-patch-cli --test e2e_redirect_uv_build --test e2e_vendor_pypi_build --no-run
# A uv release: uv pip install --target <dir> uv==<version>   (<dir>/bin/uv)
# Prints each suite's result line, its failed tests and the UV-VEX result counts; logs are <out dir>/<suite>-<v>.log.
REPO=$1; V=$2; UVBIN=$3; OUT=$4; shift 4; WHAT=${*:-hosted vendored}; mkdir -p $OUT
one() { local suite=$1 sel=$2; shift 2; local BIN=$(ls -t $REPO/target/debug/deps/$suite-* | grep -v '\.d$' | head -1) LOG=$OUT/$suite-$V.log
  (cd $REPO/crates/socket-patch-cli && SOCKET_PATCH_UV_E2E_BIN=$UVBIN SOCKET_PATCH_UV_E2E_VERSION=$V SOCKET_PATCH_UV_E2E_REQUIRED=1 \
    SOCKET_PATCH_UV_E2E_PYTHON=${UV_E2E_PYTHON:-} SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 $BIN "$@" $sel --nocapture --test-threads=4 > $LOG 2>&1)
  echo "$suite on uv $V: exit $?; $(grep '^test result' $LOG | cut -c1-110)"
  grep -E '^test .* FAILED$|^    [a-z_:0-9]+$' $LOG | sort -u | sed 's/^/  /' | head -40
  echo "  UV-VEX results: $(grep -o 'UV-VEX .*result=[A-Za-z/]*' $LOG | sed 's/.*result=//' | sort | uniq -c | tr '\n' ' ')"; }
for w in $WHAT; do case $w in
  hosted) one e2e_redirect_uv_build --ignored hosted_ ;;
  vendored) one e2e_vendor_pypi_build --include-ignored uv_ vendored_ ;;
esac; done

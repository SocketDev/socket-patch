#!/bin/sh
# rubyimage.sh <test-binary> [args]: one of the repository's test binaries inside a
# Ruby image (IMAGE, default ruby:4.0), with the image's own GEM_HOME and
# BUNDLE_APP_CONFIG unset so that the gems go where a plain Ruby install puts them.
# REPO is the checkout (default: the working directory), mounted at its own path
# because the test binary holds the CLI's absolute path. BV is the image's Bundler
# (`docker run --rm ruby:4.0 bundle -v`): the suite fails on another one.
# Needs `dockerd` running; the proxy and its CA bundle are handed through.
REPO=${REPO:-$PWD}; IMAGE=${IMAGE:-ruby:4.0}
CA=${SSL_CERT_FILE:+-v $(dirname "$SSL_CERT_FILE"):$(dirname "$SSL_CERT_FILE"):ro}
exec docker run --rm --network host -v "$REPO:$REPO" $CA \
  -e HTTPS_PROXY -e https_proxy -e NO_PROXY -e no_proxy -e SSL_CERT_FILE -e CURL_CA_BUNDLE -e GIT_SSL_CAINFO \
  -e SOCKET_PATCH_BUNDLER_E2E_VERSION=${BV:-4.0.20} -e SOCKET_PATCH_BUNDLER_E2E_REQUIRED=1 -e SOCKET_TELEMETRY_DISABLED=1 \
  -e CARGO_MANIFEST_DIR="$REPO/crates/socket-patch-cli" -w "$REPO/crates/socket-patch-cli" \
  "$IMAGE" env -u GEM_HOME -u BUNDLE_APP_CONFIG -u BUNDLE_SILENCE_ROOT_WARNING "$@"

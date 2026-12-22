#!/bin/bash
# Make a real-Bazel fixture of the repository runnable in the cloud sandbox,
# in the working tree only (never commit the result):
#   rc.sh on  <repo> <fixture dir under tests/fixtures/bazel, e.g. rules_jvm_external>
#   rc.sh off <repo> <fixture dir>
# `on` appends two lines to every .bazelrc of the fixture (and makes
# common/.bazelrc when the fixture has none): the JVM trust store that holds
# the session proxy's CA (the harness runs Bazel with --nosystem_rc, so the
# managed block of /etc/bazel.bazelrc is not read), and the registry's
# GitHub mirror (bcr.bazel.build is outside the session's network).
set -euo pipefail
mode=$1; repo=$2; fx=$repo/crates/socket-patch-cli/tests/fixtures/bazel/$3
[ -d "$fx" ] || { echo "no fixture $fx" >&2; exit 2; }
if [ "$mode" = off ]; then
  git -C "$repo" checkout -- "crates/socket-patch-cli/tests/fixtures/bazel/$3"
  git -C "$repo" clean -fdq -- "crates/socket-patch-cli/tests/fixtures/bazel/$3"
  exit 0
fi
rcs=$(find "$fx" -name .bazelrc)
[ -n "$rcs" ] || { rcs=$fx/bzlmod/common/.bazelrc; : > "$rcs"; }
for rc in $rcs; do
  grep -q 'bazelhere' "$rc" && continue
  cat >> "$rc" <<'RC'
# bazelhere: local to the cloud sandbox, not for a commit
startup --host_jvm_args=-Djavax.net.ssl.trustStore=/etc/ssl/certs/java/cacerts --host_jvm_args=-Djavax.net.ssl.trustStoreType=JKS
common --registry=https://raw.githubusercontent.com/bazelbuild/bazel-central-registry/main/
RC
  # A fixture that names a remote JDK: the JDK of the machine instead (the
  # remote JDK's host is outside the session's network). The toolchain
  # label is the canonical one of Bazel 8 and 9; era e7 is not covered.
  if grep -q remotejdk "$rc" && [ "${rc#*/e7/}" = "$rc" ]; then
    cat >> "$rc" <<'RC'
build --java_language_version=21 --java_runtime_version=local_jdk
build --tool_java_language_version=21 --tool_java_runtime_version=local_jdk
build --extra_toolchains=@@rules_java++toolchains+local_jdk//:all
RC
  fi
  echo "edited $rc"
done

#!/bin/bash
# nonroot.sh <repo> <test executable> [test-binary args]: one test executable as CI's kind of user
# (uid 1000, gid 1000, one supplementary group), with a clean environment. The scratchpad is
# root-only, so HOME and TMPDIR sit under <repo>/target/nr (inside the checkout: tests that look
# above their project then find this repository; run main the same way and subtract).
REPO=$1; EXE=$2; shift 2
mkdir -p "$REPO/target/nr/tmp" "$REPO/target/nr/home"; chown -R 1000:1000 "$REPO/target/nr"
case "$(basename "$EXE")" in socket_patch_core-*) crate=socket-patch-core;; *) crate=socket-patch-cli;; esac
cd "$REPO/crates/$crate" && exec setpriv --reuid 1000 --regid 1000 --groups 1001 env -i \
  PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME="$REPO/target/nr/home" TMPDIR="$REPO/target/nr/tmp" \
  NO_PROXY=127.0.0.1,localhost SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 \
  CARGO_MANIFEST_DIR="$REPO/crates/$crate" LLVM_PROFILE_FILE=/dev/null "$EXE" "$@"

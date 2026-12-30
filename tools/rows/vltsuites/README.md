# The repository's real-vlt suites on any vlt release (L1620; entry 12-30 17Z)

`vlt-compatibility.yml` (the nightly canary on `vlt@latest`) has been
disabled in the repository's Actions settings since 2026-10-09, and
`ci.yml` pins 1.2.0 and older, so nothing runs the suites on a new vlt.

    cargo test -p socket-patch-cli --test e2e_vendor_vlt_build --test e2e_redirect_vlt_build \
        --test mode_migration_vlt --test e2e_safety_vlt --test e2e_vlt --no-run        (about 2 minutes)
    js=$(scripts/install-vlt.sh 1.10.1 <prefix> | tail -1)
    run.sh <repo> 1.10.1 $js <out dir> e2e_vendor_vlt_build                            (11 s; the others 3 to 12 s)

`run.sh` sets what `ci.yml`'s vlt rows set and prints the result line, the
failed tests and the `VLT-LEG` counts. The upgrade legs of
`mode_migration_vlt` need `SOCKET_PATCH_VLT_E2E_UPGRADE_JS` and
`_UPGRADE_VERSION` in the environment and a base release with another lock
grammar (1.0.0-rc.14); from 1.2.0 they skip (`no-grammar-upgrade`).

12-30, vlt 1.10.1, Linux, Node 22: vendored 34 pass (32 legs ran), hosted 38
(37), migration 14 (12; both upgrade legs ran from rc.14), safety 10 (7),
agent 9 (9).

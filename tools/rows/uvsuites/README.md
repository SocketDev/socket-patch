# The repository's two real-uv suites on any uv release (L1621; entry 12-30 17Z)

`scripts/uv-vex-matrix.sh` runs them through `cargo test`; its default list
ends at 0.12.17. `run.sh` runs the prebuilt test binaries the same way.

    cargo test -p socket-patch-cli --test e2e_redirect_uv_build --test e2e_vendor_pypi_build --no-run
    uv pip install --target <dir> uv==0.14.0
    run.sh <repo> 0.14.0 <dir>/bin/uv <out dir> hosted

12-30: hosted on uv 0.14.0, 6 of 9; the three single-dependency lanes fail
at the undo with `hosted_restore_refused` (lock revision 5). That is #2533,
and the 12-21 entry holds the same rows for 0.13.17 and 0.14.0. uv 0.12.17
writes revision 3; 0.13.0, 0.13.17 and 0.14.0 write 5.

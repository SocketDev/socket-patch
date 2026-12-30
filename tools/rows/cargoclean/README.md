# The `cargo clean -p <crate>` remedy and the profiles a project builds (#3140; entry 12-30 07Z)

`cargo_build_cache_stale` (three warnings of `utils/cargo_build_cache.rs`)
ends "Run `cargo clean -p <crate>` for: …". That command clears the `dev`
profile of the host layout alone.

`release.sh <work-dir> <cli> <tools/rows> [template|immutable]` (a fresh
work dir per run; a `CARGO_HOME` of its own; run it outside the
repository, whose toolchain pin is older): real `hex` 0.4.3, a binary that
prints `ab` from the unpatched crate and `AB` from the patched one, both
profiles built before the patch, `apply --offline`, the remedy as
printed, both builds, `apply --check`, `vex`, then `cargo clean -p hex
--release` and the release build. `template`: a `build.build-dir` with
`{workspace-path-hash}`. `immutable`: the release fingerprint directory
made undeletable (`chattr +i`; not run on 12-30).

On 585a105, cargo 1.100.1, `template`: after `cargo clean -p hex` the
debug binary prints `AB` and the release binary `ab` (hex is not
recompiled); the check is in sync and `vex` attests `not_affected`. After
`cargo clean -p hex --release` the release binary prints `AB`.

cargo alone: a project built plain, with `--target <host triple>` and
with `--release --target <host triple>` keeps the two triple copies after
`cargo clean -p <crate>`; each needs its own `--target` and `--release`.

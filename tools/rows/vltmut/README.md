# Mutants of the vendored vlt backend's gates (L1622; entry 12-30 17Z)

`mutate.py <crates/socket-patch-core/src>` applies 24 mutants to a clean
tree (`mutants.diff` is the result on 585a105), each behind
`crate::zzmut(<n>)`: `SPMUT=<n>` turns one on, unset is `main`'s code. The
numbers are in the script's docstring.

    python3 mutate.py crates/socket-patch-core/src
    cargo build -p socket-patch-cli                               (1 minute after a warm build)
    cargo test -p socket-patch-core --lib --no-run                (2 m 30 s)
    run.sh <repo> <core test binary> 1.10.1 <vlt.js> <out dir> 0 $(seq 1 24)      (15 s a mutant)
    git checkout -- crates

`run.sh` runs core's 189 unit tests of the backend and the 48 tests of
`e2e_vendor_vlt_build` (built before the mutation; it starts
`target/debug/socket-patch`) under each number.

12-30: the control passes; 23 are killed (19 by unit tests alone, 4 by both);
mutant 12 survives both and the whole core unit suite (9,698): with
`preinstall` dropped from `vlt_build_steps` nothing fails. No CLI test names
`vendor_vlt_build_scripts_unsupported`.

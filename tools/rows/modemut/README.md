# Mutants of the file-mode rule

`mutate.py <crates/socket-patch-core/src>` applies 22 edits to a clean
tree: a helper and 21 mutants, each behind `crate::zz_mut(<n>)`, so one
build serves every mutant:
`ZZ_MUT=<n> <test binary>` turns one on, and with the variable unset the
code is `main`'s. Build the core unit tests once (`cargo test -p
socket-patch-core --lib --no-run`), copy the binary aside, and run it from
`crates/socket-patch-core` once per number; then the same for the CLI
(`cargo test -p socket-patch-cli --lib --no-run`). `git checkout -- crates`
afterwards.

The numbers are in the script's comments. On 585a105, 13 die in the core
suite and 8 pass both suites (14, 16, 20, 21, 22, 23, 25, 30): entry
12-19 21Z.

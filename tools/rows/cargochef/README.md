# cargochef: Cargo's Docker dependency layers after a scan

Rows for #2489's comment of 01-01 (L1704). `cargo install cargo-chef
--locked --root <dir>` (0.1.79), `<dir>/bin` on `PATH`.

- `rows.sh <new-work-dir> <cli> <direct|transitive>` with
  `REPO=<repository>` (for `../undofail/drive.sh`): `smallvec` 1.6.0 as a
  direct dependency, or `cfg-if` 1.0.0 under `log` 0.4.14. Per state
  (before, vendored, vendored with `.socket/vendor` copied, the user's own
  path `[patch]`): `cargo chef prepare`, `cargo chef cook` over the recipe
  alone on an empty cargo home, the project copied over it and `cargo build
  --locked`; and the hand-written layer (`Cargo.toml` and `Cargo.lock`, a
  stub `src/main.rs`, `cargo build --locked`).
- `hosted.sh <new-work-dir> <hosted project>`: the same layers over the
  checkout `../auditrows/hold.patch` holds open, without and with
  `.cargo/config.toml`.

01-01 03Z, `main` 585a105, cargo 1.100.1: vendored, both layers exit 101
("patch location … does not contain packages matching") and pass with
`.socket/vendor` copied; the control fails the same way. Hosted, the
hand-written layer exits 101 ("registry index was not found in any
configuration") without `.cargo/config.toml`; cargo-chef's recipe carries
that file and passes. The final copy uses `tar`: the sandbox has no `cpio`.

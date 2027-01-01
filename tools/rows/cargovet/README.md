# cargovet: `cargo vet` before and after a scan pins a crate

Rows for #3123's comment of 01-01 (L1703). `cargo install cargo-vet
--locked --root <dir>` (0.10.5, about two minutes), `<dir>/bin` on `PATH`.

- `rows.sh <new-work-dir> <cli>` with `REPO=<repository>`: `smallvec`
  1.6.0, `cargo vet init`, then `cargo vet` and `cargo vet --locked` before
  the scan, after an agent `apply --offline`, in the control (the user's own
  path `[patch]` of the untouched crate) and after `vendor` through
  `../undofail/drive.sh` (build its `scratch_drive` test target first).
  Without `REPO` the vendored row is skipped.
- `remedy.sh <label> <pinned project> <cargo home> [<cli>]`: the policy
  entries cargo-vet asks for, each on a copy: `audit-as-crates-io = false`,
  `= true`, `cargo vet regenerate audit-as-crates-io`, and with a cli the
  same entries left in place after `vendor --revert`.
- The hosted row: `../auditrows/hold.patch` holds the hosted Cargo suite's
  project and registry open; copy the fresh checkout and its cargo home,
  copy a `supply-chain/` from the first project, run both forms with
  `CARGO_HOME` on the copy, then `remedy.sh hosted <copy> <home copy>`.

01-01 03Z, `main` 585a105, cargo 1.100.1: after `vendor` and after a
hosted scan, `cargo vet` exits 255 ("Some non-crates.io-fetched packages
match published crates.io versions") and `cargo vet --locked` exits 0
("Vetting Succeeded (because you have no third-party dependencies)"). The
control does the same. Either policy value passes while pinned; after the
undo every form of the entry fails both commands until it is removed.

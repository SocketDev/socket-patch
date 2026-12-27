# cargorevendor: a `cargo vendor` tree under agent mode

Rows for the 12-27 21Z entry (L1456 to L1460). Agent mode patches the
crate inside the directory source a project's cargo config names and
brings `.cargo-checksum.json` in line. These rows ask what happens when
cargo writes the tree again, when the project is a workspace, when the
tree holds two releases or versioned directories, and what the undo
leaves.

Each script takes `<cli> <new work dir>` (it refuses a directory that
exists: a row with `rm -rf` is refused here), uses a `CARGO_HOME` of
its own, real `hex` from crates.io and `../cargovendor/cargoapi.py` as
the patch API. The patch swaps hex's lower-case table for the
upper-case one, so the app prints `AB` built from the patched crate and
`ab` from the published one.

- `revendor.sh`: the patch, `apply --check`, `vex`; then `cargo vendor`
  again, and the check, `vex`, `apply`, the check.
- `wsvendor.sh`: a workspace with `vendor/` and the config at its root;
  `scan --mode agent` from the root and from a member, with no git and
  with a checkout rooted at the workspace; the build, the check, `vex`.
  The member is made with `cargo new --vcs none`. Plain `cargo new`
  makes the member a repository of its own, the config is then above
  the repository root, and the scan reads nothing (#3042's layout).
- `vendorshapes.sh`: two releases of one crate (`vendor/hex` and
  `vendor/hex-0.3.2`, the patch for 0.3.2) and `cargo vendor
  --versioned-dirs`; the patch, the build, the check, `rollback`, then
  `diff -r` of `vendor/` against a copy made before the patch.

12-27 21Z, `main` 585a105, cargo 1.93.1:
- After `cargo vendor` the copy holds the published bytes, `apply
  --check` exits 1 ("patch not applied"), `vex` exits 1 and omits the
  crate (`not_applied`), `apply` patches it again and `vex` attests.
  Cargo compiles nothing after the re-vendor, so the old build still
  prints `AB` until the crate is compiled again (`cargo clean -p hex`).
- All four workspace rows patch `vendor/hex`, leave the registry copy
  alone and print `AB`; `.socket/` is written at `--cwd`.
- Both shapes patch the one directory of the release; the other
  release is untouched (`ab AB`, `AB ab`).
- `rollback` restores the source file and the checksum row, and the
  build prints `ab`. `.cargo-checksum.json` stays in the indented form
  `apply` wrote (1503 bytes on one line before, 1610 bytes and 21
  newlines after; the same JSON value). That is #416, closed as not
  planned on 10-08.

Run by hand that day: `remove <purl>` in the first project (the source
file and the row restored, `ab`; the file's bytes were not compared).

## 12-27 23Z: the config shapes, the undo, a git crate (L1462 to L1465)

- `vendorpaths.sh <cli> <new work dir> <shape>`: the tree named another
  way. `third_party` (its own path), `home` (an absolute path in
  `$CARGO_HOME/config.toml` alone), `legacy` (`.cargo/config`), `both`
  (`.cargo/config` beside a `config.toml` with no replacement: cargo
  reads the legacy one). All four patch the tree copy, leave the
  registry copy alone, print `AB`, pass the check, attest and roll
  back.
- `revendor_undo.sh <cli> <new work dir>`: after `cargo vendor` wrote
  the published bytes back, `rollback`, `rollback --preserve-state`,
  `remove <purl>`, `rollback --dry-run` and `rollback --json`. Each
  says "already original", leaves `vendor/` byte for byte as cargo
  wrote it (`diff -r`), and keeps or drops the record as asked.
- `vendorgit.sh <cli> <new work dir> <same|changed>` (`MIXED=1` adds a
  crates.io crate): `hex` 0.4.3 from a local git fork, vendored. On
  `main` 585a105 the fork is taken for the crates.io crate: #3114.
  The remedy rows of that issue were run by hand in its project
  (`cargo build`, the scan again, `scan --mode vendored`, `cargo
  vendor` and `apply`), with `../cargovendor/cargoapi.py` started
  again on the published `src/lib.rs`.

Start a stand-in API as `python3 cargoapi.py … & APIPID=$!` on a line
of its own: after `a && b && python3 … &` the whole list runs in the
background and the variables set in it are lost.

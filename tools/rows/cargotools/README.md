# Tools installed with `cargo install` before a global Cargo apply

The Cargo twin of `../gotools/` (#3000). `apply -g` patches the crate in
`$CARGO_HOME/registry/src`; a tool in `$CARGO_HOME/bin` built earlier keeps
the unpatched crate, and no run says so.

- `row.sh <work-dir> <cli>`: a `CARGO_HOME` of its own, a tool that prints
  `hex::encode([0xab])` with real `hex` 0.4.3, and a record that swaps the
  crate's lower-case table for an upper-case one, so a binary prints `ab`
  or `AB` by the source it was built from. `apply -g`, `apply --check -g`,
  `vex -g`, a reinstall from the same checkout, and one into a new target
  directory.

12-20 01Z: no warning, in sync, `not_affected`, and the tool prints `ab`.
`cargo install --path . --force` reuses the checkout's `target/` and still
prints `ab`; a new target directory gives `AB`.

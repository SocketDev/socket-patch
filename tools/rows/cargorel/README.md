# A relative `CARGO_HOME` (L1684, entry 12-31 19Z)

cargo joins a relative `CARGO_HOME` to its own working directory, so a
project fetched from its root with `CARGO_HOME=.cargo-home` keeps its
registry under `<project>/.cargo-home`. Core `utils/cargo_home.rs` takes
the value as it is, which resolves against the process's directory.

`rows.sh <work> <cli>`: real `hex` 0.4.3, an offline record
(`../stage.py`), `apply --offline` with an absolute and a relative
`CARGO_HOME`, started in the project and from its parent with `--cwd`.

12-31 19Z on 585a105, cargo 1.100.1: three rows patch the registry copy.
Relative and `--cwd` from the parent: exit 1, "matched no installed
package … run `cargo fetch` first", nothing written. It fails closed, a
cargo started beside socket-patch would read the same directory, and the
contract does not say which directory a relative variable is taken
against. Not filed.

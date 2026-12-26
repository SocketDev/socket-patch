# pnpmsfx: pnpm's side-effects cache and a patched package pnpm builds

Rows for #3102 (entry 12-26 23Z). After pnpm runs a package's build script it records every file
of the package directory that differs from the published one in its store, and installs those
files wherever the release is installed again. Agent `apply` writes into that directory. A build
after the patch records the patched file.

- `sfxrow.sh <work dir> <cli> <rebuild|approve> [pnpm version]`: project A (`bufferutil` 4.0.8),
  an agent record staged with `../stage.py`, `apply`, then the build (`pnpm rebuild`, or the
  approval added after the first install), the store's entry, a second project B on the same
  store, and A after `rollback` and a clean reinstall. `APPROVE=none` for pnpm 9 and earlier,
  `APPROVE=allow` for `allowBuilds` (pnpm 12). A version runs as `npx -y pnpm@<version>`.
- `newer.sh <that work dir> <cli> [pnpm version]`: a newer patch of the release recorded over
  what the store installs: `apply`, `apply --check`, `vex`, `rollback`, the remedy `rollback`
  prints, and the sequence that clears the store.

On `main` (585a105), pnpm 9.15.9, 10.28.0 and 12.31.0: B ends with the patched line, A has it
again after `rollback` and a reinstall, and the newer patch fails `apply`, `apply --check`, `vex`
and `rollback` (exit 1 each). pnpm 12 keeps its index in `store/v11/index.db` (SQLite, `data` is
MessagePack): read it with Python's `sqlite3` and look for `added` after the side-effects key.

Settings in the patched project (pnpm 10.28.0): `side-effects-cache=false` (`.npmrc`) or
`sideEffectsCache: false` (workspace file) keeps the file out of the store;
`side-effects-cache-readonly=true` does not (`rebuild` still records it). With the real hook
(`"postinstall": "<cli> apply --offline --silent"`): a build approved before the first install
runs before the hook and is clean; one approved afterwards is not.

Hosted mode: `../hapi.py … esbuild@0.21.5=lib/main.js`, a project with
`onlyBuiltDependencies: [esbuild]` installed on the upstream build first (its entry holds
`added: bin/esbuild`), a second one locked, pinned by a hosted scan and installed from the same
store. The patched build has an index of its own and both projects keep their own file.

Each row names its store with `--store-dir`; never run these on the machine's default store.

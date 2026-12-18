# A pnpm dependency by specifier (#2526, #2945)

What real pnpm does with a vendored `name@version` override, per specifier
of a direct dependency. Start `../hapi.py 8473 <log> left-pad@1.3.0` first
(add `vue@2.7.16=dist/vue.runtime.common.js` for the `v2-latest` row).
Install a pnpm release with `npm i pnpm@<v>` and pass its
`node_modules/.bin/pnpm`.

- `../specrows.py <socket-patch> <pnpm> http://127.0.0.1:8473 <work-dir> [spec ...]`:
  one project per specifier of `left-pad`; the lock's specifier and version,
  `scan --mode vendored` (`ROW_MODE=hosted` for hosted mode), then
  `pnpm install --frozen-lockfile` with an empty store in a fresh checkout
  and in place. pnpm 7 and 8 bind a `file:` override to the project's path,
  so only the in-place column means anything there. Run it with two
  binaries and diff the tables.
- `sides.sh <label> <socket-patch> <pnpm>` (`ROWS_HOME`): a workspace with a
  tag in one member, the project's own bare-name pin over a tag, and a
  hosted project that vendored mode then takes over (dry, wet) and ejects.
- `vendored_before.sh <label> <socket-patch> <pnpm>` (`ROWS_HOME/sp-main`,
  a second `hapi.py` with `HAPI_SEED=1` on 8474): a project an older build
  vendored over a tag, then `vendor --check`, a rescan, a newer patch and
  `vendor --revert`.
- `port.js` and `exhaustive.js`: `override_applies` and what it calls,
  ported to JavaScript, against `semver.validRange` and `intersects` of
  five node-semver releases over 1.1 million one-word specifiers. Install
  the releases beside the scripts first:
  `npm i s738@npm:semver@7.3.8 s754@npm:semver@7.5.4 s763@npm:semver@7.6.3 s772@npm:semver@7.7.2 s786@npm:semver@7.8.6`.
  A word the rule calls a tag must never be a range to any release, and
  one it calls `*` must be `*` to all. Keep the port in step with
  `formats/pnpm/version.rs` before trusting a run. pnpm 10.28.0 bundles
  semver 7.7.2.

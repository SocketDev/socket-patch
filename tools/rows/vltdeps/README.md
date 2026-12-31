# vlt and a patch that changes its package's dependencies (#2980's vlt rows; L1662, L1663, L1666)

#2980 ran npm, pnpm, Bun and both Yarns and listed vlt as not run. A patch
can rewrite its package's own `package.json`; these rows ask real vlt what
it installs then, in each mode, and what the undo and a newer patch do
after vlt has answered. `../hapi.py` is the patch service (`HAPI_DEPS`
merges into the patched `package.json`'s dependencies, `null` drops one).

    npm i --no-save --prefix <dir> vlt@<version>      # vlt.js is <dir>/node_modules/vlt/vlt.js

- `rows.sh <cli> <work> <vlt.js>` (vendored; `PORT`, `DEPS`, `WATCH`,
  `REMEDY=update|install`, `STOP=1`, `VLT_JSON`): the scan, `vlt ci` in a
  fresh clone of its commit, the reinstall, `vendor --check`, a second
  scan, `vlt ci` in a clone of that commit, each undo from a copy of it
  (against the pre-scan commit; then `vlt ci` and `vlt install`), a newer
  patch. `STOP=1` ends after the first `vlt ci` (for a pass over releases).
- `hosted.sh <cli> <work> <vlt.js>` (`PORT`, `DEPS`, `MARK`, `WATCH`):
  the hosted pin, `vlt ci` and `vlt install` in fresh clones, `vex`, a
  second scan, `rollback`.
- `agent.sh <cli> <work> <vlt.js>` (`DEPS`, `LINE`): an offline record
  (`../depmanifest/stage_dep.py`), `apply --offline`, `vex --offline`,
  `vlt install` and `vlt ci` on copies, `rollback --offline`.

`DEPS`: `'{"is-number":"^7.0.0"}'` moves a range, `'{"ms":"2.1.3"}'` adds
a dependency, `'{"is-number":null}'` drops one, `'{}'` is the control.
vlt 1.2.0 to 1.10.0 need `VLT_JSON='{"config":{"registries":{"npm":
"https://registry.npmjs.org/"}}}'`. Give each row its own port. Rows in
parallel take about 90 seconds.

On 585a105 (12-31 11Z; Linux, root, a debug build):

- **Vendored.** The scan exits 0 in every shape. `vlt ci` on its commit:
  exit 0 on 1.5.0 to 1.10.0 (the recorded edges are installed, so
  `is-number@6.0.0` under a package that declares `^7.0.0`), exit 1 on
  1.10.1 ("Lockfile is out of sync with package.json"). On 1.10.1 a plain
  `vlt install` re-resolves the vendored node and rewrites the lock, the
  same bytes `vlt update` writes; on 1.5.0 only `vlt update` does. After
  that: a moved range, every undo exits 0 and the registry node keeps the
  moved edge (no install returns it); a dropped dependency, no undo runs
  (`vendor --revert` exits 0 and keeps everything, `rollback` and `remove`
  exit 1); an added dependency, the undo is byte for byte and a newer
  patch fails with `vendor_wiring_unknown`. The control passes each step.
- **Hosted.** 1.10.1 and an added dependency: `vlt ci` and `vlt install`
  both exit 1 ("depends on ms, which is missing from vlt-lock.json"), so
  nothing installs until `rollback`; vlt's advice (`vlt update is-odd`)
  returns the entry to the registry. 1.5.0: both exit 0, `Cannot find
  module 'ms'`. A moved range: both exit 0, the old release stays.
- **Agent.** 1.10.1 gives what 1.5.0 and the four tools of #2980's agent
  comment give: `apply` exits 0, the load fails, `vex --offline` attests,
  `vlt install` changes nothing, `vlt ci` puts the upstream copy back.

Caveats: the stand-in changes `package.json` and prepends one line to
`index.js`, so a dropped-dependency patch still asks for the dependency
and does not load. vlt 1.2.0's `vlt ci` asks a host this sandbox cannot
resolve and fails here for that reason.

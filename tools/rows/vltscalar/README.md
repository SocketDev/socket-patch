# A vlt lock with a `registry` setting alone, on vlt 1.8 and later (#3149; L1667 to L1669)

Core `patch/redirect/vlt.rs` (`is_scalar_registry_ignored`) calls a lock
with a scalar `options.registry` and no `registries.npm` one that vlt
1.0.0-rc.7 to rc.29 ignore: the hosted scan warns
`redirect_vlt_scalar_registry_ignored`, and neither the scan's `--vex` nor
a lock-only `vex` attests its pins. vlt 1.8.0 gained a built-in default
registry (`https://registry.vlt.io/upstream/npm/`) and accepts `registry`
alone again; it writes that lock and installs from it.

    npm i --no-save --prefix <dir>/v<version> vlt@<version>

- `lockopts.sh <dir> <work>` (`VERS`, `HOWS`, `REGISTRY`): what each release
  writes under the lock's `options` for seven ways of naming the registry.
- `row.sh <cli> <work> <vlt.js> <label> <vlt.json text|-> [vlt args]`
  (`PORT`, `TOOLS`): the hosted scan with `--vex`, `vex` in a fresh clone
  with nothing installed, `vlt ci` in a fresh clone and `vex` after it,
  then `rollback` and the lock against the pre-scan commit.
- `extras.sh <cli> <work> <vlt.js>`: a plain human scan, a second scan with
  `--vex`, then `registries.npm` added beside `registry`, `vlt install`
  and the scan again.
- `vendored.sh <cli> <work> <vlt.js>`: the same project in vendored mode.

`TOOLS` is the directory that holds `hapi.py` (default `..`). Give each row
its own port; four in parallel take about a minute.

On 585a105 (12-31 13Z; Linux, root, a debug build):

- `registry` alone installs on 1.0.4 and on 1.8.0 to 1.10.1 (`options:
  {"registry": "<url>"}`, ids `~https_c++<host>+~name@version`); 1.0.8 to
  1.7.0 answer `Missing npm registry configuration`. 1.0.0-rc.29 writes the
  same `options` and ids for a registry other than the default, so the lock
  cannot tell the releases apart.
- 1.8.0, 1.9.0, 1.10.0, 1.10.1 with `registry` alone (`vlt.json`,
  `--registry=`, a mirror host): `scan --mode hosted --vex` exits 1
  (`no_applicable_patches`, `applied: 1`, the lock rewritten, no document);
  a lock-only `vex` exits 1; `vlt ci` in a fresh clone exits 0 with the
  patched file; `vex` then exits 0 with one statement. `registries.npm`
  alone and both keys: exit 0 and one statement at every step.
- With `registries.npm` added and a reinstall the lock records both keys
  and the scan with `--vex` exits 0.
- Vendored mode passes every step. `rollback` restores the lock byte for
  byte on `registry.npmjs.org`. With `registry.yarnpkg.com` (either key) the
  undone lock holds `https://registry.yarnpkg.com/…tgz` where vlt had
  written the version document's `https://registry.npmjs.org/…tgz`: core
  `upstream/npm.rs` reads that host as the default registry and
  `upstream/vlt.rs` then writes the conventional URL on the node's base.
  `vlt ci` of that lock exits 0.

Caveats: with no registry setting, 1.8.0 and later ask `registry.vlt.io`,
which this sandbox does not reach, so a default-config project was not
built. vlt 1.0.4's `vlt ci` fails here on a fetch, with and without the pin.
The release candidates read `{"config": {...}}` in `vlt.json`, and write
no `options.registry` when the URL is the default one.

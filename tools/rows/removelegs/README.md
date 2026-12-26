# What `remove` leaves and reports when its vendored or hosted leg fails (#2942; entry 12-26 09Z)

`remove <name>` matches every version of a package. These rows ask what the run did and what
its `--json` envelope says when one version's vendored revert or hosted restore fails, beside
`rollback <name>` and the plain output. `../removepartial/` asks the same of the agent leg.

Hand-made trees (seconds, no network):

- `mkvend.sh <dir> [flavor]`: two vendored npm entries of one package with manifest records
  and empty wiring; the 2.0.0 entry carries a flavor no build reverts, so its revert fails
  closed. Run `remove vpartial --json --yes --offline`, `rollback vpartial …`,
  `vendor --revert …` on fresh copies.
- `mkhosted.sh <dir>`: an npm lock with two hosted pins of `left-pad` (1.3.0 at the top, 1.2.0
  nested), no manifest. With `reg.py <port> left-pad@1.2.0` as the registry
  (`SOCKET_NPM_REGISTRY=http://127.0.0.1:<port>/npm`) one pin restores and the other is
  refused; name both releases for the control.
- `reg.py <port> <name>@<version>...`: a registry stand-in that answers the named releases
  with a made-up integrity and 404s the rest.

Real trees (npm 10.9.9; `ms` 2.1.3 and `debug` 2.6.9, which brings `ms` 2.0.0):

- Vendored: `../stage.py <project> <uuid>=pkg:npm/ms@<v>=package/index.js=<installed file>=<suffix>`
  for both, then `vendor --json --offline` through the scratch driver of entry 12-12 19Z
  (`SCRATCH_PROJ`, `SCRATCH_ARGS='vendor|--json|--offline'`; never commit the driver). The
  failure: `chattr +i` on one artifact tarball (undo with `chattr -R -i` before deleting the
  copy). For the mixed tree, stage and vendor 2.1.3 alone, then stage 2.0.0 and
  `apply --offline`.
- Hosted: `../hapi.py <port> <log> ms@2.0.0 ms@2.1.3`, then
  `scan --mode hosted --yes --api-url http://127.0.0.1:<port> --api-token tok --org o
  --patch-server-url http://127.0.0.1:<port>`. Every later command needs the same four flags:
  without `--patch-server-url` the pins are not seen as hosted ("No patches in this project").
  The failure: `regfail.py <port> 503 ms@2.1.3` as `SOCKET_NPM_REGISTRY` (no `/npm` suffix):
  it forwards every other lookup to the public registry.
- `vstate.sh`: one line on a vendored npm project (records, ledger entries, artifacts, lock
  entries wired to `.socket/vendor`). Run it inside the project.

12-26 on 585a105. Vendored, hosted and mixed: `remove <name> --json` prints `events: []` and a
summary of zeros after it reverted or restored the other version; the plain run names what it
undid, and `rollback <name> --json` is `partialFailure` with a `rolledBack` and a `failed`
event. A failed vendored revert leaves its own entry half undone (lock entry restored;
artifact, ledger entry and record kept), in `remove`, `rollback` and `vendor --revert` alike.
`vex`, `apply --check` and `vendor --check` report the state that is left. The same `remove`
again, once the cause is gone, finishes (the vendored lock is then the pre-vendor lock byte
for byte). On a committed hosted lock the printed `git checkout -- package-lock.json` puts
every pin back (#2540).

Mixed trees (hand-made, seconds; entry 12-26 11Z):

- `mkmixed.sh <dir>`: an npm project with one installed package (`apkg` 1.0.0) and nothing
  else. Stage its record with `../stage.py <dir> <uuid>=pkg:npm/apkg@1.0.0=package/index.js=<dir>/node_modules/apkg/index.js='\n// patched\n'`,
  run `apply --offline --yes`, and delete the first blob `stage.py` prints for the gate rows.
- `addlegs.sh <dir> [vendored] [hosted]`: adds a vendored entry (`vpartial` 1.0.0, empty
  wiring, with its manifest record) and/or a lock with one hosted pin (`left-pad` 1.3.0).
  The pin restores against `reg.py <port> left-pad@1.3.0`.
- `mstate.sh <dir>`: one line on such a tree (records, ledger entries, artifacts, hosted pins,
  the agent file, blobs).
- Ledger-only: `mkvend.sh <dir>`, then delete `<dir>/.socket/manifest.json` (what
  `scan --mode vendored` leaves).

12-26 11Z on 585a105. `rollback` whose before-blob gate aborts (offline, or the blob download
fails) still runs its vendored and hosted legs and reports each (`rolledBack`, or
`hosted_restore_refused` offline); it keeps every manifest record, as the contract says, and
the same command finishes once the blob is back. `remove` and `rollback` over an agent record
beside a hosted pin report what they did. The ledger-only `remove` has the manifest path's
empty envelope (#2942).

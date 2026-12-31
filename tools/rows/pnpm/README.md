# pnpm rows against real pnpm

Shell rows for vendored and hosted mode on a project locked by a real pnpm,
with `../hapi.py` as the patch service. Set `ROWS_HOME` to a work directory
that holds `sp-main` (the built binary; `sp-old` too for `dif.sh`). Install
a pnpm release with `npm i pnpm@<v>` and pass its `node_modules/.bin/pnpm`.

- `mk.sh <label> <pnpm> <workspace-yaml-body>` (`-` for no workspace file:
  pnpm 7 and 8 then lock a single package, which is all the 5.4 and 6.0
  backend takes): a project (`chalk@4.1.2`,
  `ms@^2.1.3`) under `$ROWS_HOME/tar/<label>`, with its lock and a copy of
  the pre-scan files. `'lockfile:\n  integrityTarget: tar\n'` gives a
  tar-integrity lock; add `  format: v13` for a 13.0 lock on pnpm 12.
- `row.sh <label> <pnpm> <vendored|hosted>` (`PORT`, a running `hapi.py`):
  the scan, a frozen install in a fresh copy with an empty store, a relock,
  a second scan, `vendor --check`, the undo compared byte for byte.
  Hosted `vex` runs in the fresh copy with the API flags (a pin has no
  local record). A workspace body with `blockExoticSubdeps`, `trustPolicy`,
  `minimumReleaseAge`, `strictDepBuilds` and `verifyDepsBeforeRun` passes
  both modes on pnpm 10.28 (entry 12-18 23Z).
- `bump.sh <label> <pnpm>` (`MOVE=<pkg@version>`, `WD`): vendored, then
  `pnpm add $MOVE`; the frozen install, `vendor --check`, the re-scan, the
  undo against the same change made to the unpatched project (#2924).
- `seq.sh <label> <pnpm> <port> <pkg>...` (`PKGS2`, `TAG`): starts its own
  `hapi.py`; vendored, a newer patch of the same releases (`PKGS2` limits
  which), then `vendor --revert`, `rollback` and `remove`, and what each
  leaves (#2926).
- `undo.sh <label> <seq-dir> <port> <pkg>...` (`BINS`, default `sp-main
  sp-fix`; `DEP`, `PARENT`): after `seq.sh`, each undo from its
  `proj-at-newer` with every binary: `rollback`, `remove` of the
  dependency, `remove` of the dependent first (#2960), the leftovers of a
  first `vendor --revert`, a dry run; a frozen install after each. `PN` is
  the pnpm of those installs; `INPLACE=1` runs in the seq directory's own
  `proj` (a 5.4 or 6.0 lock holds the override as an absolute path).
- `addsince.sh <label> <pnpm> <port>` (`PKG`, `ADD`, `BINS`, `NONEWER`, `SETTLE`,
  `INPLACE`): a vendored transitive dependency, then `pnpm add` of the same
  release, then each undo against the same add on the unpatched project
  (#2961). `SETTLE=1` runs the plain `pnpm install` that moves the new
  dependency onto the tarball; without `NONEWER=1` a newer patch follows
  (#2962). pnpm 9 needs `ADD='-w has-flag@4.0.0'`.
- `addhosted.sh <label> <pnpm> <port>` (`PKG`, `ADD`, `BINS`, `SETTLE`): the
  hosted twin of `addsince.sh`: a hosted pin of a transitive dependency,
  `pnpm add` of the same release, `vex`, a re-scan, `rollback` and `remove`
  against the same add on the unpatched project. pnpm 10 drops the pin on
  the add, so nothing is left to undo but `trustLockfile: true` (#2764).
- `dif.sh <label> <vendored|hosted>`: the same steps with `sp-old` and
  `sp-main`, reporting any difference in exit code, files or envelope. It
  expects `hapi.py` on 8473 and a newer-patch one (`HAPI_SEED=1`) on 8474;
  two ports are two patch origins, so use `seq.sh` for a hosted undo.
- `peeradd.sh <label> <pnpm> <port>` (`PKG`, default `ws@8.17.0`; `ADD`,
  default `bufferutil@4.0.8`; `MEMBER`, the patched file when it is not
  `index.js`; `DEPS`, the project's dependencies as JSON; `ROWS_TOOLS`):
  a package vendored while its optional peer is absent, then `pnpm add` of
  the peer, which puts the peer into the vendored snapshot key and the
  importer's version. Then: a fresh vendor over the same final shape (the
  guard), a frozen install of what pnpm wrote, the check, a re-scan, each
  undo against the same add on the unpatched project, a newer patch and
  its undo. It starts its own `hapi.py`. pnpm 9 needs `ADD='-w <peer>'`;
  on pnpm 11 pick a peer with no build script (`PKG=debug@4.3.4
  MEMBER=src/index.js ADD=supports-color@8.1.1 DEPS='{"debug":"4.3.4"}'`).
- `mkpeer.sh <label> <pnpm>` and `peerrow.sh <label> <pnpm>
  <agent|hosted|vendored> <tag>` (`PORT`, a running `hapi.py`; `MARK`): a
  workspace whose two members install `use-sync-external-store@1.2.0`
  beside `react` 18.2.0 and 17.0.2, so the lock holds two peer-suffixed
  snapshots of one release; the scan, a frozen install, a relock, a second
  scan, `vex`, the undo. `hapi.py` serves no blobs, so the agent row needs
  `stage.py` and `apply --offline`.

`moddir.sh <work-dir> <cli>`: 24 spellings of pnpm's modules directory
(`modules-dir` in `.npmrc`, `modulesDir` in `pnpm-workspace.yaml`: quoted,
`${VAR}`, a comment, a repeat, a section, kebab and snake case, a flow
root, a multi-line and a block scalar) through a real `pnpm install`, then
an offline agent `apply` of a hand-written left-pad record. 12-19 23Z, pnpm
10.28: pnpm installs under 22, and `apply` patches the installed copy in
each (the crawler reads pnpm's own install record).

12-21 09Z on 585a105, pnpm 10.28 (the first two) and 9.15, 10.28, 11.29, 8.15:
- Two peer-suffixed snapshots of one release: a hosted pin patches both
  and its undo restores the lock; an agent `apply --offline` patches both
  copies; vendored mode refuses the package before any write
  (`vendor_lock_entry_unsupported`).
- A package that is itself a peer (`react@18.2.0`): vendored with the
  suffix of its dependents rewritten, frozen install and relock clean, the
  undo byte for byte.
- A vendored package that gains a peer suffix after vendoring: a newer
  patch exits 0 and leaves the importer and the snapshot on the replaced
  tarball, and `vendor --revert` exits 0 over a lock with no entry for the
  importer's version (the issue filed this run; pnpm 9.15, 10.28, 11.29;
  the undo half on pnpm 8.15, where a re-scan and a newer patch exit 1).

## Settings kept in an included file (pnpm 12.15+, 12-23 05Z)

`include: {./file.yaml: [setting]}` (or `"*"`) in `pnpm-workspace.yaml`
hands a setting to another file; pnpm then allows one owner a setting
(#3036, #3055). These start no server: run `../hapi.py <port> <log>
core-js@3.36.0` (and `has-flag@4.0.0 ms@2.1.3` on a second port for
`inclws.sh`), set `ROWS_HOME` and `NO_PROXY=127.0.0.1,localhost`.

- `incl.sh <label> <pnpm> <port> root|included|star` (`MODE=hosted`): the
  approval of an install script (`allowBuilds`) in the root file, in a
  file that owns that setting, or in one that takes every setting; the
  scan, `vendor --check`, a frozen install in a fresh copy.
- `inclmore.sh <label> <pnpm> <port> none|remedy|patch|catalog`: no
  approval at all, the key added by hand to the owner file after the
  scan, a `pnpm patch` with `patchedDependencies` in an included file, a
  `catalog:` dependency with `catalog` in one.
- `inclws.sh <label> <pnpm> <port> root|star` (`MODE=hosted`, `BODY`): a
  workspace whose member list sits in a file taken with `"*"`; the scan,
  the check, a frozen install, `vex`, the undo byte for byte.

On 585a105 with pnpm 12.30.1: `included` and `star` exit 0 in both modes
and the frozen install then fails with `ERR_PNPM_IGNORED_BUILDS` (#3056;
`root` passes). `remedy` installs. `patch` is refused with
`user_patch_conflict`, `catalog` is refused in vendored mode as any
catalog is and patched by `trustLockfile` in hosted mode, `inclws.sh star`
passes every step in both modes.

12-31 11Z on 585a105: pnpm 13.0.0-alpha.1 beside alpha.0 (a plain and a
tar-integrity workspace), 11.29.2 beside 11.29.1 and 10.34.11 beside
10.34.9, `mk.sh` and `row.sh` in both modes against one `hapi.py`
(`supports-color@7.2.0 ms@2.1.3 has-flag@4.0.0`): the same lines but for
pnpm's own warnings. alpha.1 adds one to the frozen install of a routed
pin, per package: `The metadata of ms is missing the "time" field;
skipping the minimumReleaseAge check` (the stand-in's version documents
are undated). In a wrapper script, `wait` on the rows' process ids: a bare
`wait` also waits for `hapi.py`, which never ends.

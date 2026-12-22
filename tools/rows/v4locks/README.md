# A project socket-patch v4.0.0 vendored, run with `main`

The 11-28 19:32Z entry ran v4's state for npm, pip, Composer, Bundler,
Cargo, Go and Maven and left "a v4 monorepo, yarn, pnpm and Bun vendored
locks" not run. These scripts run them.

`mkhapi4.py <out>` writes `../hapi.py` with the file's bytes inline in the
`view` record, which v4 reads its patch content from. `v4base.sh <tool>`
makes a project (`left-pad@1.3.0`, `is-odd@3.0.1`) with `yarn1`, `berry`,
`pnpm`, `pnpm8`, `bun` or `npm`, and lets v4.0.0 vendor it; `v4mono.sh
<tool>` does the same for a workspace (the root, `packages/a` on
`left-pad` 1.3.0, `packages/b` on `a` and `left-pad ^1.3.0`). Both print
`BASE=<dir>`. `v4main.sh <base> <tool> [row ...]` commits the base, then
runs each row with `main`'s binary on a fresh copy: `check`, `scan`,
`listvex`, `rollback`, `revert`, `remove`, `repair`, `apply`,
`scan-rollback`, `scan-revert`, `scan-remove`, `vendor`, and `newer` (a
second stand-in with `HAPI_SEED=1` on `PORT2`). After each it prints what
changed against v4's commit, which files still name `.socket/vendor`, and
a frozen install by the tool with a cold cache.

    git fetch --depth=1 origin tag v4.0.0; git worktree add <dir> v4.0.0
    (cd <dir> && cargo build -p socket-patch-cli)        # 2 minutes; copy to $S/work/sp-v4
    npm i --no-save --prefix $S/work/pm pnpm8@npm:pnpm@8.15.9 y4@npm:@yarnpkg/cli-dist@4.9.2
    python3 mkhapi4.py hapi4.py
    python3 hapi4.py 18732 log left-pad@1.3.0 &
    HAPI_SEED=1 python3 hapi4.py 18733 log2 left-pad@1.3.0 &
    S=<scratch> PORT=18732 ./v4base.sh pnpm            # BASE=<dir>
    S=<scratch> PORT=18732 PORT2=18733 ./v4main.sh <dir> pnpm

`S` holds `work/sp-v4`, `work/sp-main`, `work/home`, `work/pm` and
`work/v4rows`. Berry needs both stand-ins started with
`HAPI_BERRY=<yarn.js>`; each stand-in packs its own tarball, so a base and
its rows use the same one. Do not pipe a run into `head`: the pipe closes
and the last rows never run.

12-22 19Z (L1165): Yarn 1.22.22, Yarn 4.9.2 (node-modules linker), pnpm
10.28.0, pnpm 8.15.9 and Bun 1.4.5 (text lock) as single projects; Yarn 1,
pnpm 10 and Bun as workspaces. Every row is clean: the check passes, a
bare scan moves v4's manifest record into the ledger and changes no lock,
a newer patch replaces v4's wiring, each undo returns the lock to the
registry entry, and the frozen install loads the bytes the state names.
`vendor --revert` keeps v4's manifest record, as the contract says of the
move to agent mode. pnpm 8: a copy at another path fails the frozen
install, which the contract documents; v4 refused the pnpm 8 workspace
itself. Both releases refuse a berry project that resolves two versions
of the name. Not run: `bun.lockb`, a berry workspace, Yarn PnP, vlt.

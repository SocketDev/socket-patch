# The env document of a pnpm lock on the newest pnpm (#2592; L1682, entry 12-31 19Z)

Hosted mode's warning says "pnpm 11.28.5 and newer, and 12.10.0 and newer,
check that document's tarballs against the registry before running any
command (ERR_PNPM_BAD_CONFIG_DEP)". The 12-08 entry ran it up to 12.28.0.

`rule.sh <work> <pnpm> <label>` (`FPORT`): pnpm's own rule, no
socket-patch. `pnpm add left-pad@1.3.0`, `pnpm add --config
left-pad@1.1.3`, then the env document's entry given a `tarball:` on
another host that serves the registry's bytes. A frozen install from an
empty store, a plain install, `pnpm run hello`, beside the lock as pnpm
wrote it.

`flows.sh <cli> <work> <pnpm> <label>` (`PORT`, `TOOLS=<tools/rows>`,
`ONLY=ABCD`), with `../hapi.py $PORT <log> left-pad@1.3.0 left-pad@1.1.3`
running. A: the release in the project and another in the env document.
B: one release in both. C: the env document alone. D: A's lock with the
env entry pinned by hand, then the printed remedy (`rollback <purl>`, the
scan). After each scan and undo: a frozen install of a fresh copy from an
empty store, and which copy holds the patched file. The project's copy is
found by `require.resolve` (pnpm 13 keeps it in the store's `links/`).

12-31 19Z on 585a105: the `url` row fails every command with
`ERR_PNPM_BAD_CONFIG_DEP` on 13.0.0-alpha.1, 12.31.0 and 12.28.0, with
the same sentence and no code on 11.29.2, and installs on 11.28.4. Flows
A to D on 12.31.0, 13.0.0-alpha.1 and 11.29.2: the env document stays as
pnpm wrote it, the project's copy is patched, the config copy is not and
is named (`redirect_pnpm_config_dependency_unpatched`), C is `skipped`,
and D's remedy ends in a project that installs.

Flow D's state is hand-made: a registry route in the project document
beside a URL in the env document, which no release wrote (the route is
newer than #2592's fix). There the scan moves the project's pin to
`trustLockfile: true` and says why; the next scan says the line is no
longer needed. A lock an old release pinned already has that line.

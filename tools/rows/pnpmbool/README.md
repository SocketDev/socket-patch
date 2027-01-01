# What pnpm reads as a boolean in `pnpm-workspace.yaml` (entry 01-01 09Z, #3159)

Ask the tool first, with no patch: `ask.sh <pnpm> <label> <work> <setting>`
writes the setting in 23 spellings (`SPELLINGS=$'yes\non'` for others),
runs `pnpm install --lockfile-only` in a two-project workspace on a branch
named `feature`, and prints which locks pnpm wrote: the root lock alone,
a member lock beside it (`sharedWorkspaceLockfile` off), or
`pnpm-lock.feature.yaml` (`gitBranchLockfile` on). `asklock.sh` does the
same for `lockfile` with a plain install. Other releases:
`npm i pnpm@<v>` in an empty directory.

Then the scan: `scan.sh <work> <cli> <pnpm> <port> <mode> <setting>
<spelling> [rollback]` is one row against `../hapi.py` (`STALE=1` copies
the branch lock to `pnpm-lock.yaml`; `REMEDY=packages/a` runs the scan
there too). `rows.sh` is the same pieces as shell functions, for rows by
hand against one stand-in.

`red.patch` (`git apply`, never commit) adds a core unit test that feeds
13 spellings to `PnpmSetting::as_bool` and to `formats::pnpm::cargo::enabled`
and prints each one pnpm 12 reads otherwise:
`cargo test -p socket-patch-core --lib zzred_workspace_boolean`.

On 585a105:

| the value | pnpm 10.28.0, 11.29.2 | pnpm 12.0.0, 12.15.0, 12.31.0 | `as_bool` | `cargo::enabled` |
|---|---|---|---|---|
| `true`, `True`, `false`, `FALSE` | boolean | boolean | boolean | boolean |
| `"true"`, `'false'` | not one (the default applies) | boolean | boolean | not one |
| `yes`, `on`, `no`, `off`, `y`, `N`, any case | not one | boolean | not one | boolean |
| `"yes"`, `"off"` | not one | boolean | not one | not one |
| `~`, `null` | falsy (`sharedWorkspaceLockfile` off) | unset | unset | unset |
| `0`, `1`, `t`, `f`, `!!str false` | `0` falsy | `ERR_PNPM_INVALID_SETTING` | not one | - |

pnpm 9.15.9 reads none of the three settings from the file. pnpm 10 reads
`lockfile` from `.npmrc` alone; pnpm 12 refuses a quoted `lockfile`.

The rows that differ under a scan are in #3159: `gitBranchLockfile: yes`
with both locks (a green scan, a red frozen install, both modes),
`sharedWorkspaceLockfile: no` (two remedies that name each other),
`lockfile: no` (patched all the same), a quoted or null value on pnpm 10
and 11, and `trustLockfile: True` on pnpm 11.10.0 (a wrong sentence).

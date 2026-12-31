# ownermut: the root half of owner preservation against the tests (#3148)

`give_owner` (core `utils/fs.rs`) gives a stage the destination's uid and gid, so a root run does
not hand a user's lock to root (#1635). Its two tests for the uid return early unless root, and
no workflow runs the Rust tests as root.

- `mutant.patch`: drops the uid, keeps the group (`git apply` on 585a105).
- `nonroot.sh <repo> <test executable> [args]`: one test executable as uid 1000 with gid 1000
  and one supplementary group, a clean environment, `HOME` and `TMPDIR` under `target/nr`.

12-31 on 585a105:
- root, mutant: `utils::fs::tests::preserving_writes_keep_the_destination_owner` and
  `root_hosted_scan_keeps_the_lock_owner` (`in_process_redirect`) fail; on `main` both pass.
- uid 1000, `main` and mutant: the core unit tests 9,516 passed and 182 failed, the CLI unit
  tests 1,216 and 2, `in_process_redirect` 137 and 5; the sorted `FAILED` lines are the same
  with and without the mutant. The failures are the sandbox's (the temp dir is inside the
  checkout; cargo is in root's home).

Not run: the other 221 CLI executables and the `--ignored` suites as that user. Unprivileged, the
mutant differs from `main` only for a destination another uid owns, which only
`stage_with_an_unrestorable_owner_reports_it_and_keeps_the_mode` borrows (`/etc/hosts`); it ran
and passes.

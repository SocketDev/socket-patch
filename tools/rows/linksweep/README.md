# linksweep: one rule, a project file that is a symbolic link, over every tool

Rows for the 01-01 17Z entry (L1738, and the hosted half of L1739).
Every writer stages a file and renames it over the path, which replaces
a link with a detached copy; the rule is to refuse before any write
(`redirect_symlinked_file_unsupported`, #627).

- `linksweep.py <cli> <bench> <new work dir> <scenario>...`: for each
  bench scenario (`socket-patch-bench list`; the `*/hosted` ones), the
  bench builds the fixture at scale 0.02 and serves its patch API. A
  control run on a copy names the files the scan changes and creates.
  Then one copy per file, that file a link into `.shared/` of the
  project (an empty target for a file the scan creates), and the scan.
  Per row: the exit, the status and codes, whether the link is still a
  link, whether its target changed, every other path that changed.
- `linkundo.py`, same arguments: the control is scanned first, then one
  copy of the scanned project per changed file, that file linked, and
  `rollback --json` (`AGAIN=1`: the scan again).

01-01 17Z, `main` 585a105, 21 hosted scenarios, 35 linked files (32
refused, the three below not); the undo over 20 of them:

- Every lock, manifest and config file of every tool is refused with
  the one code, exit 1, the link and its target as they were, nothing
  else written.
- npm's `.npmrc` as a link is left alone with its
  `redirect_npm_allow_remote` warning and the lock is pinned, as the
  contract's `allow-remote` paragraph says.
- Two rows are not project files: an installed gem file that is a link
  is replaced by the patched copy (the install refresh; L1028 has why
  that is right), and a link in the place of hosted Maven's own prefix
  file skips the filter with a warning.
- The undo: the bench has no upstream registry, so `rollback` is
  refused (`hosted_restore_refused`) with or without a link for 17 of
  the 20, which says nothing. Hatch, Maven and Gradle undo without one:
  their linked files are refused (`hosted_write_failed`, exit 1, nothing
  written), but for a link in the place of Maven's own
  `.mvn/maven.config`, which no scan can have written.
- `EXTRA='--mode vendored --yes'` fails every control at the download
  (`vendor_prebuilt_required`; the npm family says `apply_failed`, which
  the contract's `vendor_prebuilt_pending` row allows: L1740).

For vendored rows use a stand-in that serves the artifact:
`../sharedpair/symjs.sh`, `symcode2.sh`, `symcargo.sh` and the undo,
`symrevert.sh` (#3161).

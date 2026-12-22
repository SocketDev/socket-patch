# A manifest record whose purl aims outside the package tree

`hostilepurl.py <cli> <work> [cargo|gem|nuget|maven ...]`: for each
ecosystem, one real package inside its cache and a decoy copy of it (the same
bytes, so the record's before hash matches) where a traversal would land.
Rows: a control with the plain purl, then the name and the version spelled as
a traversal, percent-encoded and literal (for Maven: the artifact, the group
and the version). Each row runs `apply --offline`, `apply --offline --force`,
`vex` and `rollback --offline --yes`, and prints the exit status, the events,
and whether the package's and the decoy's file changed.

On 585a105 no row changes the decoy or any file outside `.socket`: the record
is `package_not_installed`, or `patch_stale` for Cargo and gem when the
version is the traversal.

The decoy must sit where the crawler does not look by itself: a gem decoy
under `vendor/bundle/ruby/<anything>/gems` is a gem home the crawl reads, and
the control then patches both copies.

`SPMUT=<n>` is passed on to the binary, for a build of `../guardmut`: with
the lookup's own guard off (21 gem, 22 NuGet, 25 Maven) the hostile rows say
`applied` and the decoy changes, so the rows can fail.

## Composer, Go, and what the Composer lookup trusts

`hostile2.py <cli> <work> [composer|golang|golang-g ...]`: the same rows for
Composer and Go (Go once as a project and once with `-g`), and for Composer
the metadata the lookup reads instead of the purl: an `installed.json` name,
`install-path` and `installer-name`, `installer-paths`, a `config.vendor-dir`
and `COMPOSER_VENDOR_DIR`, each aiming at the decoy. `MK_ONLY=1` makes the
projects and stops.

On 585a105 (entry 12-22 01Z) no hostile purl or name changes the decoy. A
hostile Go record fails a project `rollback` ("refusing to remove go
redirect for unsafe coordinates", exit 1) and `remove` names
`--skip-rollback`. Three rows do write to the decoy:

- `COMPOSER_VENDOR_DIR`: the user's own environment, as documented;
- an `install-path` below a directory of the project that is a link out:
  followed, like a linked `vendor`;
- "installers dir is a link out": the package directory itself is a link
  to source at a composer/installers target (#3038). The `vendor/` twin,
  "package dir is a link out", is refused.

A `config.vendor-dir` outside the project is refused and the package reads
as not installed (documented; #3037 has the wording).

`linkkey.py <cli> <work>`: an npm record whose file key passes through a
link inside the installed package (a directory linked out of the project,
to a sibling package, a new file behind the link, a linked leaf file). On
585a105 a linked directory is refused ("reached through a link and lies
outside the install tree"), exit 1, nothing written; a linked leaf is
replaced by a private file and the link's target is left alone.

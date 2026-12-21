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

# gosemver: core's Go version order against Go's

`run.sh <repo> <new work dir>` runs `go_semver_cmp` (core
`vendor/go_sum_edit.rs`, extracted from the checkout) and Go's own
`semver.Compare` (GOROOT's vendored `golang.org/x/mod/semver`) over
every pair of the 900 versions `gen.py` prints, and lists where they
differ.

12-27 23Z, `main` 585a105, go 1.27.5, `semver` 1.0.28: 810,000 pairs.
Of the 672,400 pairs of canonical module versions (what a `go.mod` or
`go.sum` can hold), 2,922 differ, each with a number of 20 digits or
more (above `u64`: core calls the version invalid). None otherwise.
Every other difference has a side Go calls invalid or not canonical
(`v1`, `v1.2`), or one of those numbers: core orders two strings it
cannot parse bytewise, Go calls two invalid ones equal.

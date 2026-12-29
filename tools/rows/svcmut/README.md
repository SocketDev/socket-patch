# Mutants of the API retry and of the checks on what the patch service serves

`mutants.diff` applies to 585a105 (`git apply`): a helper,
`socket_patch_core::api::retry::mutant(<n>)`, and 29 mutants behind it in
core `api/retry.rs`, `api/client.rs`, `vendor/service_fetch.rs`,
`vendor/redownload.rs` and the vendor backends (`npm_common.rs`,
`npm_dir.rs`, `composer_lock.rs`, `golang.rs`, `gem.rs`, `cargo.rs`,
`pypi.rs`), so one build serves them all. A mutant is on while `SP_MUT`
holds its number (a comma list turns several on; read on every call); with
the variable unset the code is `main`'s. The variable reaches the unit
tests, the integration tests and the CLI a suite starts (the suites scrub
`SOCKET_*` names only).

    export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
    cargo test -p socket-patch-cli --no-run 2>&1 | tee build.log     (223 binaries, 3 minutes after a CLI build)
    cargo test -p socket-patch-core --no-run 2>&1 | tee -a build.log (33 more)
    ./runall.sh <repo> build.log <out dir> ""            the clean run: 11 minutes
    ./runall.sh <repo> build.log <out dir> 25,28,29      the same with mutants on
    comm -13 <(sort clean/FAILED) <(sort mutants/FAILED)
    git checkout -- crates

`runall.sh` runs each test binary cargo listed once, from its crate's
directory, and writes a `FAILED` list and a `SUMMARY`. A clean run here
(root): 16,885 passed, 5 failed (three write-failure tests in
`in_process_redirect`, two in `repair`: they need a file root cannot
write), 572 ignored.

12-29 03Z, 585a105.

| n | Mutant | Fails |
|---|---|---|
| 1 | a 503 is not retried | core `api_retry_e2e` (5), CLI `scan_api_retry_e2e` (3) |
| 2 | a `Retry-After` over the cap is retried, not final | `api_retry_e2e` |
| 3 | the 60 s window never closes | `api_retry_e2e` |
| 4 | no transport error is retried | `api_retry_e2e` (the reset during a TLS handshake) |
| 5 | the veto for `Patch API is not configured` ignored | `api_retry_e2e` (2) |
| 6 | no ceiling of 10 on `SOCKET_API_MAX_RETRIES` | the unit test `api::retry::tests::max_retries_env_parsing` only |
| 7 | the error does not name the exhausted retry | `api_retry_e2e` (8), `scan_api_retry_e2e` (3) |
| 8 | `Retry-After` ignored | `api_retry_e2e` (5) |
| 9 | one retry more than the budget | `api_retry_e2e` (7), `scan_api_retry_e2e` (4) |
| 10 | no floor under a `Retry-After` of 0 | `api_retry_e2e` |
| 11 | the HTTP-date form unread | `api_retry_e2e` |
| 12 | no jitter | `api_retry_e2e` (3) |
| 13 | a dropped connection gets five retries more | `api_retry_e2e` |
| 14 | the backoff does not double | `api_retry_e2e` |
| 20 | npm tarball: the patched-member check after the download | unit `npm_common`, CLI `vendor_partial_staging_e2e` |
| 21 | npm directory (vlt): the same | unit `vlt_lock` |
| 22 | Composer: the same | unit `composer_lock` (2) |
| 23 | Go: the same | unit `golang` (2) |
| 24 | gem: the same | unit `gem` (3) |
| 25 | Cargo: the same | CLI `vendor_group_commit_e2e::a_partial_failure_commits_the_packages_that_succeeded` only. The unit test named for it, `service_layout_mismatch_service_mode_leaves_no_husk`, passes: its crate has no `Cargo.toml`, so the tag step after the check refuses it with the same code |
| 26 | jar and nupkg (`service_archive_copy`): the same | unit `maven_repo` (2), `nuget_feed`, `service_fetch` |
| 27 | wheel and sdist: the same | unit `pypi` (3) |
| 28 | `repair`, a Go module: the member check | nothing; the inventory check after it (30) refuses what it would |
| 29 | a dry run's preview of the download (`preview_service`: Composer, NuGet, Go, gem, Cargo): the member check | nothing, in 256 binaries |
| 30 | `repair`, a directory artifact: the recorded inventory | unit `redownload`, CLI `repair` (1), `e2e_vendor_cargo_build` (1) |
| 32 | `repair`, a file artifact: the recorded SHA-256 | unit `redownload`, CLI `repair` (4) |
| 33 | `repair`, a tarball, zip or wheel: the member check | unit `redownload` |
| 34 | `repair`, a jar: the member check | nothing, alone or with 32 off too (the recorded SHA-256, 32, stands in front of it; the tarball twin, 33, has `recorded_digest_cannot_override_patch_member_verification`) |
| 35 | `repair`, a file artifact: the recorded size | nothing alone: a size that differs is a digest that differs (32); with 32 off too, `vendor_ledger_schema_e2e::legacy_maven_ledger_is_refused_until_reverted` |

13 of the 14 retry mutants die in the two suites the contract names, the
fourteenth in a unit test. Of the service checks, every wet gate has a
test that fails without it. What nothing fails without: the dry run's
preview (29) and three layers of `repair` that stand behind a tested one
(28, 34, 35).

Not run: the ignored suites (Docker and the real tools), `--features` other
than the default, Windows.

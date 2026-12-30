# Mutants of the archive, download and on-disk size limits (L1596; entry 12-30 05Z)

`mutate.py <crates/socket-patch-core/src>` applies 36 mutants to a clean
tree, each behind `crate::patch::archive_limits::zzmut(<n>)`, so one
build serves them all: `SPMUT=<n>` turns one on, and with the variable
unset the code is `main`'s. The numbers are in the script's docstring.

    python3 mutate.py crates/socket-patch-core/src
    CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p socket-patch-core --lib --no-run     (2 m 45 s)
    run.sh <test binary> <repo> <out-dir> [n ...]             the limit modules' tests (200), 4 s a mutant
    FULL=1 run.sh <test binary> <repo> <out-dir> <n ...>      the whole suite (9,698), 80 s a mutant
    git checkout -- crates

On 585a105: 27 killed, 26 by the limit modules' own tests and mutant 30
by `patch::jar_manifest::a_large_manifest_is_read_and_a_limit_is_a_limit`.
Nine pass the whole core unit suite:

| n | Site | Why nothing fails |
|---|---|---|
| 6 | `vendor/verify.rs`, the zip's inflated sum | the zip reader refuses a member longer than it declares, so the declared sum (5, killed) is met first on every input |
| 10 | `utils/zip_entry.rs`, the directory's entry cap in `package_archive` | four of its seven callers count `zip.len()` themselves (4, 17, 20, 24: killed); for the other three (`hosted/wheel_record.rs`, `vendor/pypi_uv.rs`, `vendor/common.rs`) no test opens a zip of more than 200,000 entries |
| 11 | `patch/jar_members.rs`, `zip.len()` | the end record's count (12, killed) is checked first |
| 18, 25, 28 | `vendor/registry_fetch.rs`, an entry's declared size (zip plan, module extract, tar walk) | the entry cap equals the total cap (`an_entry_may_be_as_large_as_the_package`), so the total cap (19, 26, killed) or the inflate budget (7, killed) refuses the same input |
| 22 | `vendor/registry_fetch.rs`, the module hash's inflated entry size | the same, and the zip reader stops a member at its declared size |
| 9 | `utils/digest.rs`, `tar_sha512_sri` | no test hashes a gzip stream past the budget |
| 32 | `vendor/mod.rs`, the 512 MiB cap before blob recovery reads a committed artifact | no test has an artifact past it |

Three tests name the per-entry cap and pass on the other check's text:
`zip_declared_entry_size_over_cap_fails_closed` (its `extract_zip` half)
and `module_zip_extraction_enforces_size_caps` (its first half) assert
`contains("cap")`, which the total cap's message holds too;
`oversized_entry_header_fails_closed` accepts `"unreadable"`.

Two mutants need care. 14 (`Bounded` never fails) makes
`bounded_reads_one_byte_past_the_budget_at_most` read an endless input:
stop that process by its id once the four failures are printed. 34 (no
mid-stream cap) lets a test's body grow until the kernel stops the
process; its failure is printed first.

Not run: the CLI suites and the ignored tests over the nine.

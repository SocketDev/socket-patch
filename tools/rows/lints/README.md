# lints: the compiler's stricter lints as a list of sites (entry 12-31 09Z)

CI's clippy job is `cargo clippy --locked --workspace --all-features -- -D warnings`: the
default lints, over the library and binary targets. Two things follow. No run had asked the
allow-by-default lints anything, and the test targets are compiled (`cargo check
--all-targets`) but never linted. Each pass below is a check build, one to three minutes.

```
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0

# production code (no --tests: in-file test modules are left out), 31 lints
cargo clippy -p socket-patch-core -p socket-patch-cli --lib --bins --message-format=json -- \
  -A clippy::all -W unused_results -W let_underscore_drop \
  -W clippy::let_underscore_must_use -W clippy::unused_result_ok -W clippy::map_err_ignore \
  -W clippy::debug_assert_with_mut_call -W clippy::cast_possible_truncation \
  -W clippy::cast_sign_loss -W clippy::cast_possible_wrap -W clippy::iter_over_hash_type \
  -W clippy::wildcard_enum_match_arm -W clippy::match_wildcard_for_single_variants \
  -W clippy::match_same_arms -W clippy::suspicious_operation_groupings \
  -W clippy::branches_sharing_code -W clippy::string_slice -W clippy::unwrap_in_result \
  -W clippy::panic_in_result_fn -W clippy::filetype_is_file \
  -W clippy::case_sensitive_file_extension_comparisons -W clippy::path_buf_push_overwrite \
  -W clippy::or_fun_call -W clippy::large_futures -W clippy::significant_drop_in_scrutinee \
  -W clippy::significant_drop_tightening -W clippy::mixed_read_write_in_expression \
  -W clippy::float_cmp -W clippy::lossy_float_literal -W clippy::read_zero_byte_vec \
  -W clippy::infinite_loop -W clippy::mem_forget > prod.json

# the test targets: what is dropped there, then CI's own default lints
cargo clippy -p socket-patch-core -p socket-patch-cli --tests --message-format=json -- \
  -A clippy::all -W unused_results -W let_underscore_drop -W clippy::let_underscore_must_use > tests.json
cargo clippy --locked -p socket-patch-core -p socket-patch-cli --tests --all-features \
  --message-format=json > tests-default.json
```

Never add `-A warnings`: it silences every `-W` after it, and the pass ends in a minute with
no message. `dump.py <log> <lint> [path substring] [--msg]` prints one line a site
(`file:line: source text`); a site of the test log that the production log also holds is
production code seen again, so subtract by lint, file and line.

On 585a105 (Linux; `cfg(windows)` code is not compiled):

| pass | sites | by lint |
|---|---|---|
| production | 4,601 | `unused_results` 1,737; `string_slice` 1,554; `wildcard_enum_match_arm` 259; `let_underscore_must_use` 234; `let_underscore_drop` 225; `iter_over_hash_type` 133; `map_err_ignore` 98; `case_sensitive_file_extension_comparisons` 95; `or_fun_call` 58; the three cast lints 86; `unwrap_in_result` 28; `match_same_arms` 25; `filetype_is_file` 24; `significant_drop_tightening` 16; `suspicious_operation_groupings` 12; five more under 7 each; nine with none |
| tests, dropped | 10,060 `unused_results` in test code only | 168 `bool` (88 not a collection call), 153 `process::Output`, 44 `harness::Ran`, 25 `i32`, 6 tuples that start with an exit code |
| tests, default | 372 | `needless_borrow` 138, `duplicate_mod` 57, `type_complexity` 57, `cloned_ref_to_slice_refs` 58, and 59 more of style; `unused_imports` 2, `invalid_from_utf8` 1 |

What the lists are good for:
- **`unused_results` by type** finds what the greps for `.ok()` and `let _ =` cannot: a `bool`
  or an exit code dropped by a bare `;`. Filter out the collection calls (`insert`, `remove`,
  `push`, ...) first. In production 96 `bool` sites are left; in tests 88.
- **`wildcard_enum_match_arm`** carries the variants a `_ =>` hides in its suggestion: group by
  enum to see which arms would swallow a new ecosystem (eight over `Ecosystem`).
- **`unwrap_in_result`** lists every `Regex::new(&format!(...)).expect(...)`: a regex built
  from project data. Read each for `regex::escape`.
- **`if_same_then_else` in the test log** is one site: core `vendor/bun_binary.rs`, the test
  `same_uuid_redownload_reverts_exact_binary_and_mirrors` expects `vendor_prebuilt_downloaded`
  in both arms.

Nothing passed the gate on 12-31; the entry has what was read of each list.

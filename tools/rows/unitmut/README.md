# Mutants of the rules behind six unit-test files nobody had mutated

`lastseen.py` listed `cargo_rewrite_order_tests.rs`,
`python_lock_union_tests.rs`, `purl_key_nuget_vendor_tests.rs`,
`pipenv_pylock_tests.rs` and `pypi_wheel_tests.rs` as never named, and
`platform_wheel_tests.rs` as read and not mutated (01-01 21Z).

`python3 mutate.py <repository>` puts a helper,
`socket_patch_core::spmut(<n>)`, and 21 mutants behind it into core, so one
build serves them all. A mutant is on while `SPMUT` holds its number (a
comma list turns several on; read once per process). Unset, the code is
`main`'s. Every replacement must match once or nothing is written.

    python3 mutate.py <repository>
    CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p socket-patch-core --lib --no-run   (3 min 11 s)
    ./run.sh <repository> <test binary> <out dir> <n> [filter...]    ("" for none; the whole suite: 100 s)
    git checkout -- crates

01-01 23Z, 585a105. The clean run: 9,698 passed, 1 ignored.

| n | Mutant | Fails |
|---|---|---|
| 1 | Cargo hosted lock: a repoint that only replaces `source` and `checksum` is not written into the model | four tests of `cargo_lock_equivalence_tests` and `cargo_rewrite_order_tests` |
| 2 | the same lock: a repoint that adds a line is treated as local (no second parse) | two of `cargo_lock_equivalence_tests` |
| 3 | the same lock: a package planned again is not parsed again | `a_package_planned_again_is_read_as_its_first_repoint_left_it` |
| 4 | the same lock: a splice that touches a pending one is not planned again | `a_rewrite_on_one_parse_matches_the_crate_by_crate_rewrite` |
| 5 | platform wheel refusal: a `?query` or `#fragment` after the wheel name is not cut off | `only_platform_or_abi_tagged_wheels_are_withheld` |
| 6 | wheel tags: the python tag is not looked at (`cp311-none-any` is portable) | nine of `platform_wheel_tests` |
| 7 | wheel tags: `py2` counts as a generic Python 3 tag | `only_platform_or_abi_tagged_wheels_are_withheld` |
| 20 | platform wheel refusal: warned and not withheld | ten of `platform_wheel_tests` |
| 21 | platform wheel refusal: one refused wheel withholds every pypi patch | `a_platform_wheel_withholds_only_its_own_patch` |
| 8 | Python lock inventory: a parsed `uv.lock` is not exclusive | `uv_lock_still_hides_requirements_pins` and one more |
| 9 | the same: a `uv.lock` is exclusive by its presence, parsed or not | `unparseable_uv_lock_falls_through_to_requirements` |
| 10 | the same: `poetry.lock` does not hide `requirements.txt` | `poetry_lock_unions_with_script_lock_and_hides_requirements` |
| 11 | the pure-wheel pick takes any wheel | eight of `lock_inventory` (`wheel_tests`, `recover_tests`, `tests`) |
| 12 | the same: `Pipfile.lock` hides `requirements.txt` | `pipfile_lock_inventory_reads_every_category_with_its_digest_set` |
| 13 | `pipenv_reads_pylock`: a governing uv, Poetry or PDM lock is not looked at | one hosted test, one of `vex::discover` |
| 14 | `pipenv_reads_pylock`: a `Pipfile.lock` is not looked at | one hosted, one vendored, one of `vex::discover` |
| 15 | the hosted lock pass does not ask it | `pylock_read_by_pipenv_is_refused_without_pipfile_lock` and one more |
| 16 | `vex` does not ask it | `pylock_read_by_pipenv_is_not_trusted` |
| 17 | the vendored router's own copy of the rule does not refuse | `pipenv_pylock_without_pipfile_lock_refuses` |
| 18 | the hosted requirements pass does not ask it (the pnpm pairing) | **nothing, in 9,698 tests** |
| 19 | `PurlKey`: no NuGet release identity | five of `utils::purl_key` |

Mutant 18 is a rule no test runs, not a rule that is right. The case it
guards is a pnpm 12 Python project with a `Pipfile` beside it, and `main`
rewrites `requirements.txt` there without its lock: #3164, rows in
`../pnpmpipfile/`. `zz_pnpm_pipfile_probe.rs` prints what the rewrite
returns for that project (put it in `patch/redirect/`, add
`#[cfg(test)] mod zz_pnpm_pipfile_probe;` to `mod.rs`, run it with
`--nocapture`, with and without `SPMUT=18`).

A survivor is a place to run, not a finding. Mutant 18 survives because
the check keeps two passes apart that should have stayed together.

## The second set: five more rule areas (`mutate2.py`)

`lastseen.py` still listed `pypi_no_lockfile_tests.rs`, `yarnrc_tests.rs`,
`policy/tests.rs` and `maven_selection/tests.rs` as never named, and
`pnpm_cargo/tests.rs` as read by its test names only (01-01 23Z).

`python3 mutate2.py <repository>` puts 48 mutants (46 edits), numbered 30 to 79, behind
the same helper (do not run it on a tree `mutate.py` changed). One build
(5 min 11 s from a cold `target/`, 3 min warm), then `run.sh` as above.

01-02 01Z, 585a105. The clean run: 9,698 passed, 1 ignored.

| n | Mutant | Fails |
|---|---|---|
| 30 | no-PyPI-file warning: a Hatch configuration does not silence it | `a_python_lock_or_root_requirements_suppresses_the_warning` |
| 31 | the same: a build backend names the lock tool of a pixi project | `a_pixi_project_packaged_with_another_tools_backend_is_still_pixis` |
| 32 | the same: a `pylock.toml` / `.py.lock` does not silence it | `a_python_lock_or_root_requirements_suppresses_the_warning` |
| 33 | the same: a `Pipfile` does not ask for `pipenv lock` | two of `pypi_no_lockfile_tests` |
| 34 | the same: a `<tool>_` build backend (`uv_build`) names no tool | `the_remedy_names_the_projects_own_lock_step` |
| 35 | the same: warned without a pypi patch in the lane | two |
| 36, 37 | the same: a root `requirements.txt`, a tool lock does not silence it | two, one |
| 40 | yarn 1 mirror: `false` in one registry does not turn the mirror off | `effective_mirror_layers_like_yarn`, `outer_env_layers` |
| 41 | `.npmrc`: a `[section]` header does not end the top level | `global_folder_layers_match_yarn` |
| 42 | the filesystem root's rc is read | `outer_files_first_found_wins_and_skip_the_filesystem_root` |
| 43 | `.yarnrc`: a boolean `false` sets nothing | four |
| 44 | an rc above the repository root does not fail closed | nothing in `yarnrc`; `utils::repo_root::upward_tests::yarn_classic_rc_above_the_repository` in the whole suite |
| 45 | a member linked from outside the repository does not fail closed | `a_member_linked_from_outside_the_repository_fails_closed` |
| 46 | a berry lock has classic workspace members | `yarn_classic_workspace_members_follow_the_root_globs` |
| 47 | root: `~/.<rc>` is not read beside `/usr/local/share/.<rc>` | two |
| 48 | an env layer does not beat the project file | three |
| 49 | an empty mirror value is a mirror | two |
| 50 | policy: a root is ignored when any marker is | `marker_rule_all_ignored_or_any_included` and one of `policy::filter` |
| 51 | the severity floor admits an order with no name | **nothing**: equivalent (a floor is 0 to 3, so an order at or under it has a name) |
| 52 | two files that differ are not ambiguous | `both_files_equal_different_and_one_invalid` |
| 53 | a file listed without content reads as absent | `present_without_content_is_invalid_not_absent` |
| 54 | an explicit root gets the built-in ignores | two |
| 55 | a bypass drops the flag's floor | `bypass_ignores_the_file_but_keeps_defaults_and_flag_floor` |
| 56 | the selection filter skips no root | `a_selection_filter_narrows_roots_and_packages_beside_the_file` |
| 57 | `packages` wins over `ignorePackages` | `ecosystems_and_packages` |
| 58 | `includePaths` admits every root | `marker_rule_all_ignored_or_any_included` |
| 60 | pnpm crate link: the lock's checksum is not compared | `pnpm_cargo_will_not_patch_a_foreign_link_checksum_or_source` |
| 61 | the checksum file is not compared | the same |
| 62 | a slot that holds a link is copied | the same |
| 63 | `publish` does not look at the live link again | two |
| 64 | the undo relinks a copy that differs from the store | `pnpm_cargo_relink_preserves_local_edits_and_restores_only_a_pristine_copy` |
| 59 | a lock entry with `replace` counts | **nothing, in 9,698** |
| 65 | the undo relinks when the private directory holds a third entry | **nothing** |
| 66 | `same_tree` does not count the other side's files | **nothing** |
| 67 | `same_tree` does not compare modes | **nothing** |
| 68 | a reapply reuses any inactive copy, identical or not | **nothing** |
| 69 | a slot need not sit in a pnpm store | **nothing** |
| 79 | the undo does not look at the link again before it relinks | **nothing** (a race) |
| 70 | Maven selection: the last declaration wins a tie | `the_first_declaration_wins_a_tie` |
| 71 | the lowest version of a range | two |
| 72 | a base version is selected beside a file the repository lacks | four |
| 73 | a version selected as the highest of a range is pinned | `a_range_selects_the_highest_listed_version_in_it` |
| 74, 78 | a doubted pick, a pick below an unread depth, is certain | six, five |
| 75 | a wrapper that pins Maven 4 is modelled | `a_project_that_cannot_be_modelled_is_undetermined_everywhere` |
| 76 | a root pom that names the 4.1.0 namespace is modelled | **nothing, in 9,698** |
| 77 | an unread module leaves the build's standing certain | `a_module_that_cannot_be_read_leaves_the_build_undetermined` |

The survivors, run:

- **76** is #3165. The check it removes is a second copy of "is this a
  Maven 4 project" (a substring of the root pom), and the shared reader
  disagrees with it on four poms: rows in `../mvn4model/`.
- **59, 65 to 69** on `main`'s code (`zz_pnpm_cargo_probe.rs`, appended to
  `patch/pnpm_cargo/tests.rs`, `--nocapture zz_probe_pnpm_cargo`): every
  case does what the comments say. A reapply after a reinstall reuses an
  untouched copy and makes a second one beside a copy with a file edited,
  added or deleted or a mode changed (the edited copy stays as it was, the
  link reads the patch). The undo relinks an untouched copy and keeps one
  that lost a file, changed a mode or has a third entry beside it. A slot
  outside a pnpm store and a replaced lock entry are refused. So these are
  rules no test runs, on code that is right: test-only, low.
- The one CLI suite that runs this code with real pnpm
  (`e2e_redirect_pnpm_build`, `multiecosystem.rs`) asserts the reuse of an
  identical copy and nothing about an edited one.

## The third set: four more rule areas (`mutate3.py`)

`lastseen.py` still listed `sbt_evidence/tests.rs`, `recover_tests.rs`,
`pnpm_lock/tests/v13_tests.rs` and `tar_tests.rs`, `formats/pnpm/v13/tests.rs`
and `scala_cache_tests.rs` as never named (01-02 03Z).

`python3 mutate3.py <repository>` puts 78 mutants (74 edits), numbered 80 to
157, behind the same helper (do not run it on a tree another `mutate*.py`
changed). One build (4 min 30 s), then:

    ./groups3.sh <repository> <test binary> <out dir>     each mutant over its own area (4 minutes)
    ./run.sh <repository> <test binary> <out dir> 93,96   survivors, a comma list at once, the whole suite (90 s)
    cargo test -p socket-patch-cli --no-run 2>&1 | tee build.log      223 binaries with the mutants in
    SPMUT=<survivors> ../svcmut/runall.sh <repository> build.log <out dir> ""     every CLI suite (11 minutes)

01-02 03Z, 585a105. The clean run: 9,698 passed and one timing test
(`utils::process::…kills_the_process_group_at_the_deadline`) failed under
load; alone it passes.

| n | Mutant | Fails |
|---|---|---|
| 80–86, 88–92, 95, 97 | sbt evidence walk (`crawlers/sbt_evidence.rs`): a symlink followed, Mill's `out/` walked, no depth bound, the newest project dates the build, a meta-build record dates it, `wiring_newer` never set, no total caps, `inputs` not dated, every artifact hashed, a foreign file under a generated name, a cache root under `.socket/`, cache roots without an sbt marker, a malformed record not reported, `build.properties` not a dated source | one or two tests each of `sbt_evidence::tests` (and `hosted::sbt_reads`) |
| 87, 94 | the per-file cap on the reported size; on the bytes read | **nothing alone**: each catches what the other lets through; both off fails `caps_drop_all_evidence` |
| 93 | no 200,000-entry walk cap | **nothing** |
| 96 | `cache_root_of` takes a Maven2-shaped path under a root of any layout | **nothing** |
| 99, 102, 103, 107, 108, 110, 112, 114, 117–119 | ledger recovery (`vendor/lock_inventory/recover.rs`): a Bun tuple's token, a lone non-http gem remote, several gem sources, an npm lock integrity, a binary Bun record's coordinates, Yarn 1's SRI first, Pipenv digests, the purl's encoding, a gem checksum's shape, a document's version, Pipenv's own fragment first | one or two tests each of `recover_tests` |
| 109 | a tar pin read as a resource pin | nothing in `lock_inventory`; `pnpm_lock::tests::tar_tests::v9_tar_integrity_covers_the_uncompressed_file_and_survives_recovery` |
| 98, 100, 101, 106, 111, 115 | a vlt integrity that is no SRI, a Cargo checksum that is not hex, a Composer dist that is not http(s), a document entry without a hash, a berry checksum with an empty half, the refusal for a document with no pure wheel | **nothing** |
| 104 | a platform-locked wheel is not refused | **nothing**: the one assertion that names it (`composer_gem_uv_fragments_recover`, "platform-locked wheels are explicitly unrepairable") builds an entry with no wiring at all, which is refused with or without the check |
| 105 | a lock document's package name is not compared | **nothing**: `python_document_recovery_selects_the_requested_package` gives the other package another version |
| 113, 116 | a gem platform token from any line; Composer's "no dist" | **nothing**: equivalent (the recorded lines are the gem's own; the url check after it refuses the same entry) |
| 123, 125, 128, 137, 138, 140–142 | a v13 project lock (`vendor/pnpm_lock/v13.rs`): integrity drift, a changed integrity target, a new member's range, our own override as the original, the importer record, the tar target, obsolete keys, a catalog's consumer | one to four tests each of `v13_tests` and `tar_tests` |
| 120–122, 124, 126, 127, 129 | two possible targets, a hosted parent that depends on the target, a live version that drifted, a recorded original without an integrity, a restored lock that still names the artifact, a catalog range `catalog` and `catalogs.default` give differently, recorded catalog ranges that differ | **nothing** |
| 130, 131, 133, 135, 139 | parent selectors (`vendor/pnpm_lock/tar_overrides.rs`): a release with build metadata, a live parent's key retired, a selector that reaches another release, a v9 inline map, a directory parent without a version | one to three tests each |
| 132, 134, 136, 143 | a selector whose value is not our file is retired, a user's local parent counts, a quoted or commented v9 reference, a selector for another child is retired | **nothing** |
| 145, 147, 149 | the v13 graph (`formats/pnpm/v13/graph.rs`): a deduped optional peer, a revision pin, a resolution that is no simple tarball | one or two tests each |
| 144, 146, 148 | the new key already taken, a release resolved through a catalog, an entry with no registry integrity | **nothing** |
| 150–153, 155 | JVM cache roots (`crawlers/jvm_cache.rs`, `maven_crawler.rs`): any `cache` directory is Ivy, `https/<host>` is a repository root, a root's layout unchecked, a symlinked spelling listed twice, Scala caches for any project | one to three tests each of `jvm_cache::tests` and `scala_cache_tests` |
| 154, 156, 157 | a Gradle build lists `~/.m2` first, unsafe coordinates are located, any directory is a Gradle hash directory | **nothing** |

47 of the 78 fail a test. 29 survive core's 9,699 tests and all 223 CLI
binaries (6,478 passed, the five failures a clean run has as root, 570
ignored; the ignored real-tool suites were not run), and 87 and 94 cover each
other.

`zz_recover_probe.rs` (for the end of `recover_tests.rs`, `--nocapture
zz_probe_recover_guards`) runs the case behind 98, 100, 101, 104, 105, 106,
111 and 115 on `main`'s code: the results are in the 01-02 03Z entry. The
pnpm and JVM survivors were read, not probed.

## The fourth set: the lock inventory and the rewriters behind the golden sweeps (`mutate4.py`)

`lastseen.py` still listed `vendor/lock_inventory/tests.rs` (4,682 lines)
and the `*_equivalence_tests.rs` sweeps of Go, Python, pnpm and Composer as
never named (01-02 05Z).

`python3 mutate4.py <repository>` puts 35 mutants (32 edits), numbered 160
to 188 and 200 to 207, behind the same helper (do not run it on a tree
another `mutate*.py` changed). One build (4 min), then `run.sh` as above,
or `groups4.sh <repository> <binary> <out>` for each mutant over its area.

01-02 05Z, 585a105. The clean run: 9,698 passed, 1 ignored (9,700 with the
two probes of `../pnpmgates/` in the tree).

| n | Mutant | Fails |
|---|---|---|
| 160 | npm inventory: Rush's locks are not value-guarded | **nothing in core** |
| 161 | the same: the live sibling of a refused pnpm lock is not guarded | **nothing in core** |
| 162 | the same: a refused pnpm lock read alone is not guarded | **nothing in core** |
| 163 | the same: `shrinkwrap.yaml` is not guarded | **nothing in core** |
| 164 | the same: member locks without a root lock are not guarded | **nothing in core** |
| 165 | the same: the routed lock is not guarded | `package_lock_inventories_registry_entries` |
| 166 | a hosted pin keeps its integrity in a lock pnpm does not read | `pnpm_lockfile_off_withholds_hosted_pins` |
| 167 | the same rule also under Rush | **nothing in core** |
| 168, 169 | the collapse ignores the verifier, the env document | one each |
| 170, 171 | `go.sum`: `/go.mod` lines are listed, a hash that is not `h1:` is taken | **nothing in core** (the collapse keeps the first line of a pair) |
| 172 | `go.sum`: an unsafe module path is listed | `go_sum_skips_short_and_unsafe_lines` |
| 173 | `http_url` takes any URL | three |
| 174, 175 | the `shrinkwrap.yaml` and the refused-version fallbacks run on any refusal | **nothing in core** |
| 176 | a Plug'n'Play refusal is not passed on | four |
| 177 | `package-lock.json`: our vendored spec is listed | `package_lock_inventories_registry_entries` |
| 178 | Yarn classic: our vendored block is listed | `vendor::yarn_layering_tests::classic_vendor_rewrites_only_target_block_and_stays_parseable` (the one failure of the whole suite with all 15 survivors on; not run alone) |
| 181 | member locks are not read beside a root lock | **nothing in core** |
| 182, 183 | an unparseable `package-lock.json`, an unsupported `bun.lock` gives no diagnosis | two, one |
| 184, 185 | the npm, the gem diagnosis is dropped from the union | five, one |
| 186 | the selected-ecosystems filter is ignored | `selected_inventory_uses_the_same_locks_as_the_full_inventory` |
| 187 | the every-lock view collapses npm | `env_document_instances_never_displace_project_instances` |
| 188 | `lookup` compares purls as text | two |
| 200 | Go rewrite: a malformed `h1:` hash is pinned | the golden sweep and two more |
| 201 | npm rewrite: a linked copy is pinned | the golden sweep and three more |
| 202 | Yarn classic rewrite: an aliased block is pinned | the golden sweep and two more |
| 203 | Yarn classic rewrite: an empty sha1 is taken | `issue_558_yarn_classic_refuses_a_dep_without_sha1` (not the sweep: its generator writes no empty sha1) |
| 204 | Composer rewrite: our vendored entry is repointed | nothing in core; the CLI's `mode_migration_composer` (`scan_hosted_leaves_a_vendored_entry_without_a_ledger_alone`) |
| 205 | pnpm hosted plan: a package with a local dependency is pinned | nothing in the core library; core's `tests/pnpm_hosted.rs` (`a_package_with_a_local_dependency_is_not_taken_off_the_registry`) |
| 206 | POM parser: a line that closes a skipped section is read | the project-shaped sweep and two more |
| 207 | POM parser: a `${…}` groupId of the parent is taken | **nothing in core** |

The 15 that fail nothing in their own area pass the whole core suite with
all of them on but for the one test of 178. The other CLI suites were not
run with the mutants.

`zz_route_probe.rs` (into `vendor/lock_inventory/`, with `#[cfg(test)] mod
zz_route_probe;` in its `mod.rs`) lists what each of eight npm inventory
routes names for a lock with unsafe coordinates (`../evil@1.0.0`,
`a/b@1.0.0`, `escape@../../up`, `@scope/../x@1.0.0`, a `package-lock.json`
version `../../escape`). On `main`'s code every route lists the safe
package alone. With `SPMUT=16<n>` the route of that mutant, and only that
route, lists the unsafe ones: each guard is the only thing that drops them
there, and only the routed lock's has a test.

The golden comparer (`golden.rs`) was read: it compares every line and the
line count, each of the eight `Sweep::start` calls has its `finish()`, and
every golden file holds cases.

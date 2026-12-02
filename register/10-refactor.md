<!-- arch-audit-register -->
## Register

[agent] Rendered from `register/10-refactor.md` on `arch-audit/ledger`.

_Last updated 2026-12-02 · 73 runs under this charter · `main` at 9f2bc04._

### In flight
| PR | Issue | State |
|---|---|---|
| #2427 | #2404 | ready; it asks about `pinChanged` |
| #2428 | #2414 | ready; then the undo's reconcile |

**Next PR:** #2381 (false VEX; after #2425), #2403, #2413, #2380, #2387, #2359, #2353, #2362, #2360, #2375, #2305, #2308, #2310, #2312, #2314 and #2317, #2355, #2364, #2367, #2377, #2287, #2330, #2332, #2290, #2299, #2327 with #2334, #2318, #2348 with #2351, #2321, #2286, #2289, #2315, #2336, #2337, #2345, #2339, #2349 and #2361. Then #2259, #2294, #2296, #2271, L22, #647, #1917, #1926, #1860, #1836, #2306, #2322, #2324, #2328, #2344, #2346, #2356, #2368, #2370, #2371, #2383, #2385, #2401, #2412 and #594 (low), #2319, #2333, #1970, #2363, #2365, #2419, #2421 and #2429 (test only). #2277, #2297, #2309, #2340, #2347 and #2366 wait for a maintainer's answer. Contract sentences for #2393, #2396, #2427: after #2425 and #2402.

### Merged
| PR | Fixed |
|---|---|
| #2390, #2393, #2396 | cleanup deleted the user's files beside a manifest outside `.socket/` (#2301); a false `not_affected` for a Maven module's own range (#2378) and an undeclared pnpm override (#2382) |
| #2261, #2265, #2267, #2250, #2246 | an unreadable vendor ledger passed over (#2253, #2249, #1910); a vlt copy read as a hosted pin (#2254); Gradle tests that ignored `--global-prefix` (#1982) |

### Leads
| ID | Problem | Where | Status |
|---|---|---|---|
| L01–L03, L05, L10–L12, L16–L20, L79, L97, L133 | — | in the entries | rejected (12) or already fixed (L05, L11, L12) |
| L04, L07, L21, L23, L24 | — | CLI `vlt_heal.rs`, `scan/gc.rs`, `vendor.rs` | fixed (#2265: L04; #2261: the rest) |
| L43, L104, L107, L115 | — | named in the PRs | fixed (#2390, #2393, #2396) |
| L122, L128 | — | core `vex/discover/npm.rs`, `vendor/go_mod_edit.rs` | in PR #2427, #2428 |
| L134, L135 | `--offline` gates no test fails without: Cargo, Gradle and gem unwinds (L134); nine more (L135) | the 12-01 23:14Z entry | filed #2429; L135 to verify |
| L119, L120, L124, L125 | — | in the entries | filed #2382, #2312, #2348 (comments) |
| L08, L09, L13, L15, L26–L29, L31, L32, L35, L39, L45, L62, L66, L70, L73, L76, L80, L87, L110, L112, L116–L118, L123, L130, L131 | — | in the entries | out of charter; L09, L15, L26, L31, L87, L110, L112 need a decision; the contract allows L27 to L29, L32, L35, L45. L130, L131 are in #2419 |
| L22 | the prune GC raises no Go undo warning after it reverts a vendored Go module | CLI `vendor.rs` | filed #1910 |
| the other leads from L06 to L132 | — | in the issues | filed #2259 to #2429: this routine's 70 others in Next PR |

Issues: #1910 fixed in part (#2246, #2261; L22 open); #1014, #1963, #717, #815 closed as false; #1917, #1926, #1860, #647, #1836, #594, #1970 confirmed; #1114 fixed in part (#2229; the CI janitor's); 41 more out of charter, in the entries. Every issue open at 18:56Z of 12-01 was looked at.

### Areas examined
| Area | Date | `main` | Found |
|---|---|---|---|
| agent mode's undo, prune, output and broken inputs; `--json` / `--silent`; Gradle; vlt heal; failing toolchains; credentials in project files; purl spellings; cache crawls; hosted on 20 tools, vendored on 8; `socket.yml` policy and filter; telemetry; `vex --grype-config`; socket-cli config; a monorepo; patch API failing mid-run; `report`; `--update`; a newer patch; linked `.socket/` stores; contract's `jq` recipes; in-memory hosted engine; update notice; partial hosted writes; project-patch gate; Cargo's agent mode; a native gem; copy each real tool loads; VEX flags; `--vex` after a failed host command; entrypoint command; closed pipes; rollout limit; undo, lock and drift flags; wrong blobs; linked installs; `-g` with seven real tools; committed trees; 154 gate mutants; patch mirror; failing writes; version and range readers; Node addon; boolean env spellings; pnpm route's cleanup; size limits; tarball and jar readers; VEX product detection; a merge conflict in five locks; path arguments and `--cwd`; `--prune` under filters; modes and owners; kills and signals; webpack build caches; installs and updates after a rewire; Bazel workspaces (no Bazel); v4.0.0 and v5.1.0 projects; escaping and hostile paths; npm launcher; `show`; Go and NuGet Docker suites; real .NET, scala-cli, sbt and Rush; proxies and block pages; npm mirrors; hosted undo on seven registries; release variants; `get`'s targets; `repair --download-only`; installer; pnpm build approvals; Go tools warning; bin shebang rule; store hard links; bundled copies; PyPI installs in place; withdrawn pins; hosted opt-out flags; settings file encodings; hosted lock shapes; `core.autocrlf` clones; patch file shapes; pip requirement files; Maven reactors; classifier requests no script names; a vendored run stopped at each write; half-wired trees; lock pins; `--offline` and `--dry-run` everywhere; an added file on a gem; Composer autoloaders and source installs; npm aliases; two ecosystems in one root; a manifest outside `.socket/`; a Maven module's version against a pin; pnpm overrides in each reader; opt-in and documented variables; a second filesystem; the Coursier and Ivy home; file modes; a cloned vendored Composer tree; Go's `exclude`, crawl scope and stale records; gem refresh; Go `replace` removals | 2026-11-25 to 12-02 | 332b3e8 to 9f2bc04 | the PRs and issues above; the rest clean |

### Notes
- Build with `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0`. Leave `CARGO_TARGET_DIR` unset: the Cargo suites' `apply` deletes fingerprints in it. Cold builds: 3 min each.
- CI's clippy is `cargo clippy --locked --workspace --all-features -- -D warnings`. `--all-targets` fails on `main`.
- `--cwd` defaults to `.`: absolutize it before walking `ancestors()`, and test via chdir under `#[serial]`. Run a path argument relative, as `.` and absolute with no `--cwd` (#2336).
- A write that returns 5xx may have landed: list first. Cite paths and lines, not permalinks (#2287).
- Set `SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1`. A patch API: `socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir <dir>` builds a hosted project for 20 package managers. Its env refuses outside registries; the real ones answer here (stand-in API, by-hand pins: 14:55Z of 11-29; npm: 12:55Z; the registry route: 08:55Z of 12-01). Fixtures: a held `apply.lock` (08:56Z of 11-26), a stand-in API (22:56Z; a real package: 00:55Z of 11-29), failure rules (00:55Z of 11-27), proxies (10:55Z of 11-29). PDM reaches loopback only with no proxy variable.
- Vendored mode runs on files alone: `vendor_ecosystem_fixtures` has ten projects; an ignored test holding `Server::project(<dir>)` open serves shell rows (08:55Z of 12-01); Maven shapes: `vendor_jvm_cli.rs`'s `fixture()`, then a real `mvn` (04:55Z of 11-30; hosted: 06:55Z of 12-01). Building a test rebuilds `target/debug/socket-patch` with core's test features: copy the plain binary aside first.
- A throwaway probe test over a lead's input settles it in a rebuild. For a test that can't fail, mutate production at the call site and keep the diff (#2267); many fit one build behind an env variable; trace which suites reach each gate first (12-01 23:14Z); a mutant that sends a request needs a counting mock. Claims: a test comment naming a half it never runs (#2419); a suite's one fixture shape (#2421). Run an opt-in test opted in (#2363).
- For a crash, stop the binary before each rename or unlink with the preload shim (08:55Z of 11-30); debug builds stop at `SOCKET_PATCH_FAILPOINT` names. For a rule every command shares, run them all over the bench's 21 fixtures and the ten vendored ones under `strace -f -e trace=connect` or a tree digest (10:55Z of 11-30).
- Notify the owner of each new issue of harm (through #2414), not of waiting PRs or more sites of a filed one.
- Run `/code-review high` until a pass finds no real defect (three did: #2396); run a finding before fixing it. Run the `cli` suite after touching a test file. Ask each pass for the smallest rule (#2390).
- `main` requires every review thread resolved, even when approved; a push dismisses no approval.
- Issue search: `gh api -X GET search/issues -f q='repo:SocketDev/socket-patch is:issue <words>'`. Per-tool routines file `bughunt` issues (`pm:<name>`): search the tool's own words and the rule's first. `git fetch --deepen=2500 origin main` makes `git log -S` work.
- Here: node, npm, pnpm 10.28, yarn 1, bun, uv, poetry, ruby, bundler, composer, java 21, mvn, gradle 8.14.3, go 1.24.7, gcc, cargo 1.93.1. PDM, Pipenv and Hatch install from PyPI as CI does; read `ci.yml` before writing "needs X". `dockerd` starts Docker: its suites, .NET 6, 8, 10 and scala-cli run (02:55Z of 11-29; offline: 08:55Z of 11-30). sbt: `sbt-launch-1.13.0.jar` from Maven Central (06:56Z of 11-29). Rush: `npm x -y @microsoft/rush@5.182.1`, `RUSH_*` unset. Any pnpm: `npm i pnpm@<v>`. `mount -t tmpfs`: a second filesystem. Not here: deno, bazel, conda, pixi, JDK 8, the public patch API. A refused fetch (sbt: 10:55Z of 12-01): don't retry, say what did not run. Composer installs from source (`git archive HEAD`: the dist's files).
- Real vlt: `scripts/install-vlt.sh 1.2.0 <dir>` prints the path for `SOCKET_PATCH_VLT_E2E_JS` (set `_VERSION` and `_REQUIRED=1`). Real Gradle: `SOCKET_PATCH_GRADLE_E2E_REQUIRED=1` and `--ignored`.
- Root failures that pass in CI: the chmod tests in `tests/repair` (2) and `in_process_redirect` (3), and `vlt_heal` with an unremovable lock. chmod doesn't stop root: a symlink to itself fails a stat, and `setpriv` runs as uid 1000 with `TMPDIR` under `target/`.
- Real `mvn`: an empty `MAVEN_REPO_LOCAL` for each cell (three `vendor::maven_repo` tests read the cache). Central 404s at random: use the retrying cache (06:55Z of 11-30). Ask it what a module builds before modelling inheritance (`mvncp.sh`: 02:55Z of 12-01).
- Ask the tool what it reads, then compare: `cargo metadata` (#2305), `uv run python` (#2308), `bundle exec ruby -e` (#2317), `java -XshowSettings:properties` for `user.home` (#2312), `go list -m` (#2412), at each release boundary the code names (pnpm 10.5.1: #2396). An agent-mode or `-g` Python run can write the OS Python: use `--dry-run`, or roll back and `dpkg --verify`. Run every spelling of a key (#2306) and a non-UTF-8 settings file (#2375). After a rewire, run the plain install over the old tree (#2353) and with each setting keyed by the package's id (#2372), then build cache-warm (#2339, #2340). After an in-place patch, run the app under each index its tool keeps (#2387). Give an sbt fixture its `target/` record (#2312).
- Put each wiring file back alone, change each lock pin alone, then run `vendor --check`, `vex` and `vendor --dry-run` (#2381, #2382; hosted: 14:55Z of 11-30). Lock off: nothing fails, read the installed bytes (#2403). A file one mode deletes can be what another mode's check reads: grep its name across modes (#2355). Type what CI and a developer type (#2359, #2364); test each exemption of a gate (#2360).
- Released means an ancestor of the tag. `main` builds as 5.1.0.
- Pick an area by counting the entries' words per flag and file. An issue's "not run" line is a lead. Compare a rule's contract verbs across backends (#2380).
- Go: scan with a module cache other projects filled, then `apply` and `apply --check` on a clone with its own (#2413). After a refusal run each undo, then the program (#2414). Key a removal as Go keys a `replace` (module and version) and run each drifted `go.mod` before review; a bump on real Go: 22:56Z of 12-01 (#2428).
- Before filing a drift between lock readers, read `docs/design/lock-model-divergences.md`.
- Nothing pushed names a model (`Assisted-by: Claude Code`); a branch can't be deleted. Re-check the open PRs mid-run. Before dropping a reference, run `list`, a re-scan and `rollback` (#2427).

<!-- arch-audit-register -->
## Register

[agent] Rendered from `register/10-refactor.md` on the [`arch-audit/ledger`](https://github.com/SocketDev/socket-patch/tree/arch-audit/ledger) branch.

_Last updated 2026-12-01 · 62 runs under this charter · `main` at 1b3f422 when examined._

### In flight
| PR | Issue | State |
|---|---|---|
| #2390 | #2301 | ready, awaiting review |

**Next PR:** #2378, #2381 and #2382 (false VEX), #2380 (breaks Gradle builds), #2387 (breaks a PHP app), #2372 (unreleased), #2359 (sbt drops `set`), #2353 (unreleased), #2362, #2360, #2375 (unreleased), #2303, #2305, #2308, #2310, #2312, #2314 and #2317 (#2312 and #2314 share a fix), #2355, #2364, #2367, #2377, #2287, #2330, #2332, #2290, #2299, #2327 with #2334, #2318, #2348 with #2351, #2321, #2286, #2289, #2315, #2336, #2337, #2345, #2339, #2349 and #2361. Then #2259, #2294, #2296, #2271, L22, #647, #1917, #1926, #1860, #1836, #2194, #2306, #2322, #2324, #2328, #2344, #2346, #2356, #2368, #2370, #2371, #2383, #2385 and #594 (low), #2319, #2333, #1970, #2363 and #2365 (test only). #2277, #2297, #2309, #2340, #2347 and #2366 wait for a maintainer's answer.

### Merged
| PR | Fixed |
|---|---|
| #2261 | `scan --prune` passed clean over an unreadable vendor ledger and a still-wired orphan dir (#2253, part of #1910). 5af6187 |
| #2265 | an unchecked vlt copy after a rollback or a takeover read as a hosted pin (#2254). e46554c |
| #2267 | the Gradle `--global-prefix` tests passed with the flag ignored (#1982). e31a3e4 |
| #2250 | `remove` and `rollback <target>` said "No patch found" over an unreadable vendor ledger (#2249). ff949a3 |
| #2246 | `scan --prune` read a still-installed file's keep as drift and lost a failed revert's reason (part of #1910). ddf322a |
| #2241 | old charter, no defect. Take no further T55 slices |

Earlier sweep PRs: `review/2026-11-v2/register/90-refactor.md`.

### Leads
| ID | Problem | Where | Status |
|---|---|---|---|
| L01–L03, L05, L10–L12, L16–L20, L79, L97 | (collapsed) | named in the entries | rejected (11; L18, L19 read, the rest ran) or already fixed (L05, L11, L12) |
| L04, L07, L21, L23, L24 | (collapsed) | CLI `vlt_heal.rs`, `scan/gc.rs`, `vendor.rs` | fixed (#2265: L04; #2261: the rest) |
| L43 | cleanup beside a manifest outside `.socket/` deletes project files | core `cleanup_blobs.rs` | in PR #2390 |
| L08, L09, L13, L15, L26–L29, L31, L32, L35, L39, L45, L62, L66, L70, L73, L76, L80, L87, L110, L112 | (collapsed) | named in the entries | out of charter; L09, L15, L26, L31, L87, L110 and L112 need a decision the contract doesn't settle. The contract allows L27 to L29, L32, L35 and L45. All ran but L28 and L29; L08 and L13 read |
| L22 | the prune GC raises no Go undo warning after it reverts a vendored Go module | CLI `vendor.rs` `run_vendor_gc` | filed #1910 (its last bullet); ran |
| L06, L14, L25, L30, L33, L34, L36–L38, L40–L42, L44, L46–L61, L63–L65, L67–L69, L71, L72, L74, L77, L78, L81–L86, L88–L96, L98–L109, L111 | (collapsed) | named in the issues | filed #2259 to #2387: this routine's 68 other issues in the Next PR line; each ran |
| L113, L114 | a failed download removes the user's empty `blobs/` beside a relocated manifest; a killed one's `.socket-dl-*` file is never swept | CLI `agent_download.rs`, core `cleanup_blobs.rs` | to verify |

Issues looked at:

| Issue | Status |
|---|---|
| #1910 | fixed in part (#2246, #2261); the Go undo warning is confirmed (L22) |
| #1014, #1963, #717, #815 | rejected and closed; each ran |
| #1917, #1926, #1860, #647, #1836, #594 (L75), #1970, #2194 | confirmed; each ran. #1926: a third copy (its comment) |
| 41 issues, named in the entries | out of charter; each ran or was read (14 read only) |
| #1114 | fixed in part (#2229); the CI janitor holds the rest |
| the other 29 open issues | out of charter by title, or "Decide:" issues. Every `arch-audit` issue open at 14:55Z of 11-30 was looked at |

### Areas examined
| Area | Date | `main` | Found |
|---|---|---|---|
| agent mode's undo, prune, output and broken inputs; `--json` / `--silent`; Gradle; vlt heal; failing toolchains; credentials in project files; purl spellings; cache crawls; hosted mode on 20 package managers, vendored on 8; `socket.yml` policy and filter; telemetry; `vex --grype-config`; socket-cli config; a monorepo; patch API failing mid-run; `report`; `--update`; a newer patch; linked `.socket/` stores; contract's `jq` recipes; undo targets; in-memory hosted engine; update notice; partial hosted writes; project-patch gate; Cargo's agent mode; a native-extension gem; copy each real tool loads; VEX flags; `--vex` after a failed host command; entrypoint command; closed pipes; rollout limit; undo, lock and drift flags; wrong blobs; linked installs; `-g` with seven real tools; committed trees through Git; 44 gate mutants; patch mirror; failing writes; version and range readers; escaping paths; Node addon; boolean env spellings; pnpm route's cleanup; size limits; tarball and jar readers; VEX product detection; a merge conflict in five locks; path arguments and `--cwd` spellings; `--prune` under filters; modes and owners; kills and signals; webpack build caches; installs and updates after a rewire; Bazel workspaces, without Bazel; projects v4.0.0 and v5.1.0 wrote; 17 hostile paths; npm launcher; `show`; Go and NuGet Docker suites; real .NET, scala-cli, sbt and Rush; uid 1000; a real terminal; proxies and block pages; npm mirrors; hosted undo on seven registries; release variants; `get`'s targets; `repair --download-only`; installer; pnpm build approvals; Go tools warning; bin shebang rule; store hard links; bundled copies; PyPI installs in place; withdrawn pins; hosted opt-out flags; settings files in other encodings; hosted lock shapes; `core.autocrlf` clones; patch file shapes; pip requirement files; Maven reactors; classifier requests no script names; a vendored run stopped at each write; half-wired trees, vendored and hosted; lock pins; `--offline` and `--dry-run` everywhere; an added file on a gem; Composer autoloaders and source installs; npm aliases; two ecosystems in one root; a manifest outside `.socket/`, its links and spellings | 2026-11-25 to 12-01 | 332b3e8 to 1b3f422 | the PRs and issues above; the rest clean |

### Notes
- Build with `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0`. Leave `CARGO_TARGET_DIR` unset: the Cargo suites' `apply` deletes fingerprints in it. Cold builds: CLI 3 min, core's tests 4 (9 GB).
- CI's clippy is `cargo clippy --locked --workspace --all-features -- -D warnings`. `--all-targets` fails on `main`.
- `--cwd` defaults to `.`: absolutize it before walking `ancestors()`, and test via chdir under `#[serial]`. Run a path argument relative, as `.` and absolute with no `--cwd` (#2336).
- A write that returns 5xx may have landed: list first. Cite paths and lines, not permalinks (#2287).
- Set `SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1`. A patch API: `socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir <dir>` builds a hosted project for any of 20 package managers. Its env refuses outside registries, so undo a real project: the real registries answer here (stand-in API, by-hand pins: 14:55Z of 11-29; npm: 12:55Z). Fixtures: a held `apply.lock` (08:56Z of 11-26), a stand-in API (22:56Z; for a real package: 00:55Z of 11-29), failure rules (00:55Z of 11-27), proxies and block pages (10:55Z of 11-29). PDM reaches loopback only with no proxy variable.
- Vendored mode runs on files alone: `vendor_ecosystem_fixtures` has ten projects; a throwaway ignored test runs the binary with `Server::project(<dir>)` as the vendor service (20:56Z; 08:55Z of 11-30); Maven shapes: `vendor_jvm_cli.rs`'s `fixture()`, then a real `mvn` (04:55Z of 11-30). Building a test rebuilds `target/debug/socket-patch` with core's test features: copy the plain binary aside first.
- A throwaway probe test over the lead's input settles it in one rebuild. For a test that can't fail, mutate production at the call site and keep the diff (#2267); many mutants fit one build behind an env variable; call none a survivor before every suite naming its ecosystem ran. For an opt-in test, run it opted in (#2363).
- For a crash, stop the binary before each rename or unlink with the preload shim (08:55Z of 11-30); debug builds stop at `SOCKET_PATCH_FAILPOINT` names. For a rule every command shares, run them all over the bench's 21 fixtures and the ten vendored ones under `strace -f -e trace=connect` or a tree digest, each preview beside its run (10:55Z of 11-30).
- Notify the owner of each new issue of harm (through #2387), not of waiting PRs or more sites of a filed issue.
- Run `/code-review high` until a pass finds no real defect, and the `cli` suite after touching any test file (it ratchets `tests/`). Ask each pass for the smallest rule again (#2390).
- `main` requires every review thread resolved, even when approved. A push does not dismiss approvals.
- Issue search: `gh api -X GET search/issues -f q='repo:SocketDev/socket-patch is:issue <words>'`. Per-tool routines file `bughunt` issues (`pm:<name>`): search the tool's own words and the rule's first (#2302, #2194). `git fetch --deepen=2500 origin main` makes `git log -S` work.
- Here: node, npm, pnpm 10.28, yarn 1, bun, uv, poetry, ruby, bundler, composer, java 21, mvn, gradle 8.14.3, go 1.24.7, gcc, cargo 1.97.0 outside the repository (1.93.1 inside). PDM, Pipenv and Hatch install from PyPI as CI does (pins: 10:56Z of 11-27); read `ci.yml` before writing "needs X". `dockerd` starts Docker: the Docker suites, .NET 6, 8, 10 and scala-cli run (02:55Z of 11-29; offline: 08:55Z of 11-30). sbt: `sbt-launch-1.13.0.jar` from Maven Central (06:56Z of 11-29). Rush: `npm x -y @microsoft/rush@5.182.1`, `RUSH_*` unset. Not here: deno, bazel, conda, pixi, JDK 8, the public patch API; `npx npm@12` runs; any pnpm: `npm i pnpm@<v>`.
- Real-vlt legs: `scripts/install-vlt.sh 1.2.0 <dir>` prints the path for `SOCKET_PATCH_VLT_E2E_JS` (set `_VERSION` and `_REQUIRED=1`; registry cache: 01:34Z of 11-26). Real-Gradle tests: `SOCKET_PATCH_GRADLE_E2E_REQUIRED=1` and `--ignored`.
- Root failures that pass in CI: the chmod tests in `tests/repair` (2) and `in_process_redirect` (3), and `vlt_heal` with an unremovable lock. chmod doesn't stop root: a symlink to itself fails a stat, and `setpriv` runs as uid 1000 with `TMPDIR` under `target/` (pty: 04:56Z of 11-29).
- Real `mvn`: an empty `MAVEN_REPO_LOCAL` for each cell (three `vendor::maven_repo` tests read the cache). Maven Central 404s at random: use the retrying cache (06:55Z of 11-30).
- Ask the package manager what it reads, then compare: `cargo metadata` (#2305), `uv run python` (#2308), `bundle exec ruby -e` with `$LOADED_FEATURES` (#2317), from a workspace member and another virtualenv. An agent-mode or `-g` Python run can write the OS Python: use `--dry-run`, or roll back and run `dpkg --verify`. Run every spelling of a key (#2306) and a non-UTF-8 settings file (#2375). After a rewire, run the plain install over the old tree (#2353) and with each setting keyed by the package's id (#2372), then build cache-warm (#2339, #2340). After an in-place patch, run the app under each index its tool keeps (#2387).
- Put each wiring file back alone, change each lock pin alone, then run `vendor --check`, `vex` and `vendor --dry-run` (#2381, #2382; hosted: 14:55Z of 11-30). A file one mode deletes can be what another mode's check reads: grep its name across modes (#2355). Type what CI and a developer type (#2359, #2364); test each exemption of a gate (#2360).
- Released means an ancestor of the tag. `main` builds as 5.1.0.
- Pick an area by counting the entries' words per flag and file, or from their "Not run" lines; `grep -rniE 'mirrors `|twin of'` lists the self-declared rule copies. Compare the verbs of a rule's contract codes across backends ("declares", "resolves": #2380).
- Before filing a drift between lock readers, read `docs/design/lock-model-divergences.md`.

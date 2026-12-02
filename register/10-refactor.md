<!-- arch-audit-register -->
## Register

[agent] Rendered from `register/10-refactor.md` on `arch-audit/ledger`.

_Last updated 2026-12-02 · 80 runs under this charter · `main` at 2440352._

### In flight
| PR | Issue | State |
|---|---|---|
| #2453 | #2381 | ready |

**Next PR:** #2439 (free), #2450 (wants a word), #2413's second point (wants a word), #2380, #2387, #2359, #2362, #2360, #2375, #2305, #2308, #2310, #2312, #2314 and #2317, #2355, #2364, #2367, #2377, #2448, #2330, #2332, #2290, #2299, #2327 with #2334, #2318, #2351 (after #2451), #2321, #2286, #2289, #2315, #2336, #2337, #2345, #2339, #2349 and #2361. Then #2259, #2294, #2296, #2271, L22, #647, #1917, #1926, #1860, #1836, #2306, #2322, #2324, #2328, #2344, #2346, #2356, #2368, #2370, #2371, #2383, #2385, #2401, #2412 and #594 (low), #2319, #2333, #1970, #2363, #2365, #2419, #2421 and #2429 (test only). #2455 after #2453. #2277, #2297, #2309, #2340, #2347 and #2366 wait for a maintainer's answer. Contract sentences for #2393, #2396, #2427: free; for #2453: after #2451.

### Merged
| PR | Fixed |
|---|---|
| #2390, #2393, #2396, #2427, #2428, #2431, #2441, #2445 | #2301 (cleanup deleted the user's files); #2378, #2382, #2404, #2403 (false `not_affected`); #2414 (a Go undo unpatched the build); #2413's workspace half; #2287 (printed credentials) |

### Leads
| ID | Problem | Where | Status |
|---|---|---|---|
| 17 leads, L01 to L143 | — | in the entries | rejected (14) or already fixed (L05, L11, L12) |
| 15 leads, L04 to L140 | — | named in the PRs | fixed (ten PRs, #2261 to #2445) |
| L106 | — | #2381 | in PR #2453 |
| L119, L120, L124, L125 | — | in the entries | filed #2382, #2312, #2348 (comments) |
| 31 leads, L08 to L144 | — | in the entries | out of charter; L09, L15, L26, L31, L87, L110, L112 need a decision; the contract allows L27 to L29, L32, L35, L45. L130, L131 are in #2419 |
| L22 | the prune GC raises no Go undo warning after it reverts a vendored Go module | CLI `vendor.rs` | filed #1910 |
| the other leads from L06 to L145 | — | in the issues | filed #2259 to #2455 (L134, L135: #2429; L141: #2450; L145: #2455): in Next PR |

Issues: #1910 fixed in part (#2246, #2261; L22 open); #1014, #1963, #717, #815 closed as false; #1917, #1926, #1860, #647, #1836, #594, #1970 confirmed; 41 more out of charter. All open at 18:56Z of 12-01 were looked at.

### Areas examined
| Area | Date | `main` | Found |
|---|---|---|---|
| agent mode's undo, prune, output and broken inputs; `--json` / `--silent`; Gradle; vlt heal; failing toolchains; credentials in project files; purl spellings; cache crawls; hosted on 20 tools, vendored on 8; `socket.yml` policy and filter; telemetry; `vex --grype-config`; socket-cli config; a monorepo; patch API failing mid-run; `report`; `--update`; a newer patch; linked `.socket/` stores; contract's `jq` recipes; in-memory hosted engine; update notice; partial hosted writes; project-patch gate; Cargo's agent mode; a native gem; copy each real tool loads; VEX flags; `--vex` after a failed host command; entrypoint command; closed pipes; rollout limit; undo, lock and drift flags; wrong blobs; linked installs; `-g` with seven real tools; committed trees; 154 gate mutants; patch mirror; failing writes; version and range readers; Node addon; boolean env spellings; pnpm route's cleanup; size limits; tarball and jar readers; VEX product detection; a merge conflict in five locks; path arguments and `--cwd`; `--prune` under filters; modes and owners; kills and signals; webpack build caches; installs and updates after a rewire; Bazel workspaces; v4.0.0 and v5.1.0 projects; escaping and hostile paths; npm launcher; `show`; Go and NuGet Docker suites; real .NET, scala-cli, sbt and Rush; proxies and block pages; npm mirrors; hosted undo on seven registries; release variants; `get`'s targets; `repair --download-only`; installer; pnpm build approvals; Go tools warning; bin shebang rule; store hard links; bundled copies; PyPI installs in place; withdrawn pins; hosted opt-out flags; settings file encodings; hosted lock shapes; `core.autocrlf` clones; patch file shapes; pip requirement files; Maven reactors; classifier requests no script names; a vendored run stopped at each write; half-wired trees; lock pins; `--offline` and `--dry-run` everywhere; an added file on a gem; Composer autoloaders and source installs; npm aliases; two ecosystems in one root; a manifest outside `.socket/`; a Maven module's version against a pin; pnpm overrides in each reader; opt-in and documented variables; a second filesystem; the Coursier and Ivy home; file modes; a cloned vendored Composer tree; Go's `exclude`, crawl scope (module and workspace), stale records, `replace` removals, a named `GOWORK`; gem refresh; pnpm 10's override maps with the lock off; the URL redactor; real Yarn berry; vendored Cargo under `cargo update` / `add`; a NuGet lock after `--force-evaluate` | 2026-11-25 to 12-02 | 332b3e8 to 2440352 | the PRs and issues above; the rest clean |

### Notes
- Build with `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0`. Leave `CARGO_TARGET_DIR` unset: the Cargo suites' `apply` deletes fingerprints in it.
- CI's clippy is `cargo clippy --locked --workspace --all-features -- -D warnings`. `--all-targets` fails on `main`.
- `--cwd` defaults to `.`: absolutize it before walking `ancestors()`, and test via chdir under `#[serial]`. Run a path argument relative, as `.` and absolute with no `--cwd` (#2336).
- A write that returns 5xx may have landed: list first. Cite paths, not permalinks.
- Set `SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1`. A patch API: `socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir <dir>` builds a hosted project for 20 package managers. Its env refuses outside registries; the real ones answer here (by-hand pins: 14:55Z of 11-29). Fixtures: a held `apply.lock` (08:56Z of 11-26), a stand-in API (22:56Z; a real package: 00:55Z of 11-29), failure rules (00:55Z of 11-27), proxies (10:55Z of 11-29). PDM reaches loopback only with no proxy variable.
- Vendored mode runs on files alone: `vendor_ecosystem_fixtures` has ten projects; an ignored test holding `Server::project(<dir>)` open serves shell rows (08:55Z of 12-01; hosted berry: 12:56Z of 12-02); Maven shapes: `vendor_jvm_cli.rs`'s `fixture()`, then a real `mvn` (04:55Z of 11-30; hosted: 06:55Z of 12-01). Building a test rebuilds `target/debug/socket-patch` with core's test features: copy the plain binary aside first.
- A probe test over a lead's input settles it in a rebuild. For a test that can't fail, mutate production at the call site (#2267); many fit one build behind a switch read from a file; trace which suites reach each gate first (12-01 23:14Z) and grep a handed-down flag's readers; a mutant that sends a request needs a counting mock. Claims: a test comment naming a half it never runs (#2419); a suite's one fixture shape (#2421). Run an opt-in test opted in (#2363).
- For a crash, stop the binary before each rename or unlink with the preload shim (08:55Z of 11-30); debug builds stop at `SOCKET_PATCH_FAILPOINT` names. For a rule every command shares, run them all over the bench's 21 fixtures and the ten vendored ones under `strace -f -e trace=connect` or a tree digest (10:55Z of 11-30).
- Notify the owner of each new issue of harm (through #2455), not of waiting PRs.
- Run `/code-review high` until a pass finds no real defect; give the reviewer binaries and real tools; run a finding, and its fix, before applying it. Run the `cli` suite after touching a test file. Ask each pass for the smallest rule. Fuzz a text helper alone before widening its callers (`rustc --test utils/redact.rs`), and grep every suite for the text a message change touches (#2445).
- `main` requires every review thread resolved; a push dismisses no approval.
- Issue search: `gh api -X GET search/issues -f q='repo:SocketDev/socket-patch is:issue <words>'`. Per-tool routines file `bughunt` issues (`pm:<name>`): search the tool's own words and the rule's first. `git fetch --deepen=2500 origin main` makes `git log -S` work.
- Here: node, npm, pnpm 10.28, yarn 1, bun, uv, poetry, ruby, bundler, composer, java 21, mvn, gradle 8.14.3, go 1.24.7, gcc, cargo 1.93.1. PDM, Pipenv and Hatch install from PyPI. `dockerd` starts Docker: its suites, .NET 6, 8, 10 and scala-cli run (02:55Z of 11-29; offline: 08:55Z of 11-30; SDK 8 by hand: 12-02). sbt: `sbt-launch-1.13.0.jar` from Maven Central (06:56Z of 11-29). Rush: `npm x -y @microsoft/rush@5.182.1`, `RUSH_*` unset. Any pnpm: `npm i pnpm@<v>`. Yarn berry: `npm i @yarnpkg/cli-dist@<v>`; corepack needs `COREPACK_NPM_REGISTRY=https://registry.npmjs.org`. Not here: deno, bazel, conda, pixi, JDK 8, the public patch API. A refused fetch (sbt: 10:55Z of 12-01): don't retry, say what did not run. Composer installs from source (`git archive HEAD`: the dist's files).
- Real vlt: `scripts/install-vlt.sh 1.2.0 <dir>` prints the path for `SOCKET_PATCH_VLT_E2E_JS` (set `_VERSION` and `_REQUIRED=1`). Real Gradle: `SOCKET_PATCH_GRADLE_E2E_REQUIRED=1` and `--ignored`.
- Root failures that pass in CI: the chmod tests in `tests/repair` (2) and `in_process_redirect` (3), and `vlt_heal` with an unremovable lock. chmod doesn't stop root: a symlink to itself fails a stat, and `setpriv` runs as uid 1000 with `TMPDIR` under `target/`.
- Real `mvn`: an empty `MAVEN_REPO_LOCAL` for each cell (three `vendor::maven_repo` tests read the cache). Central 404s at random: use the retrying cache (06:55Z of 11-30). Ask it what a module builds before modelling inheritance (`mvncp.sh`: 02:55Z of 12-01).
- Ask the tool what it reads and which release runs (#2441), then compare: `cargo metadata` (#2305), `uv run python` (#2308), `bundle exec ruby -e` (#2317), `java -XshowSettings:properties` for `user.home` (#2312), `go list -m` (#2412), at each release boundary the code names (pnpm 10.5.1: #2396). An agent-mode or `-g` Python run can write the OS Python: use `--dry-run`, or roll back and `dpkg --verify`. Run every spelling of a key (#2306) and a non-UTF-8 settings file (#2375). After a rewire, run the plain install over the old tree (#2353) and with each setting keyed by the package's id (#2372), then build cache-warm (#2339, #2340). After an in-place patch, run the app under each index its tool keeps (#2387). Give an sbt fixture its `target/` record (#2312).
- Put each wiring file back alone, change each lock pin alone, then run `vendor --check`, `vex` and `vendor --dry-run` (#2381, #2382; hosted: 14:55Z of 11-30). Lock off: nothing fails, read the installed bytes (#2403). A file one mode deletes can be what another mode's check reads: grep its name across modes (#2355). Type what CI and a developer type (#2359, #2364); test each exemption of a gate (#2360).
- Pick an area by counting the entries' words per flag and file. An issue's "not run" line is a lead. Compare a rule's contract verbs across backends (#2380), and an everyday command per backend (#2450).
- Go: scan with a module cache other projects filled, then `apply` and `apply --check` on a clone with its own (#2413). After a refusal run each undo, then the program (#2414). Key a removal as Go keys a `replace`, and run each drifted `go.mod` before review (#2428; real Go: 22:56Z of 12-01). Workspaces and Go patches for the stand-in API: 00:56Z of 12-02.
- A narrower crawl is a prune hazard: build each state where `main` finds what the new scope would not, then run `scan --sync` and `apply --check` (#2431).
- Before filing a lock-reader drift, read `docs/design/lock-model-divergences.md`.
- Follow a printed remedy to its end with the real tool, with and without a manifest (`vendor` does nothing with none) and offline (#2453).
- Nothing pushed names a model (`Assisted-by: Claude Code`); a branch can't be deleted. Re-check the open PRs and the ledger mid-run (a merge lifts the limit); a push is a heartbeat. Before dropping a reference, run `list`, a re-scan and `rollback` (#2427).

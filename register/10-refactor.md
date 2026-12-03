<!-- arch-audit-register -->
## Register

[agent] Rendered from `register/10-refactor.md` on `arch-audit/ledger`.

_Last updated 2026-12-03 · 93 runs under this charter · `main` at d987721._

### In flight
| PR | Issue | State |
|---|---|---|
| #2453 | #2381 | ready |
| #2458 | #2439 | ready |
| #2461 | #2448 | ready |

**Next PR:** #2450 and #2413's second point (want a word), #2348 (Cargo, Go, Composer), #2489, #2474, #2380, #2387, #2359, #2362, #2360, #2375, #2305, #2308, #2310, #2312, #2314, #2355, #2364, #2367, #2377, #2330, #2332, #2290, #2299, #2327 with #2334, #2318, #2351, #2321, #2286 with #2466 to #2469, #2472, #2477, #2315, #2336, #2337, #2345, #2339, #2349 and #2361. Then #2259, #2294, #2296, #2271, L22, #647, #1917, #1926 with #2465, #1860, #1836, #2306, #2322, #2324, #2328, #2344, #2346, #2356, #2368, #2370, #2371, #2383, #2385, #2401, #2412, #2462, #2486, #2487 and #594 (low), #2319, #2333, #1970, #2363, #2365, #2419, #2421 and #2429 (test only). #2455 after #2453. #2277, #2297, #2309, #2340, #2347, #2366, #2475 and #2480 wait for an answer. Contract sentences for #2393, #2396, #2427, #2453, #2458: after #2459.

### Merged
| PR | Fixed |
|---|---|
| #2390, #2393, #2396, #2427, #2428, #2431, #2441, #2445 | #2301 (cleanup deleted the user's files); #2378, #2382, #2404, #2403 (false `not_affected`); #2414 (a Go undo unpatched the build); #2413's workspace half; #2287 (printed credentials) |

### Leads
| ID | Problem | Where | Status |
|---|---|---|---|
| 19 leads, L01 to L167 | — | in the entries | rejected (16) or already fixed (L05, L11, L12) |
| 15 leads, L04 to L140 | — | named in the PRs | fixed (ten PRs, #2261 to #2445) |
| L106, L136, #2448 | — | #2381, #2439 | in PR #2453, #2458, #2461 |
| L119, L120, L124, L125, L161, L169 | — | in the entries | filed #2382, #2312, #2348, #2477, #2487 (comments) |
| 36 leads, L08 to L170 | — | in the entries | out of charter; L09, L15, L26, L31, L87, L110, L112 need a decision; the contract allows L27 to L29, L32, L35, L45. L130, L131 are in #2419 |
| L22 | prune GC: no Go undo warning after it reverts a vendored Go module | CLI `vendor.rs` | filed #1910 |
| other leads, L06 to L168 | — | in the issues | filed #2259 to #2489: in Next PR |

Issues: #1910 fixed in part (#2246, #2261; L22 open); #1014, #1963, #717, #815 closed as false; seven confirmed (in Next PR); 41 more out of charter. All open at 12-03 18:58Z were seen.

### Areas examined
| Area | Date | `main` | Found |
|---|---|---|---|
| agent undo, prune, output, broken inputs; `--json` / `--silent`; Gradle; vlt heal; failing toolchains, writes; credentials in project files; purl spellings; cache crawls; hosted on 20 tools, vendored on 8; `socket.yml` policy and filter; telemetry; `vex --grype-config`; socket-cli config; monorepos; patch API failing mid-run; `report`, `show`; `--update`, its notice; newer patches; linked `.socket/` stores and installs; contract's `jq` recipes; in-memory hosted engine; partial hosted writes; project-patch gate; Cargo's agent mode; native gems; copy each real tool loads; VEX flags, product detection; `--vex` after a failed command; entrypoint command; rollout limit; undo, lock and drift flags; wrong blobs; `-g` with seven real tools; committed trees; 154 gate mutants; patch and npm mirrors; version, range, tarball and jar readers; Node addon; boolean env spellings; pnpm route's cleanup; size limits; merge conflicts in five locks; path arguments and `--cwd`; `--prune` under filters; modes and owners; kills, signals, closed pipes; webpack caches; installs after a rewire; Bazel workspaces; v4.0.0 and v5.1.0 projects; escaping and hostile paths; npm launcher; Go, NuGet Docker suites; real .NET, scala-cli, sbt, Rush; proxies and block pages; hosted undo on seven registries; release variants; `get`'s targets; `repair --download-only`; installer; pnpm build approvals; Go tools warning; bin shebang rule; store hard links; bundled copies; PyPI installs in place; withdrawn pins; hosted opt-out flags; settings file encodings; hosted lock shapes; sources in each mode; `core.autocrlf` clones; patch file shapes; pip requirement files; Maven reactors, module versions; classifier requests no script names; vendored runs stopped per write; half-wired trees; lock pins; `--offline`, `--dry-run` everywhere; added gem files; Composer autoloaders, source installs, cloned trees; npm aliases; two ecosystems, several projects per root; manifests outside `.socket/`; pnpm overrides in each reader, pnpm 10 maps, lock off; documented variables; second filesystems; Coursier and Ivy homes; file modes; Go's `exclude`, crawl scope, stale records, `replace` removals, a named `GOWORK`; gem refresh; URL redactor; real Yarn berry; vendored Cargo under `cargo update` / `add`; NuGet locks after `--force-evaluate`; permission entries; pip and uv `RECORD`; undo, prune, replacement across scopes, shared caches, unread locks, absent ecosystems; prune keeps as mutants; PDM, Pipenv wheels; nested venvs; agent plain output; child env; verbatim remedies; Docker layers | 2026-11-25 to 12-03 | 332b3e8 to d987721 | the PRs and issues above; the rest clean |

### Notes
- Build with `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0`, one core test build at a time, no `nohup` (`e2e_safety_lock` wants SIGHUP). Leave `CARGO_TARGET_DIR` unset (Cargo suites delete its fingerprints).
- CI's clippy: `cargo clippy --locked --workspace --all-features -- -D warnings`. `--all-targets` fails there.
- `--cwd` defaults to `.`: absolutize it before walking `ancestors()`, and test via chdir under `#[serial]`. Run a path argument relative, as `.` and absolute, without `--cwd` (#2336).
- A write that returns 5xx may have landed: list first.
- Set `SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1`. A patch API: `socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir <dir>` builds a hosted project for 20 tools. It serves no blobs. Its env refuses outside registries; the real ones answer. Fixtures: a held `apply.lock` (11-26 08:56Z), a stand-in API (22:56Z; a real package: 11-29 00:55Z; vendored: a `sha512` grant, 12-03 06:55Z), failure rules (11-27 00:55Z), proxies (11-29 10:55Z), agent trees by hand with a global npm prefix (12-02 22:55Z). PDM reaches loopback only with no proxy set.
- Vendored mode runs on files alone: `vendor_ecosystem_fixtures` has ten projects; an ignored test holding `Server::project(<dir>)` open serves shell rows (12-01 08:55Z; hosted berry: 12-02 12:56Z); Maven shapes: `vendor_jvm_cli.rs`'s `fixture()`, then a real `mvn` (11-30 04:55Z; hosted: 12-01 06:55Z). A test build rebuilds `target/debug/socket-patch`: copy the binary aside.
- For a test that can't fail, mutate production at the call site (#2267); many fit one build behind a switch; trace which suites reach each gate first (12-01 23:14Z) and grep a handed-down flag's readers; a mutant that sends a request needs a counting mock.
- For a crash, stop the binary before each rename or unlink with the preload shim (11-30 08:55Z); debug builds stop at `SOCKET_PATCH_FAILPOINT` names. For a rule all commands share, run them over the bench's 21 fixtures and the ten vendored under `strace -f -e trace=connect` or a tree digest (11-30 10:55Z).
- Notify the owner of each new issue of harm (through #2489), not waiting PRs.
- Run `/code-review high` until a pass finds no real defect; give the reviewer real tools and its own worktree (kill its `cargo` in the main checkout); run a finding and its fix before applying it. Run the `cli` suite after touching a test file. Fuzz a text helper alone (`rustc --test utils/redact.rs`), against `main`'s copy for a byte only it hides (#2461), and grep every suite for the text a message change touches (#2445).
- `main` wants every review thread resolved; a push dismisses no approval.
- Issue search: `gh api -X GET search/issues -f q='repo:SocketDev/socket-patch is:issue <words>'`; per-tool routines file `bughunt` issues (`pm:<name>`). `git fetch --deepen=2500 origin main` makes `git log -S` work.
- Here: node, npm, pnpm 10.28, yarn 1, bun, uv, poetry, ruby, bundler, composer, java 21, mvn, gradle 8, go 1.24, gcc, cargo. PDM (drop a copy's `.pdm-python`), Pipenv and Hatch install from PyPI. `dockerd` starts Docker: its suites, .NET 6, 8, 10 and scala-cli run (11-29 02:55Z). sbt: `sbt-launch-1.13.0.jar` (11-29 06:56Z). Rush: `npm x -y @microsoft/rush@5.182.1`, `RUSH_*` unset. Any pnpm: `npm i pnpm@<v>`. Yarn berry: `npm i @yarnpkg/cli-dist@<v>`. Not here (say what did not run): deno, bazel, conda, pixi, JDK 8, the public patch API. Composer installs from source (`git archive HEAD`: the dist's files).
- Real vlt: `scripts/install-vlt.sh 1.2.0 <dir>` prints the path for `SOCKET_PATCH_VLT_E2E_JS` (set `_VERSION` and `_REQUIRED=1`). Real Gradle: `SOCKET_PATCH_GRADLE_E2E_REQUIRED=1` and `--ignored`.
- Root failures that pass in CI: chmod tests in `tests/repair` (2) and `in_process_redirect` (3), `vlt_heal` with an unremovable lock. chmod doesn't stop root: a symlink to itself fails a stat, and `setpriv` runs as uid 1000 with `TMPDIR` under `target/`.
- Real `mvn`: an empty `MAVEN_REPO_LOCAL` for each cell (three `vendor::maven_repo` tests read the cache). Central can 404: retrying cache, 11-30 06:55Z. Ask it what a module builds before modelling inheritance (`mvncp.sh`: 12-01 02:55Z).
- Ask the tool what it reads and which release runs (#2441), then compare: `cargo metadata` (#2305), `uv run python` (#2308), `bundle exec ruby -e` (#2317), `java -XshowSettings:properties` for `user.home` (#2312), `go list -m` (#2412), at each release boundary the code names (pnpm 10.5.1: #2396). An agent-mode or `-g` run can write the OS Python or npm's packages: `--dry-run`, or roll back and `dpkg --verify`. Run every spelling of a key (#2306) and a non-UTF-8 settings file (#2375). After a rewire, run the plain install over the old tree (#2353) and with each setting keyed by the package's id (#2372), then build cache-warm (#2339, #2340). After an in-place patch, run the app under each index its tool keeps (#2387).
- Put each wiring file back alone, change each lock pin alone, then run `vendor --check`, `vex` and `vendor --dry-run` (#2381, #2382; hosted: 11-30 14:55Z). Lock off: nothing fails, read the installed bytes (#2403). A file one mode deletes may be what another's check reads: grep its name across modes (#2355). Type what CI and a developer type (#2359, #2364); test each exemption of a gate (#2360).
- Pick an area by a "not run" line, the entries' words per topic or the newest merges (#2465). Run a command's twin on the same state, from each scope (#2466 to #2469). Compare a rule's contract verbs across backends (#2380), and an everyday command per backend (#2450). One copy per purl in the npm crawl: give two projects one release (#2462).
- Go: a wrong `h1:` in a sum file shows whether go reads it (#2439). Scan with a module cache other projects filled, then `apply` and `apply --check` on a clone with its own (#2413). After a refusal run each undo, then the program (#2414). Key a removal as Go keys a `replace`, and run each drifted `go.mod` before review (#2428; real Go: 12-01 22:56Z). Workspaces, Go patches for the stand-in API: 12-02 00:56Z.
- A narrower crawl is a prune hazard: run `scan --sync` and `apply --check` where only `main` finds a package (#2431), after a bump in each shared cache (#2472), over each unreadable lock (#2477), with one ecosystem absent (#2480).
- Before filing lock-reader drift, read `docs/design/lock-model-divergences.md`. Give each rewriter every source its tool writes, then the real tool's lock, in both modes (#2474; vendored PyPI and gems hash the installed copy first). Follow a printed remedy to its end with the real tool, with and without a manifest, offline, and verbatim after `--cwd` in a checkout with a lock (#2453, #2465, #2486, #2487).
- Nothing pushed names a model (`Assisted-by: Claude Code`). Re-check the open PRs and the ledger mid-run; a push is a heartbeat.

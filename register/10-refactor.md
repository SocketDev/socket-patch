<!-- arch-audit-register -->
## Register

[agent] Rendered from `register/10-refactor.md` on `arch-audit/ledger`.

_Last updated 2026-12-06 · 121 runs under this charter · `main` at cd7c5c5._

### In flight
| PR | Issue | State |
|---|---|---|
| #2453 | #2381 | ready |
| #2458 | #2439 | ready |
| #2461 | #2448 | ready |

**Next PR:** #2538, #2532, #2534, #2525, #2526, #2527, #2519, #2513, #2516, #2517, #2518, #2536, #2537, #2450 and #2413's second point (want a word), #2348 (Cargo, Go, Composer), #2512, #2490 with #2489, #2494, #2498, #2501, #2503 to #2507, #2509, #2474, #2380, #2387, #2359, #2362, #2360, #2375, #2305, #2308, #2310, #2312, #2314, #2355, #2364, #2367, #2377, #2330, #2332, #2290, #2299, #2327 with #2334, #2318, #2351, #2321, #2286 with #2466 to #2469, #2472, #2477, #2315, #2336, #2337, #2345, #2339, #2349 and #2361. Then #2259, #2294, #2296, #2271, L22, #647, #1917, #1926 with #2465, #1860, #1836, #2306, #2322, #2324, #2328, #2344, #2346, #2356, #2368, #2370, #2371, #2383, #2385, #2401, #2412, #2462, #2486, #2487, #2510, #2521, #2522, #2528 and #594 (low), #2319, #2333, #1970, #2363, #2365, #2419, #2421 and #2429 (test only). #2455 after #2453. #2277, #2297, #2309, #2340, #2347, #2366, #2475, #2480, #2496 and #2523 wait for an answer. Contract sentences for #2393, #2396, #2427, #2453, #2458: after #2459.

### Merged
| PR | Fixed |
|---|---|
| #2390, #2393, #2396, #2427, #2428, #2431, #2441, #2445 | #2301 (cleanup deleted the user's files); #2378, #2382, #2404, #2403 (false `not_affected`); #2414 (a Go undo unpatched the build); #2413's workspace half; #2287 (printed credentials) |

### Leads
| ID | Problem | Where | Status |
|---|---|---|---|
| 86 leads, L01 to L294 | — | in the entries | rejected (83) or already fixed (L05, L11, L12) |
| 15 leads, L04 to L140 | — | named in the PRs | fixed (ten PRs, #2261 to #2445) |
| L106, L136, #2448 | — | #2381, #2439 | in PR #2453, #2458, #2461 |
| 22 leads, L119 to L282 | — | in the entries | filed as comments, #2312 to #2532 |
| 43 leads, L08 to L272 | — | in the entries | out of charter; L09, L15, L26, L31, L87, L110, L112 need a decision; the contract allows L27 to L29, L32, L35, L45. L130, L131 are in #2419 |
| L22 | prune GC: no Go undo warning after it reverts a vendored Go module | CLI `vendor.rs` | filed #1910 |
| other leads, L06 to L293 | — | in the issues | filed #2259 to #2538: in Next PR |

Issues: #1910 fixed in part (#2246, #2261; L22 open); #1014, #1963, #717, #815 closed as false; seven confirmed (in Next PR); 41 more out of charter. All open at 12-06 02:57Z seen.

### Areas examined
| Area | Date | `main` | Found |
|---|---|---|---|
| agent undo, prune, broken inputs; `--json` / `--silent`, agent plain output; Gradle, verification files; vlt heal; failing toolchains; credentials in files; purl spellings; cache crawls; hosted on 20 tools (undo, 7 registries, opt-outs, lock shapes), vendored 8; `socket.yml` policy, filter; telemetry; socket-cli config; monorepos; patch API failing, proxies, block pages; `report`, `show`; `--update` notice; newer patches, withdrawn pins, lock pins; linked `.socket/` stores, installs, store hard links; contract `jq` recipes; in-memory hosted engine; project-patch gate; Cargo agent mode; gems: native, refresh, added files, platform records, Gemfile readers; copy each tool loads; VEX flags, product detection, PURLs, `--grype-config`, `--vex` after a failure; entrypoint command; rollout limit; undo, lock, drift flags, orders, `--preserve-state`; wrong blobs; `-g` on seven tools; committed, half-wired trees; 169 gate mutants; patch, npm mirrors; version, range, tarball, jar readers; Node addon; env spellings; pnpm route cleanup, build approvals, overrides per reader, 10 maps, lock off, 7 and 8 locks; size limits; conflicts in five locks; path arguments, `--cwd`; `--prune` under filters; modes, owners; signals, closed pipes, webpack caches; installs, everyday commands, removes after a rewire; Bazel workspaces; v4.0.0, v5.1.0 projects, saved files; escaping, hostile paths; npm launcher; Go, NuGet Docker suites, Docker layers; real .NET, scala-cli, sbt, Rush; release variants; `get` targets; `repair --download-only`; installer; bin shebangs; bundled copies; PyPI installs in place; settings encodings; sources per mode; `core.autocrlf` clones; patch file shapes; pip requirement files; Maven reactors, versions, pom sections, classifier requests, scope; `--offline`, `--dry-run`; Composer autoloaders, source installs, ports; npm aliases; ecosystems per root; outside manifests; documented variables; second filesystems; Coursier, Ivy; file modes, permission entries, operations failing; Go `exclude`, crawl scope, stale records, `replace`, `GOWORK`, graph below 1.17, tools warning, `go.mod` edits, readers; URL redactor; Yarn berry linkers, zip checksum; vendored Cargo updates; NuGet: re-evaluated locks, agent advisories, two stores; pip, uv `RECORD`; undo, prune across scopes, caches, unread locks, absent ecosystems; PDM, Pipenv wheels; nested venvs; Hatch envs; Pipenv places; child env; verbatim remedies; unreadable metadata, wiring files; stray vendored files; nine ports, workspace readers, uv views; uv scripts, two modes, forks; specifiers, catalogs; Yarn 1 (git, link, file), berry, vlt shapes; Bun 1 locks; Rush readers; undo orders on berry, vlt, Rush; members named as public packages; merge roots; API windows; vendor plan, retries, a newer patch | 2026-11-25 to 12-06 | 332b3e8 to cd7c5c5 | the PRs and issues; rest clean |

### Notes
- Build with `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0`, one core test build at once, `CARGO_TARGET_DIR` unset.
- CI's clippy: `cargo clippy --locked --workspace --all-features -- -D warnings`. `--all-targets` fails there.
- `--cwd` defaults to `.`: absolutize it before `ancestors()`; test via chdir under `#[serial]`. Run a path argument relative, as `.` and absolute, without `--cwd` (#2336).
- Set `SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1`. A patch API: `socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir <dir>` builds a hosted project for 20 tools, no blobs; its env refuses outside registries; a dead `--api-url` asks the public proxy. Fixtures: a stand-in (`papi.py`: 11-29 14:55Z; wheels: `mkwheel2.py`, 12-05 02:55Z; tarballs: `mknpm2.py`, 04:55Z; windows: `papi3.py`, 12-06 00:55Z), proxies (11-29 10:55Z), agent trees by hand with a global npm prefix (12-02 22:55Z), `outmatrix.py` (12-04 00:55Z), `mkberry.py` (12-05 08:55Z), `orders.py`, `rush-check.sh` (18:55Z), `after.py` (20:55Z), `after_npm.py` (22:55Z), offline .NET (12-05 00:55Z). PDM reaches loopback only with no proxy set.
- Vendored: `vendor_ecosystem_fixtures` has ten projects (`scan` asks the public API); an ignored test holding `Server::project(<dir>)` open serves shell rows (12-01 08:55Z), behind `vproxy.py`, or an edited copy (12-06 02:55Z); Maven shapes: `vendor_jvm_cli.rs`'s `fixture()`, then a real `mvn` (11-30 04:55Z; hosted: 12-01 06:55Z). A test build rebuilds `target/debug/socket-patch`: copy the binary aside.
- For a test that can't fail, mutate production at the call site (#2267); trace which suites reach each gate (12-01 23:14Z); grep a handed-down flag's readers.
- For a crash, stop the binary before each rename or unlink with the preload shim (11-30 08:55Z); to fail one, `faultshim.c` (12-04 02:55Z). For a rule all commands share: the bench's 21 fixtures, the ten vendored (`strace`: 11-30 10:55Z).
- Notify the owner of each new issue of harm (to #2538).
- Run `/code-review high` until a pass is clean; give the reviewer real tools and a worktree; run a finding and its fix first. Run the `cli` suite after a test-file change. After a clean editor fuzz, ask the file's other readers and the tool's own loader (#2528). Fuzz a text helper alone (`rustc --test utils/redact.rs`; a port: a scratch crate `#[path]`s it, its tool the oracle: #2503), against `main`'s copy for a byte only it hides (#2461), and grep the suites for a changed message's text (#2445).
- `main` wants every thread resolved; a push dismisses no approval.
- Issue search: `gh api -X GET search/issues -f q='repo:SocketDev/socket-patch is:issue <words>'`. `git fetch --deepen=2500 origin main` makes `git log -S` work.
- Here: node, npm, pnpm 10.28, yarn 1, bun, uv, poetry, ruby, bundler, composer, java 21, mvn, gradle 8, go 1.24, gcc, cargo. PDM (drop `.pdm-python`; 4.5.0: 12-05 14:55Z), Pipenv, Hatch install from PyPI. `dockerd` starts Docker: its suites, .NET 6, 8, 10 and scala-cli run (11-29 02:55Z). sbt: `sbt-launch-1.13.0.jar` (11-29 06:56Z). Rush: `npm x -y @microsoft/rush@5.182.1`, `RUSH_*` unset. A pnpm, Yarn berry or socket-patch release: `npm i pnpm@<v>`, `@yarnpkg/cli-dist@<v>`, `@socketsecurity/socket-patch@<v>`. Not here: deno, bazel, conda, pixi, JDK 8, the public patch API, a scanner (`vexmatch`: #2494).
- Real vlt: `scripts/install-vlt.sh 1.2.0 <dir>` prints `SOCKET_PATCH_VLT_E2E_JS` (set `_VERSION`, `_REQUIRED=1`); `vlt.json` needs `config.registries.npm`; `grep -R` its links. Real Gradle: `SOCKET_PATCH_GRADLE_E2E_REQUIRED=1`, `--ignored`; cells: a copy of the suite (12-05 16:55Z).
- Root failures that pass in CI: chmod tests in `tests/repair` (2), `in_process_redirect` (3), `vlt_heal` (an unremovable lock). chmod doesn't stop root: `setpriv` runs as uid 1000, `TMPDIR` under `target/`.
- Real `mvn`: an empty `MAVEN_REPO_LOCAL` per cell; Central can 404 (retrying cache: 11-30 06:55Z); ask it what a module builds (`mvncp.sh`: 12-01 02:55Z).
- Ask the tool what it reads and which release runs (#2441), then compare: `cargo metadata` (#2305), `uv run python` (#2308), `bundle exec ruby -e` (#2317), `java -XshowSettings` (#2312), `go list -m` (#2412), `mvn dependency:list` (#2536), `go mod edit -json` over generated files (#2527), at each release boundary the code names (pnpm 10.5.1: #2396). An agent-mode or `-g` run can write the OS Python or npm's packages: `--dry-run`, or roll back and `dpkg --verify`. After a rewire: the plain install over the old tree (#2353), each setting keyed by the package's id (#2372), a cache-warm build (#2339, #2340).
- Put each wiring file back alone, change each lock pin alone, then run `vendor --check`, `vex` and `vendor --dry-run` (#2381, #2382; hosted: 11-30 14:55Z). A file one mode deletes may be what another's check reads: grep its name across modes (#2355).
- Pick an area by a "not run" line (grep the entries first; #2504), an unnamed module (#2522, #2534), its header's claim (#2536), a run's last line (#2537) or new merges (#2465); a repair's state, under each record (#2512); a success path twice (#2538). Probe each level of a rule in each store (#2498). Run a command's twin on one state, from each scope (#2466 to #2469). Compare a rule's contract verbs (#2380), an everyday command (#2450) and a refusal (L272) across backends.
- Go: a misread shows only in the mode that reads the field: try a `go.work` (#2527). Scan with a module cache other projects filled, then `apply` and `apply --check` on a clone with its own (#2413).
- A narrower crawl is a prune hazard: run `scan --sync` and `apply --check` where only `main` finds a package (#2431), after a bump in each shared cache (#2472), over each unreadable lock (#2477), with one ecosystem absent (#2480).
- Before filing lock-reader drift, read `docs/design/lock-model-divergences.md`. Give each rewriter every source its tool writes, generated files, then the tool's lock and regenerate, `--check` after each, in both modes (#2474, #2517, #2518, #2532). Follow a printed remedy to its end with the real tool, with and without a manifest, offline, verbatim after `--cwd`, in a checkout with a lock, in a tree whose projects read two stores (#2453, #2455, #2465, #2486, #2487, #2519). Declare a dependency as `add` writes it and by tag, in a member and a dependency (#2525, #2526).
- Nothing pushed names a model (`Assisted-by: Claude Code`). Re-check the PRs and the ledger mid-run; a push is a heartbeat.

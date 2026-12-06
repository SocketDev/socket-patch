<!-- arch-audit-register -->
## Register

[agent] Rendered from `register/10-refactor.md` on `arch-audit/ledger`.

_Last updated 2026-12-06 · 131 runs under this charter · `main` at cd7c5c5._

### In flight
| PR | Issue | State |
|---|---|---|
| #2453 | #2381 | ready |
| #2458 | #2439 | ready |
| #2461 | #2448 | ready |

**Next PR:** #2539, #2538, #2542, #2546, #2532, #2543, #2534, #2548, #2549, #2550, #2525 to #2527, #2519, #2513, #2516 to #2518, #2536, #2537, #2450, #2547 and #2413's second point (want a word), #2348 (Cargo, Go, Composer), #2512, #2490 with #2489, #2494, #2498, #2501, #2503 to #2507, #2509, #2474, #2380, #2387, #2359, #2362, #2360, #2375, #2305, #2308, #2310, #2312, #2314, #2355, #2364, #2367, #2377, #2330, #2332, #2290, #2299, #2327 with #2334, #2318, #2351, #2321, #2286 with #2466 to #2469, #2472, #2477, #2315, #2336, #2337, #2345, #2339, #2349 and #2361. Then #2259, #2294, #2296, #2271, L22, #647, #1917, #1926 with #2465, #1860, #1836, #2306, #2322, #2324, #2328, #2344, #2346, #2356, #2368, #2370, #2371, #2383, #2385, #2401, #2412, #2462, #2486, #2487, #2510, #2521, #2522, #2528, #2544 and #594 (low), #2319, #2333, #1970, #2363, #2365, #2419, #2421 and #2429 (test only). #2455 after #2453. #2277, #2297, #2309, #2340, #2347, #2366, #2475, #2480, #2496, #2523 and #2541 wait for an answer. Contract sentences for #2393, #2396, #2427, #2453, #2458: after #2459.

### Merged
| PR | Fixed |
|---|---|
| #2390, #2393, #2396, #2427, #2428, #2431, #2441, #2445 | #2301 (cleanup deleted the user's files); #2378, #2382, #2404, #2403 (false `not_affected`); #2414 (a Go undo unpatched the build); #2413's workspace half; #2287 (printed credentials) |

### Leads
| ID | Problem | Where | Status |
|---|---|---|---|
| 106 leads, L01 to L336 | — | in the entries | rejected (103) or already fixed (L05, L11, L12) |
| 15 leads, L04 to L140 | — | named in the PRs | fixed (ten PRs, #2261 to #2445) |
| L106, L136, #2448 | — | #2381, #2439 | in PR #2453, #2458, #2461 |
| 31 leads, L119 to L337 | — | in the entries | filed as comments, #2312 to #2549 |
| 48 leads, L08 to L335 | — | in the entries | out of charter; L09, L15, L26, L31, L87, L110, L112 need a decision; the contract allows L27 to L29, L32, L35, L45. L130, L131 are in #2419 |
| L22 | prune GC: no Go undo warning after it reverts a vendored Go module | CLI `vendor.rs` | filed #1910 |
| other leads, L06 to L338 | — | in the issues | filed #2259 to #2550: in Next PR |

Issues: #1910 fixed in part (#2246, #2261); #1014, #1963, #717, #815 closed as false; seven confirmed (in Next PR); 41 more out of charter. All open at 12-06 22:58Z seen.

### Areas examined
| Area | Date | `main` | Found |
|---|---|---|---|
| agent undo, prune, broken inputs, plain output; `--json`, `--silent`; Gradle, verification files; vlt heal; failing toolchains; credentials in files; purl spellings; cache crawls; hosted on 20 tools (undo, 7 registries, opt-outs, lock shapes), vendored 8; `socket.yml` policy, filter; telemetry; socket-cli config; monorepos; patch API failing, proxies, block pages; `report`, `show`; `--update` notice; newer patches, withdrawn pins, lock pins; linked `.socket/` stores, installs, store hard links; contract `jq` recipes; in-memory hosted engine; project-patch gate; Cargo agent mode, vendored updates, lint caps, floor; gems: native, refresh, added files, platform records, Gemfile readers, `gemspec`, `gems.rb`; copy each tool loads; VEX flags, product detection, PURLs, `--grype-config`, `--vex` after a failure; entrypoint command; rollout limit; undo, lock, drift flags, orders (berry, vlt, Rush), `--preserve-state`; wrong blobs; `-g` on seven tools; committed, half-wired trees; 169 gate mutants; patch, npm mirrors; version, range, tarball, jar readers; Node addon; env spellings; pnpm route cleanup, build approvals, overrides per reader, 10 maps, lock off, 7 and 8 locks; size limits; conflicts in five locks; path arguments, `--cwd`; `--prune` under filters; modes, owners; signals, closed pipes, webpack caches; installs, everyday commands, removes after a rewire; Bazel workspaces; v4.0.0, v5.1.0 projects, saved files; escaping, hostile paths; npm launcher; Go, NuGet Docker suites, layers; real .NET, scala-cli, sbt, Rush; release variants; `get` targets; `repair --download-only`; installer; bin shebangs; bundled copies; PyPI installs in place, editable; settings encodings; sources per mode; `core.autocrlf` clones; patch file shapes; pip requirement files, directory, `pip freeze`; Maven reactors, versions, pom sections, classifier requests, scope, Enforcer; `--offline`, `--dry-run`; Composer autoloaders, source installs, ports, mirror, installers; npm aliases; ecosystems per root; outside manifests; documented variables; second filesystems; Coursier, Ivy; file modes, permission entries, operations failing; Go `GOSUMDB`, `exclude`, crawl scope, stale records, `replace`, `GOWORK`, graph below 1.17, tools warning, `go.mod` edits, readers; URL redactor; Yarn berry linkers, zip checksum; NuGet: re-evaluated locks, agent advisories, two stores; pip, uv `RECORD`, wheel `.data`; undo, prune across scopes, caches, unread locks, absent ecosystems; PDM, Pipenv wheels, places; nested venvs; Hatch envs; child env; verbatim remedies; unreadable metadata, wiring files; stray vendored files; nine ports, workspace readers, uv views; uv scripts, two modes, forks; specifiers, catalogs; Yarn 1 (git, link, file), berry, vlt shapes; Bun 1 locks; Rush readers; members named as public packages; merge roots; API windows, re-scans; vendor plan, retries; leaf names, entities; pyc prefix; `pnpm deploy`, `fetch`; the project's own build; `--omit=dev`; `npm version`, `pack`; pty browser; Bundler cache; Poetry, PDM exports | 2026-11-25 to 12-06 | 332b3e8 to cd7c5c5 | PRs and issues; rest clean |

### Notes
- Build with `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0`, one core test build at once, no `CARGO_TARGET_DIR`.
- CI's clippy: `cargo clippy --locked --workspace --all-features -- -D warnings`. `--all-targets` fails there.
- `--cwd` defaults to `.`: absolutize it before `ancestors()`; test via chdir under `#[serial]`. Run a path argument relative and absolute (#2336).
- Set `SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1`. A patch API: `socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir <dir>` builds a hosted project for 20 tools, no blobs; its env refuses outside registries; a dead `--api-url` asks the public proxy. Fixtures: a stand-in (`papi.py`, `mkwheel2.py`, `mknpm2.py`; windows: `papi3.py`; grep the entries), proxies, `ptyrun.py`, `outmatrix.py`, `mkberry.py`, `orders.py`, `rush-check.sh`, `after*.py`, offline .NET. PDM reaches loopback only with no proxy set; its 2.29.8 lock is refused (#2398): `uvx pdm==2.29.7`.
- Vendored: `vendor_ecosystem_fixtures` has ten projects (`scan` asks the public API); an ignored test holding `Server::project(<dir>)` open serves shell rows, behind `vproxy.py`, an edited copy, or a probe test in `e2e_vendor_<eco>_build.rs`; Maven shapes: `vendor_jvm_cli.rs`'s `fixture()`, then a real `mvn`. A test build rebuilds `target/debug/socket-patch`: copy it aside.
- For a test that can't fail, mutate production at the call site (#2267); trace which suites reach each gate.
- For a crash, stop the binary before each rename or unlink with the preload shim; to fail one, `faultshim.c`.
- Notify the owner of each issue of harm (to #2550).
- Run `/code-review high` until a pass is clean; give the reviewer tools and a worktree; run a finding and its fix first. Run the `cli` suite after a test-file change. After a clean editor fuzz, ask the file's other readers and the tool's own loader (#2528). Fuzz a text helper alone (`rustc --test`; a port: beside it, its tool the oracle: #2503), against `main`'s copy for a byte only it hides (#2461), and grep the suites for a changed message's text (#2445).
- `main` wants every thread resolved.
- Issue search: `gh api -X GET search/issues -f q='repo:SocketDev/socket-patch is:issue <words>'`. `git fetch --deepen=2500 origin main` makes `git log -S` work.
- Here: node, npm, pnpm 10.28, yarn 1, bun, uv, poetry, ruby, bundler, composer, java 21, mvn, gradle 8, go 1.24, gcc, cargo. PDM (drop `.pdm-python`), Pipenv, Hatch install from PyPI. `dockerd` starts Docker: its suites, .NET 6, 8, 10 and scala-cli run. sbt: `sbt-launch-1.13.0.jar`. Rush: `npm x -y @microsoft/rush@5.182.1`, `RUSH_*` unset. A pnpm, Yarn berry or socket-patch release: `npm i pnpm@<v>`, `@yarnpkg/cli-dist@<v>`, `@socketsecurity/socket-patch@<v>`. corepack fetches no Yarn: a `PATH` script over cli-dist's `yarn.js`. Not here: deno, bazel, conda, pixi, JDK 8, turbo, the public patch API, a scanner (`vexmatch`: #2494).
- Real vlt: `scripts/install-vlt.sh 1.2.0 <dir>` prints `SOCKET_PATCH_VLT_E2E_JS` (set `_VERSION`, `_REQUIRED=1`); `vlt.json` needs `config.registries.npm`; `grep -R` its links. Real Gradle: `SOCKET_PATCH_GRADLE_E2E_REQUIRED=1`, `--ignored`; cells: a copy of the suite.
- Root failures that pass in CI: chmod tests in `tests/repair` (2), `in_process_redirect` (3), `vlt_heal`. chmod doesn't stop root: `setpriv` runs as uid 1000, `TMPDIR` under `target/`.
- Real `mvn`: an empty `MAVEN_REPO_LOCAL` per cell; Central can 404 (retry); ask it what a module builds (`mvncp.sh`).
- Ask the tool what it reads and which release runs (#2441): `cargo metadata` (#2305), `uv run python` (#2308), `bundle exec ruby -e` (#2317), `java -XshowSettings` (#2312), `go list -m` (#2412), `mvn dependency:list` (#2536), `go mod edit -json` over generated files (#2527), at each release boundary the code names (#2396). An agent-mode or `-g` run can write the OS Python or npm's packages: `--dry-run`, or roll back and `dpkg --verify`. After a rewire: the plain install over the old tree (#2353), each setting keyed by the package's id (#2372), a cache-warm build (#2339, #2340), a deploy (#2542).
- Put each wiring file back alone, change each lock pin alone, then run `vendor --check`, `vex` and `vendor --dry-run` (#2381, #2382). Build a vendored tree with a CI's strict flags (#2541). A file one mode deletes may be what another's check reads: grep its name across modes (#2355).
- Pick an area by a "not run" line no later entry ran (#2504), an unnamed module (#2522), its header's or the contract's claim (#2536, #2541), a run's last line (#2537), new merges (#2465), a parser guessing what its caller holds (#2539), a rewired file's other readers (#2546), the project's own build (#2547), an unnamed flag (#2549) or arms a fix's `match` left out (#2550); a repair's state, under each record (#2512); a success path twice (#2538). Probe each level of a rule in each store (#2498). Run a command's twin on one state, from each scope (#2466 to #2469). Compare a rule's contract verbs (#2380), an everyday command (#2450) and a refusal (L272) across backends.
- Go: a misread shows only in the mode that reads the field: try a `go.work` (#2527). Scan with a module cache other projects filled, then `apply` and `apply --check` on a clone with its own (#2413).
- A narrower crawl is a prune hazard: run `scan --sync` and `apply --check` where only `main` finds a package (#2431), after a bump in each shared cache (#2472), over each unreadable lock (#2477), with one ecosystem absent (#2480).
- Before filing lock-reader drift, read `docs/design/lock-model-divergences.md`. Give each rewriter every source its tool writes, generated files, then the tool's lock and regenerate, `--check` after each, in both modes (#2474, #2517, #2518, #2532). Follow a printed remedy to its end with the real tool, with and without a manifest, offline, verbatim after `--cwd`, in a checkout with a lock, in a tree whose projects read two stores, then the check again (#2453 to #2519, L303). Declare a dependency as `add` writes it and by tag, in a member and a dependency (#2525, #2526).
- Nothing pushed names a model (`Assisted-by: Claude Code`). Re-check the PRs and the ledger mid-run.

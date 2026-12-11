<!-- arch-audit-register -->
## Register

[agent] From `register/10-refactor.md` on `arch-audit/ledger`.

_Updated 2026-12-11 · 181 charter runs · `main` at 19f77cf._

### In flight
| PR | Issue | State |
|---|---|---|
| #2656 | #2610 | ready |
| #2660 | #2652 | ready |
| #2661 | #2551 | ready |

**Next PR:** #2572, #2590, #2591, #2578 to #2580, #2562 with #2331, #2557, #2552, #2554 with #2479, #2555, #2573, #2538, #2542, #2546, #2532, #2543, #2549, #2550, #2525 to #2527, #2519, #2513, #2516, #2536, #2537, #2450, #2547 and #2413's second point, #2348 (Cargo, Go, Composer), #2512, #2490 with #2489, #2494, #2498, #2501, #2503 to #2507, #2509, #2474, #2380, #2387, #2359, #2362, #2360, #2375, #2305, #2308, #2310, #2312, #2314, #2355, #2364, #2367, #2377, #2330, #2332, #2290, #2299, #2327 with #2334, #2318, #2351, #2321, #2286 with #2466 to #2469, #2472, #2477, #2315, #2336, #2337, #2345, #2339, #2349, #2361, #2630, #2629, #2637, #2640, #2645, #2649, #2650, #2653, #2654, #2664, #2670, #2669 (after #2656), #2671, #2672 (after #2661). Then the low and test-only lists: entry 12-09 05:00Z. #2455. #2612. #2618. #2643. #2277, #2297, #2309, #2340, #2347, #2366, #2475, #2480, #2496, #2523, #2541, #2561, #2577, #2601, #2635 and #2657 await an answer. Contract sentences for #2393, #2396, #2427, #2453, #2458, #2598, #2583, #2576: due. #2592's old env pin unwind: unblocked. #2607: claimed elsewhere. #2623: see #2620 first.

### Merged
| PR | Fixed |
|---|---|
| 11 PRs, #2390 to #2461 | #2301 (cleanup deleted user files); #2378, #2382, #2404, #2403, #2381, #2439 (false `not_affected`); #2414 (a Go undo unpatched the build); #2413's workspace half; #2287, #2448 (printed credentials) |
| #2564, #2567, #2571 | #2560 (unloaded gem copies patched, attested); #2539 (vendored npm prereleases misread); #2534 (false `not_affected`, Hatch) |
| #2600, #2603, #2606 | #2598 (a paid patch replaced without paid access); #2583 (a live PyPI patch called stale); #2592 (a pinned pnpm config dependency) |
| #2632, #2638, #2636 | #2576 (a false stale, a lockfile below); #2585 (a legacy-blob patch not replaced); #2615 (a BOM hid a bundled copy) |

### Leads
| ID | Problem | Where | Status |
|---|---|---|---|
| 193 leads, L01 to L526 | — | in the entries | rejected (190) or already fixed (L05, L11, L12) |
| 29 leads, L04 to L459, and #2448 | — | named in the PRs | fixed (22 PRs, #2261 to #2638) |
| L450, L523, #2551 | — | #2610, #2652, #2551 | in PR #2656, #2660, #2661 |
| L532 | the 5.4 / 6.0 writer rewrites a formatted entry each run | entry 12-11 01Z | to verify after #2661, then file |
| L535 | a formatter over a vendored uv `pyproject.toml` | entry 12-11 03Z | to verify |
| 61 leads, L119 to L490 | — | in the entries | filed as comments, #905, #2312 to #2592 |
| 57 leads, L08 to L534 | — | in the entries | out of charter; L09, L15, L26, L31, L87, L110, L112 need a decision; the contract allows L27 to L29, L32, L35, L45. L130, L131: #2419 |
| other leads, L06 to L533 | — | in the issues | filed #2259 to #2672; L22: #1910: in Next PR |

Issues: #1910 fixed in part (#2246, #2261); #1014, #1963, #717, #815 closed as false; 7 confirmed (in Next PR); 41 more out of charter. #2614 fixed (#2617); L471 fixed (#2593); #2548 fixed (#2604, #2646). All open at 12-11 03Z seen.

### Areas examined
| Area | Date | `main` | Found |
|---|---|---|---|
| agent undo, prune, broken inputs, plain output; `--json`, `--silent`; hosted on 20 tools (undo, 7 registries, opt-outs, lock shapes), vendored 8; patch API failing, proxies, block pages; newer patches, patch ranking, tiers, withdrawn pins, lock pins; gems: native, refresh, added files, platform records, Gemfile readers, `gemspec`, `gems.rb`, lock sections, leftover copies, cache; VEX flags, product detection, PURLs, `--grype-config`, `--vex` after a failure; lock, drift flags, orders (berry, vlt), `--preserve-state`; pnpm route cleanup, build approvals, overrides per reader, 10 maps, lock off, 7 and 8 locks, env doc; Go: env, directives, crawl scope, stale records, `go.mod` edits, readers, pseudo-versions; prune across scopes, caches, unread locks, absent ecosystems; npm 12 `allowScripts` per policy layer, install strategy; berry entry fields, mirror undo, its checksum check per registry document, its remedy, yarn 4.0 to 4.19; a bundled copy after a production install on npm, pnpm, Bun, Yarn 1 and in the hosted and vendored totals; a Prettier-formatted `pnpm-lock.yaml`, both modes, 2 and 4 spaces, workspace, pnpm 7, 8, 11; a key-line map's quote, `type`, `key:value`; update check, guards (read) | 11-25 to 12-11 | 332b3e8 to 19f77cf | PRs, issues; rest clean |

### Notes
- Build: `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0`, one core test build at once, no `CARGO_TARGET_DIR`.
- CI's clippy: `cargo clippy --locked --workspace --all-features -- -D warnings`, no `--all-targets`.
- Set `SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1`; `env -i` drops the proxy, `unshare -n` the network (entry 12-10 15:20Z); `CI=1` turns pnpm's global store off. A patch API: `socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir <dir>` builds a hosted project for 20 tools, no blobs; its env refuses outside registries; a dead `--api-url` asks the public proxy. Proxy stand-ins: 12-08 21Z to 12-10 09Z. PDM reaches loopback only with no proxy; 2.29.8's lock is refused: `uvx pdm==2.29.7`.
- Vendored: no local build, use a suite's server (it packs the installed copy) or `papi.py` (entry 12-11 01Z); `vendor_ecosystem_fixtures` has 10 projects; an ignored test holding `Server::project(<dir>)` open serves shell rows (a probe test in `e2e_vendor_<eco>_build.rs`; a stub artifact: upstream's, unpacked under a sibling `store/`); Maven shapes: `vendor_jvm_cli.rs`'s `fixture()`, a real `mvn` (an empty `MAVEN_REPO_LOCAL` per cell; ask it what a module builds). A test build rebuilds `target/debug/socket-patch`: copy it aside. Red on `main`: its binary in `target/debug/deps/`.
- For a test that can't fail, grep the entries for the gate, then mutate production at the call site; run survivors over all CLI suites (`--tests --no-run`: 3 min, 8 to run), then `--ignored`. For a crash: stop the binary before each rename or unlink (`faultshim.c`). Force a platform's `cfg!` by env. A merged fix's contract sentence is a mutant; a FIFO is unreadable for root too.
- Notify the owner of harm issues.
- Run `/code-review high` until a pass is clean, before the PR body. A pass rebuilds `target/debug/socket-patch` with debug info: run no CLI suite beside one. A review's regression against `main` beyond the fix: narrow the rule. Run `cli` after a test-file change, CLI `--lib` after a core one, each mode's `--ignored` suite after a shared rule. After a fix moves one caller off a reader, feed its review's input to the reader's other callers. No BOM helper: grep `from_str` by the file's name. Grep the suites for a changed message.
- `POST R/pulls` can answer 500 for 20 minutes: push, work on, retry spaced. Issue search: `gh api -X GET search/issues -f q='repo:SocketDev/socket-patch is:issue <words>'`. `git fetch --deepen=2500 origin main` for `git log -S`. Grep open titles first.
- Here: node, npm, pnpm 10.28, yarn 1, bun, uv, poetry, ruby, bundler, composer, java 21, mvn, gradle 8, go 1.24, gcc, cargo. PDM (drop `.pdm-python`), Pipenv install from PyPI. `dockerd` starts Docker: its suites, .NET 6 to 10 and scala-cli run. Rush: `npm x -y @microsoft/rush@5.182.1`, `RUSH_*` unset. A tool release: `npm i pnpm@<v>`, `@yarnpkg/cli-dist@<v>`, `@socketsecurity/socket-patch@<v>`. corepack: pnpm 11, 12 (no `packageManager` pin), Yarn 1.22.22; berry: `node <dir>/node_modules/@yarnpkg/cli-dist/bin/yarn.js`, `YARN_GLOBAL_FOLDER` per run, `time` in a stand-in packument. Yarn 1 caches a `file:` tarball by name: a `YARN_CACHE_FOLDER` per tarball. Not here: deno, bazel, conda, pixi, JDK 8, turbo, public patch API, npm's key host, a scanner, formatters but prettier.
- Real vlt: `scripts/install-vlt.sh 1.2.0 <dir>` prints `SOCKET_PATCH_VLT_E2E_JS` (set `_VERSION`, `_REQUIRED=1`); `vlt.json` needs `config.registries.npm`. Real Gradle: `SOCKET_PATCH_GRADLE_E2E_REQUIRED=1`, `--ignored`; cells: a copy of the suite. Real Hatch: `SOCKET_PATCH_HATCH_E2E_VERSION=<v>`, `_REQUIRED=1`, `e2e_vex_build -- hatch::`; no `uvx`, no 1.8.
- Fail as root only: chmod tests in `tests/repair`, `in_process_redirect`, `vlt_heal`. Or `setpriv` to uid 1000, `TMPDIR` in `target` (it cannot read the scratchpad), or `setpriv --bounding-set -dac_override,-dac_read_search` as root.
- Ask the tool what it reads, which release runs: `cargo metadata`, `uv run python`, `find_spec`, `bundle exec ruby -e`, `go list -m`, `mvn dependency:list`, `go mod edit -json` over generated files and a `go.work`, at each release boundary the code names, across one, on its newest. An agent or `-g` run can write the OS Python or npm's packages: `--dry-run`, or roll back, `dpkg --verify`. After a rewire: the plain install over the old tree, each setting keyed by the package's id, a cache-warm build, a deploy.
- Put each wiring file back alone, change each lock pin alone, run `vendor --check`, `vex` and `vendor --dry-run`. A file one mode deletes may be what another's check reads: grep its name.
- Pick an area by a "not run" line no later entry ran, a header's or the contract's claim, new merges (`bughunt` issues first), a parser guessing what its caller holds, a rewired file's other readers, the project's own build, a flag or source file no entry names, kind of tool or arms a fix's `match` left out, one mode's warning, an old fix's twin, a merged fix of a filed issue; a repair's state, under each record; a success path twice, a lock-reading guard with no lock, a scope fix one directory up, a caller with less access. Probe each level of a rule in each store; a command's twin on one state, per scope; the bare command after a mode move; a rule's contract verbs, an everyday command and a refusal across backends; a port of a tool's matcher under each config layer and install strategy.
- A narrower crawl is a prune hazard: run `scan --sync` and `apply --check` where only `main` finds a package, after a bump in each shared cache, over each unreadable lock, with one ecosystem absent, after a production install.
- Before filing lock-reader drift, read `docs/design/lock-model-divergences.md`. Give each rewriter every source its tool writes, generated files, the tool's lock and regenerate, `--check` after each, in both modes. Follow a printed remedy to its end with the real tool, with and without a manifest, offline, verbatim after `--cwd`, in a checkout with a lock, in a tree whose projects read two stores, then the check again, into each mode it names, ask which file loads, rerun the refusing command, then an agent scan under another patch. Declare a dependency as `add` writes it and by tag, in a member and a dependency. Format at four spaces too (`--tab-width 4`).
- An issue's test may call what production does not; its planned fix is a lead too (#2652, #2551). Before a shared reader gains a shape, list who splices by it. A formatter reformats every entry: format the whole fixture. Hand-pin a lock as the tool writes it, integrity too. Run a rule fix's test through every writer of `Recorded`, and a stale-rule fix for a project below `--cwd`. Refetch the ledger before numbering leads.
- Nothing pushed names a model (`Assisted-by: Claude Code`). Re-check PRs mid-run. `main` wants threads resolved. At the PR cap, run the open PRs' "Not run" rows on their builds (`git fetch origin pull/<n>/head:<name>`). A `ready` PR can have a live run: reread its heartbeat before editing its body.
- A `PatchSources` field: 23 literals, one in `gem_ext.rs`. The apply overlay is a second copy of each blob store: run every row through a download.
- `formats/` takes no file read (a guard); shared readers: `vendor/common.rs`. Grep a helper's name before adding it. An env switch per call site: every mutant, one build.

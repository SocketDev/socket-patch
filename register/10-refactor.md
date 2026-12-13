<!-- arch-audit-register -->
## Register

[agent] From `register/10-refactor.md` on `arch-audit/ledger`.

_Updated 2026-12-13 · 206 charter runs · `main` at c93ae85._

### In flight
| PR | Issue | State |
|---|---|---|
| #2656 | #2610 | ready |
| #2660 | #2652 | ready |
| #2661 | #2551 | ready |

**Next PR:** #2757, #2756, #2754, #2755, #2292 (`bughunt`) with #2759, #2691, #2702, #2710, #2718, #2735, #2741, #2572, #2590, #2591, #2578 to #2580, #2562 with #2331, #2557, #2552, #2554 with #2479, #2555, #2573, #2538, #2542, #2546, #2532, #2543, #2549, #2550, #2525 to #2527, #2519, #2513, #2516, #2536, #2537, #2450, #2547 and #2413's second point, #2348 (Cargo, Go, Composer), #2512, #2490 with #2489, #2494, #2498, #2501, #2503 to #2507, #2509, #2474, #2380, #2387, #2359, #2362, #2360, #2375, #2305, #2308, #2310, #2312, #2314, #2355, #2364, #2367, #2377, #2330, #2332, #2290, #2299, #2327 with #2334, #2318, #2351, #2321, #2286 with #2466 to #2469, #2472, #2477, #2315, #2336, #2337, #2345, #2339, #2349, #2361, #2630, #2629, #2637, #2640, #2645, #2649, #2650, #2653, #2654, #2664, #2670, #2676, #2678, #2679, #2686, #2712, #2719, #2736, #2752, #2761, #2762; after #2656: #2669, #2677; after #2661: #2671, #2672, #2675. Then the low and test-only lists: entry 12-09 05:00Z. #2455. #2612. #2618. #2643. #2277, #2297, #2309, #2340, #2347, #2366, #2475, #2480, #2496, #2523, #2541, #2561, #2577, #2601, #2635, #2657, #2682, #2758 and #2764 await an answer. Contract sentences for #2393, #2396, #2427, #2453, #2458, #2598, #2583, #2576: due. #2592's old env pin unwind: unblocked. #2607, #2689 (#2690): claimed elsewhere. #2623: see #2620 first.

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
| 268 leads, L01 to L662 | — | in the entries | rejected (265) or already fixed (L05, L11, L12) |
| 29 leads, L04 to L459, and #2448 | — | named in the PRs | fixed (22 PRs, #2261 to #2638) |
| L450, L523, #2551 | — | #2610, #2652, #2551 | in PR #2656, #2660, #2661 |
| L532 | the 5.4 / 6.0 writer rewrites a formatted entry each run | entry 12-11 01Z | to verify after #2661, then file |
| L535 | a formatter over a vendored uv `pyproject.toml` | entry 12-11 03Z | to verify |
| 76 leads, L119 to L663 | — | in the entries | filed as comments, #905, #2292 to #2758 |
| 64 leads, L08 to L614 | — | in the entries | out of charter; L09, L15, L26, L31, L87, L110, L112, L541 need a decision; the contract allows L27 to L29, L32, L35, L45. L130, L131: #2419 |
| other leads, L06 to L664 | — | in the issues | filed #2259 to #2764; L22: #1910: in Next PR |

Issues: #1910 fixed in part (#2246, #2261); #1014, #1963, #717, #815 closed as false; 7 confirmed (in Next PR); 41 more out of charter. Fixed by others: #2614, L471, #2548. All open at 12-13 05Z seen.

### Areas examined
| Area | Date | `main` | Found |
|---|---|---|---|
| agent undo, prune, broken inputs, plain output; `--json`, `--silent`; hosted on 20 tools (undo, 7 registries, opt-outs, lock shapes), vendored 8; patch API failing, proxies, block pages; newer patches, patch ranking, tiers, withdrawn pins, lock pins; gems: native, refresh, added files, platform records, Gemfile readers, `gemspec`, `gems.rb`, lock sections, leftover copies, cache; VEX flags, product detection, PURLs, `--grype-config`, `--vex` after a failure; lock, drift flags, orders (berry, vlt), `--preserve-state`; pnpm route cleanup, build approvals, overrides per reader, 10 maps, lock off, 7 and 8 locks, env doc; Go: env, directives, crawl scope, stale records, `go.mod` edits, readers, pseudo-versions, vendor copy rule; prune across scopes, caches, unread locks, absent ecosystems; npm 12 `allowScripts` per policy layer, install strategy; berry entry fields, mirror undo, its checksum check per registry document; a bundled copy after a production install on 4 tools and in the hosted and vendored totals; a dev or optional dependency left out by one on 11 tools; a Prettier-formatted `pnpm-lock.yaml`; a git or URL copy, a credential in its URL, on 8 tools, agent and vendored; the patch mirror, 20 tools; ports: Composer's version and `preferred-install`, wheel ids, npm ranges, Maven's pom properties, settings profiles and selection, `socket.yml` path lists, NuGet's hash, entry names and version, Bun's binary and text lock, sbt's project definitions, scopes, stale remedy; yarn 1 sub-maps, `.yarnrc` mirror; hosted Cargo declarations, configs and lock, Composer, Go `go.sum`; Poetry, PDM locks and restores; Gradle settings shapes; a NuGet config below the root; vendored PyPI locks, Composer, npm, pnpm, Yarn, Bun, vlt, Cargo, Bundler, Go, NuGet, Maven after add, lock, update, remove (undo, a newer patch, a bump of the patched package); uv transitives; a requirements file recompiled or frozen; pre-commit's JSON formatter over locks; hosted on 11 real tools (PyPI 5, npm, pnpm, Bun, berry, vlt, Composer): a freeze, everyday commands, transitives, a newer patch, the undo; Gradle's lock and verification file re-saved, 5 policies | 11-25 to 12-13 | 332b3e8 to c93ae85 | PRs, issues; rest clean |

### Notes
- Build: `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0`, one core test build at once, no `CARGO_TARGET_DIR`.
- Set `SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1`; `env -i` drops the proxy, `unshare -n` the network; `CI=1` turns pnpm's global store off. A patch API: `socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir <dir>` builds a hosted project for 20 tools, no blobs; its env refuses outside registries; a dead `--api-url` asks the public proxy. A patch mirror: any `HEAD` server (https: a CA and a leaf, `SSL_CERT_FILE`; not loopback for Maven, Gradle); the bench's grants name its own origin: hand-move a pin to `patch.socket.dev`. A stand-in sparse Cargo index or `file://` GOPROXY: the real crate or module repacked (entry 12-12 13Z).
- Vendored: no local build, use a suite's server (it packs the installed copy) or `papi.py` (entries 12-11 01Z, 07Z, 17Z; Maven: 23Z; any npm package: 12-12 07Z); `vendor_ecosystem_fixtures` has 10 projects; an ignored test holding `Server::project(<dir>)` open serves shell rows; Maven shapes: `vendor_jvm_cli.rs`'s `fixture()`, a real `mvn` (an empty `MAVEN_REPO_LOCAL` per cell; ask it what a module builds). A test build rebuilds `target/debug/socket-patch`: copy it aside.
- For a test that can't fail, grep the entries for the gate, then mutate production at the call site; run survivors over all CLI suites (`--tests --no-run`: 3 min, 8 to run), then `--ignored`. For a crash: stop the binary before each rename or unlink (`faultshim.c`).
- Notify the owner of harm issues.
- A hosted row on real tools: PyPI `hapi2.py`, `prow.sh` (entry 12-13 03Z); npm family, Composer `hapi_npm.py`, `nrow.py` (05Z). After a tool saves its lock, re-scan: `rewrittenFiles` (#2762, #2532).
- Run `/code-review high` until a pass is clean, before the PR body. A pass rebuilds `target/debug/socket-patch` with debug info: run no CLI suite beside one. A review's regression against `main` beyond the fix: narrow the rule. Run `cli` after a test-file change, CLI `--lib` after a core one, each mode's `--ignored` suite after a shared rule. After a fix moves one caller off a reader, feed its review's input to the reader's other callers.
- `POST R/pulls` can answer 500: retry spaced. Issue search: `gh api -X GET search/issues -f q='repo:SocketDev/socket-patch is:issue <words>'`. `git fetch --deepen=2500 origin main` for `git log -S`.
- Here: node, npm, pnpm 10.28, yarn 1, bun, uv, poetry, ruby, bundler, composer, java 21, mvn, gradle 8, go 1.24, gcc, cargo. PDM `==2.29.7` (later: #2398; drop `.pdm-python`), Pipenv, Poetry 1.x (`--python 3.11 --prerelease=allow`): `uvx`. Composer clones (its dist is refused: install a `file://` zip of `git archive` at the locked reference); after a patch, `COMPOSER_DISCARD_CHANGES=true` (#2387). `dockerd` starts Docker: its suites, .NET 6 to 10 and scala-cli run; `docker cp` an image's `/usr/share/dotnet` for `SOCKET_PATCH_DOTNET`. A tool release: `npm i pnpm@<v>`, `@yarnpkg/cli-dist@<v>`, `@socketsecurity/socket-patch@<v>`; uv: the fetch in `scripts/uv-vex-matrix.sh`. corepack: pnpm 11, 12 (no `packageManager` pin), Yarn 1.22.22; berry: `node <dir>/node_modules/@yarnpkg/cli-dist/bin/yarn.js`, `YARN_GLOBAL_FOLDER` per run. Not here: deno, bazel, conda, pixi, JDK 8, turbo, public patch API, npm's key host, a scanner, formatters but prettier.
- Real vlt, Gradle (entry 12-12 17Z), Hatch, sbt, a Gradle probe (15Z). A vendored row on any project: `tests/scratch_drive.rs` (entry 12-12 19Z); a new uuid in the manifest is a newer patch. `bughunt` issues are not listed here.
- Ask the tool what it reads, which release runs: `cargo metadata` (`--no-deps --offline` needs no index), `uv run python`, `find_spec`, `bundle exec ruby -e`, `go list -m`, `mvn dependency:list`, `go mod edit -json` over generated files and a `go.work`. An agent or `-g` run can write the OS Python or npm's packages: `--dry-run`, or roll back. After a rewire: the plain install over the old tree, a cache-warm build, a deploy.
- After a bump (`<tool> add pkg@other`): the tool's lock check and frozen install, the undo, both again. Freeze with the patch installed, in place (#2761).
- Pick an area by a "not run" line no later entry ran, a header's or the contract's claim, new merges (`bughunt` issues first), a parser guessing what its caller holds, a rewired file's other readers, the project's own build, a flag or source file no entry names, kind of tool or arms a fix's `match` left out, one mode's warning, an old fix's twin, a list kept beside a reader, a repair's state, under each record; a lock-reading guard with no lock, a caller with less access; a rule fixed for one side of a range (#840: run the other side).
- A narrower crawl is a prune hazard: run `scan --sync` and `apply --check` where only `main` finds a package, after a bump in each shared cache, over each unreadable lock, with one ecosystem absent, after a production install.
- Before filing lock-reader drift, read `docs/design/lock-model-divergences.md`. Give each rewriter every source its tool writes, generated files, the tool's lock and regenerate, `--check` after each, in both modes. Follow a printed remedy to its end with the real tool, with and without a manifest, offline, verbatim after `--cwd`, in a checkout with a lock, in a tree whose projects read two stores, then the check again, into each mode it names. Prettier skips `bun.lock`, `composer.lock`, `Pipfile.lock`.
- An issue's test may call what production does not; its planned fix is a lead too. Before a shared reader gains a shape, list who splices by it. Run a rule fix's test through every writer of `Recorded`, and a stale-rule fix for a project below `--cwd`. Refetch the ledger before numbering leads. Search issues and Next PR for the symptom's word and the file's name before a row.
- Nothing pushed names a model (`Assisted-by: Claude Code`). Re-check PRs mid-run. `main` wants threads resolved. At the PR cap, run the open PRs' "Not run" rows on their builds (`git fetch origin pull/<n>/head:<name>`). A `ready` PR can have a live run: reread its heartbeat before editing its body.
- `formats/` takes no file read (a guard); shared readers: `vendor/common.rs`.

<!-- arch-audit-register -->
## Register

[agent] From `register/10-refactor.md` on `arch-audit/ledger`.

_Updated 2026-12-15 · 230 charter runs · `main` at 47afb28._

### In flight
| PR | Issue | State |
|---|---|---|
| #2838 | #2828, #2822's vendored half | ready |
| #2842 | #2796 | ready |
| #2849 | #2756 | ready |

**Next PR:** #2859 (built: the 12-15 05Z `.patch`), #2765, #2754, #2755, #2774, #2775, #2779, #2783, #2788, #2786, #2770, #2772, #2292 (`bughunt`) with #2759, #2691, #2702, #2710, #2718, #2735, #2741, #2572, #2590, #2591, #2578 to #2580, #2562 with #2331, #2557, #2552, #2554 with #2479, #2555, #2573, #2538, #2542, #2546, #2532, #2543, #2549, #2550, #2525 to #2527, #2519, #2513, #2516, #2536, #2537, #2450, #2547 and #2413's second point, #2348 (Cargo, Go, Composer), #2490 with #2489, #2494, #2498, #2501, #2503 to #2507, #2509, #2474, #2380, #2387, #2359, #2362, #2360, #2375, #2305, #2308, #2310, #2312, #2314, #2355, #2364, #2367, #2377, #2330, #2332, #2290, #2299, #2327 with #2334, #2318, #2351, #2321, #2286 with #2466 to #2469, #2472, #2477, #2315, #2336, #2337, #2345, #2339, #2349, #2361, #2630, #2629, #2637, #2640, #2645, #2649, #2650, #2653, #2654, #2664, #2670, #2676, #2678, #2679, #2686, #2712, #2719, #2736, #2752, #2761, #2762, #2767, #2768, #2769, #2771, #2773, #2776, #2787, #2669, #2677, #2671, #2672, #2675; after #2838: #2822's rest (comment 12-15); NuGet after #2538. Then the low and test-only lists: entry 12-09 05:00Z, #2785, #2790, #2823. #2455. #2612. #2618. #2643. #2277, #2297, #2309, #2340, #2347, #2366, #2475, #2480, #2496, #2523, #2561, #2577, #2601, #2635, #2657, #2682, #2758, #2764 and #2766 await an answer. Contract sentences for #2393, #2396, #2427, #2453, #2458, #2598, #2583, #2576, #2756: due. #2592's old env pin unwind: unblocked. #2607: claimed elsewhere. #2623: see #2620 first.

### Merged
| PR | Fixed |
|---|---|
| 11 PRs, #2390 to #2461 | #2301 (cleanup deleted user files); #2378, #2382, #2404, #2403, #2381, #2439 (false `not_affected`); #2414 (a Go undo unpatched the build); #2413's workspace half; #2287, #2448 (printed credentials) |
| #2564, #2567, #2571 | #2560 (unloaded gem copies patched, attested); #2539 (vendored npm prereleases misread); #2534 (false `not_affected`, Hatch) |
| #2600, #2603, #2606 | #2598 (a paid patch replaced without paid access); #2583 (a live PyPI patch called stale); #2592 (a pinned pnpm config dependency) |
| #2632, #2638, #2636 | #2576 (a false stale, a lockfile below); #2585 (a legacy-blob patch not replaced); #2615 (a BOM hid a bundled copy) |
| #2656, #2660, #2661 | #2610 (a bundled npm copy unpatched); #2652 (a berry pin kept); #2551 (a formatted pnpm lock unread) |

### Leads
| ID | Problem | Where | Status |
|---|---|---|---|
| 317 leads, L01 to L761 | — | in the entries | rejected (314) or already fixed (L05, L11, L12) |
| 31 leads, L04 to L523, #2448, #2551 | — | named in the PRs | fixed (25 PRs, #2261 to #2661) |
| L745, L749 to L752 | two ledger entries after the eject | #2822, #2828 | in PR #2838 |
| L758, L760, L762 to L764 | upward walks over a path as spelled | entry 12-15 05Z | filed #2859 |
| L765 to L771 | — | entries 12-15 05Z | to verify |
| L532 | the 5.4 / 6.0 writer rewrites a formatted entry each run; the 9.0 one at `--print-width 320` | entries 12-11 01Z, 12-13 09Z | to verify, then file |
| L535 | a formatter over a vendored uv `pyproject.toml` | entry 12-11 03Z | to verify; its formatter runs were refused twice (12-14 13Z): the owner's call |
| 87 leads, L119 to L756 | — | in the entries | filed as comments, #905, #2292 to #2828 |
| 65 leads, L08 to L734 | — | in the entries | out of charter; L09, L15, L26, L31, L87, L110, L112, L541 need a decision; the contract allows L27 to L29, L32, L35, L45. L130, L131: #2419 |
| other leads, L06 to L751 | — | in the issues | filed #2259 to #2828; L22: #1910: in Next PR |

Issues: #1910 fixed in part (#2246, #2261); #1014, #1963, #717, #815 closed as false; 7 confirmed (in Next PR); 41 more out of charter. Fixed by others: #2614, L471, #2548, #2757. All open at 12-14 21Z seen.

### Areas examined
| Area | Date | `main` | Found |
|---|---|---|---|
| agent undo, prune, broken inputs, plain output; `--json`, `--silent`; hosted on 20 tools (undo, 7 registries, opt-outs, lock shapes), vendored 8; patch API failing, proxies, block pages; newer patches, patch ranking, tiers, withdrawn pins, lock pins; gems: native, refresh, added files, platform records, Gemfile readers, `gemspec`, `gems.rb`, lock sections, leftover copies, cache; VEX flags, product detection, PURLs, `--grype-config`, `--vex` after a failure; lock, drift flags, orders (berry, vlt), `--preserve-state`; pnpm route cleanup, build approvals, overrides per reader, 10 maps, lock off, 7 and 8 locks, env doc; Go: env, directives, crawl scope, stale records, `go.mod` edits, readers, pseudo-versions, vendor copy rule; prune across scopes, caches, unread locks, absent ecosystems; a bundled copy after a production install on 4 tools and in the hosted and vendored totals; a dev or optional dependency left out by one on 11 tools; a git or URL copy, a credential in its URL, on 8 tools, agent and vendored; vendored, 12 tools, after add, lock, update, remove (undo, a newer patch, a bump), `bundle lock` flags, Composer's autoload dump and `require`, `cargo vendor` (hosted too); a transitive package after its parent moves (4 tools); the group commit's writes against the disk, dry runs (25 suites), `..` paths; `--cwd` relative or linked (21 hosted fixtures, 17 agent, 9 nested layouts); vex output channels; a Cargo name under both purl spellings (3 modes, real cargo), a spelling or a patch changed between runs, the eject; the eject then a scan, a prune, a newer patch, each undo (Composer, PyPI, NuGet, scoped npm); a two-entry ledger; upward lookups under each spelling of a directory (5 tools); pnpm after `pnpm update` | 11-25 to 12-15 | 332b3e8 to 47afb28 | PRs, issues; rest clean |

### Notes
- Build: `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0`, one core test build at once, no `CARGO_TARGET_DIR`.
- Set `SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1`; `env -i` drops the proxy, `unshare -n` the network; `CI=1` turns pnpm's global store off. A patch API: `socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir <dir>` builds a hosted project for 20 tools, no blobs.
- Vendored: no local build, use a suite's server (it packs the installed copy) or `papi.py` (entries 12-11 01Z, 07Z, 17Z; Maven: 23Z; any npm package: 12-12 07Z); `vendor_ecosystem_fixtures` has 10 projects; an ignored test holding `Server::project(<dir>)` open serves shell rows; Any project: `tests/scratch_drive.rs` (12-12 19Z).
- For a test that can't fail, grep the entries for the gate, then mutate production at the call site; run survivors over all CLI suites, then `--ignored`.
- Notify the owner of harm issues. A fix built at the PR cap: `git format-patch` into `entries/refactor/<ts>.patch` (not mirrored); later, its red tests on the new `main`, then `git am --3way`. `main`'s binary: a second worktree; for a CLI row, swap it under the built test binary (03Z).
- A read or write around the group commit, a dry run that writes: the tracer and hook of entry 12-14 11:57Z. A real Gradle build that resolves the patch: its probe. A `--cwd` spelling against the absolute one: `reldrive.py` (13Z), and again inside `git init`, through `..`, as the default `.` and as a bare name (parent: the empty path).
- Before a rule replaces ledger entries: every caller of the write (`repair` re-saves entries), each ecosystem's update path (NuGet: #2538); keep it one-way.
- Run `/code-review high` until a pass is clean, before the PR body. A pass rebuilds `target/debug/socket-patch` with debug info: run no CLI suite beside one. A review's regression against `main` beyond the fix: narrow the rule. Run `cli` after a test-file change, CLI `--lib` after a core one, each mode's `--ignored` suite after a shared rule. After a fix moves one caller off a reader, feed its review's input to the reader's other callers.
- `POST R/pulls` can answer 500: retry spaced. Issue search: `gh api -X GET search/issues -f q='repo:SocketDev/socket-patch is:issue <words>'`. `git fetch --deepen=2500 origin main` for `git log -S`.
- Here: node, npm, pnpm 10.28, yarn 1, bun, uv, poetry, ruby, bundler, composer, java 21, mvn, gradle 8, go 1.24, gcc, cargo. PDM `==2.29.7` (later: #2398; drop `.pdm-python`), Pipenv, pip-tools, Poetry 1.x (`--python 3.11 --prerelease=allow`): `uvx`. Composer clones (its dist is refused: install a `file://` zip of `git archive` at the locked reference); after a patch, `COMPOSER_DISCARD_CHANGES=true` (#2387). `dockerd` starts Docker: its suites, .NET 6 to 10 and scala-cli run; `docker cp` an image's `/usr/share/dotnet` for `SOCKET_PATCH_DOTNET`. A tool release: `npm i pnpm@<v>`, `@yarnpkg/cli-dist@<v>`, `@socketsecurity/socket-patch@<v>`; uv: the fetch in `scripts/uv-vex-matrix.sh`. Not here: deno, bazel, conda, pixi, JDK 8, turbo, public patch API, npm's key host, a scanner, formatters but prettier, a case-insensitive filesystem. A downloaded binary (`npx`, `.bin/`) is refused: hand-write its files.
- Ask the tool what it reads, which release runs: `cargo metadata` (`--no-deps --offline` needs no index), `uv run python`, `find_spec`, `bundle exec ruby -e`, `go list -m`, `mvn dependency:list`, `go mod edit -json` over generated files and a `go.work`. An agent or `-g` run can write the OS Python or npm's packages: `--dry-run`, or roll back.
- After a bump (`<tool> add pkg@other`): the tool's lock check and frozen install, the undo, both again. After a removal: again with the lock left empty (#2767). Freeze with the patch installed, in place (#2761). After a tool's copy step (`cargo vendor`): the undo, then a build (#2768). After a file moves to its other name, a build gains a file between two patches, or a tool first writes a file while patched: each undo order, then a build (#2770 to #2773).
- Pick an area by a "not run" line no later entry ran, a header's or the contract's claim, new merges (`bughunt` issues first), a parser guessing what its caller holds, a rewired file's other readers, the project's own build, a flag or source file no entry names, kind of tool or arms a fix's `match` left out, one mode's warning, an old fix's twin, a list kept beside a reader, a lock-reading guard with no lock, a caller with less access, a check read at `--cwd` under a crawl that goes below, a hosted undo beside its agent twin, a definition the tool never edits, a contract heading no entry names, a member check one mode lacks (`governing_root.rs`), a containment check fed `--cwd` as spelled, a fold added to `PurlKey` against each store keyed by a purl's text, a ledger key against each spelling the service serves (padded, qualified, cased, encoded).
- Before filing lock-reader drift, read `docs/design/lock-model-divergences.md`. Give each rewriter every source its tool writes, generated files, the tool's lock and regenerate, `--check` after each, in both modes. Follow a printed remedy to its end with the real tool, with and without a manifest, offline, verbatim after `--cwd`, in a checkout with a lock, in a tree whose projects read two stores, then the check again, into each mode it names, then the undo, a newer patch (#2769).
- An issue's test may call what production does not; its planned fix is a lead too. Before a shared reader gains a shape, list who splices by it. Run a rule fix's test through every writer of `Recorded`, and a stale-rule fix for a project below `--cwd`. Refetch the ledger before numbering leads. Search issues and Next PR for the symptom's word and the file's name before a row, and an area's name before a run (#2689). Give a lane's refusal the tool's other files and a second installer (#2783).
- Nothing pushed names a model (`Assisted-by: Claude Code`). Re-check PRs mid-run. A `ready` PR can have a live run: reread its heartbeat.

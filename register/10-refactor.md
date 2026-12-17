<!-- arch-audit-register -->
## Register

[agent] From `register/10-refactor.md` on `arch-audit/ledger`.

_Updated 2026-12-17 · 249 charter runs · `main` at 952611e._

### In flight
| PR | Issue | State |
|---|---|---|
| #2911 | #2909 (6 open) | blocked; decision |
| #2913 | #2899 | ready |
| #2916 | #2905 (comment, added array open) | ready |

**Next PR:** #2898, #2903, #2884's Maven half (21Z), #2872 (built: 17Z `.patch`; hosted half: keep (#2886)), #2765, #2754, #2755, #2774, #2775, #2779, #2783, #2788, #2786, #2770, #2772, #2292 (`bughunt`) with #2759, #2691, #2702, #2710, #2718, #2735, #2741, #2572, #2590, #2591, #2578 to #2580, #2562 with #2331, #2557, #2552, #2554 with #2479, #2555, #2573, #2538, #2542, #2546, #2532, #2543, #2549, #2550, #2525 to #2527, #2519, #2513, #2516, #2536, #2537, #2450, #2547 and #2413's second point, #2348 (Cargo, Go, Composer), #2490 with #2489, #2494, #2498, #2501, #2503 to #2507, #2509, #2474, #2380, #2387, #2359, #2362, #2360, #2375, #2305, #2308, #2310, #2312, #2314, #2355, #2364, #2367, #2377, #2330, #2332, #2290, #2299, #2327 with #2334, #2318, #2351, #2321, #2286 with #2466 to #2469, #2472, #2477, #2315, #2336, #2337, #2345, #2339, #2349, #2361, #2630, #2629, #2637, #2640, #2645, #2649, #2650, #2653, #2654, #2664, #2670, #2676, #2678, #2679, #2686, #2712, #2719, #2736, #2752, #2761, #2762, #2767, #2768, #2769, #2771, #2773, #2776, #2787, #2669, #2677, #2671, #2672, #2675; #2822's rest (comment 12-15), #2859's (12-16); NuGet after #2538. Then the low and test-only lists: entry 12-09 05Z, #2785, #2790, #2823, #2864, #2875. #2455. #2612. #2618. #2643. #2277, #2297, #2309, #2340, #2347, #2366, #2475, #2480, #2496, #2523, #2561, #2577, #2601, #2635, #2657, #2682, #2758, #2764, #2766 and #2900 await an answer. Contract sentences for #2393, #2396, #2427, #2453, #2458, #2598, #2583, #2576, #2756, #2884 (in #2886), #2881 (in #2896), #2905 (in #2916): due. #2592's old env pin unwind: unblocked. #2623: #2620 merged. #2904: fixed (#2906).

### Merged
| PR | Fixed |
|---|---|
| 30 PRs, #2390 to #2896, #2887 | 28 issues, #2287 to #2881; #2822's vendored, #2884's Cargo, #2859's four walks |

### Leads
| ID | Problem | Where | Status |
|---|---|---|---|
| 334 leads, L01 to L814 | — | in the entries | rejected (331) or already fixed (L05, L11, L12) |
| 37 leads, L04 to L798, #2448, #2551 | — | named in the PRs | fixed (28 PRs, #2261 to #2893) |
| 11 leads, L758 to L776 | — | entries 12-15 | fixed (#2887); Go, Composer: filed #2859 |
| L791 to L793 | — | #2884 | fixed (#2886): Cargo; Maven: filed #2884 |
| L535, L794, L799 to L801, L806, L809 | — | in the issues | filed #2898 to #2905 (L799: in PR #2913; L800: #2900, Decide; L535: in PR #2916) |
| L818, L819 | — | #2899 | in PR #2913; L819: filed #2899 |
| L796, L813, L815 to L817, L820 to L826 | — | #2909 | in PR #2911 (L825: decision); L817, L826: filed #2909 |
| L797 | — | #2787 | to verify; decision |
| L827 | hosted uv undo: a comment goes with the removed element | `upstream/uv.rs` | to verify; read only |
| L828, L829 | — | #2905 | filed #2905 (comment); L829: decision |
| 89 leads, L119 to L790 | — | in the entries | filed as comments, #905, #2292 to #2872 |
| 69 leads, L08 to L807 | — | in the entries | out of charter; L09, L15, L26, L31, L87, L110, L112, L541 need a decision; the contract allows L27 to L29, L32, L35, L45. L130, L131: #2419 |
| other leads, L06 to L790 | — | in the issues | filed #2259 to #2881 (#2881: fixed); L22: #1910: in Next PR |

Issues: #1910 fixed in part (#2246, #2261); #1014, #1963, #717, #815 closed as false; 7 confirmed (in Next PR); 41 more out of charter. Fixed by others: #2614, L471, #2548, #2757, #2607.

### Areas examined
| Area | Date | `main` | Found |
|---|---|---|---|
| agent undo, prune, broken inputs, plain output; `--json`, `--silent`; hosted on 20 tools, vendored 8; patch API failing, proxies, block pages; newer patches, patch ranking, tiers, withdrawn pins, lock pins; gems: native, refresh, added files, platform records, Gemfile readers, lock sections, leftover copies, cache, a formatted line, then a newer patch, a nested `eval_gemfile` project; VEX flags, product detection, PURLs, `--grype-config`, `--vex` after a failure; lock, drift flags, orders (berry, vlt), `--preserve-state`; pnpm route cleanup, build approvals, overrides per reader, maps, lock off, 7 and 8 locks; Go: env, directives, crawl scope, stale records, `go.mod` edits, readers, pseudo-versions, vendor copy rule; prune across scopes, caches, unread locks, absent ecosystems; a bundled copy after a production install; a dev or optional dependency left out; a git or URL copy, a credential in its URL; vendored, 12 tools, after add, lock, update, remove (undo, a newer patch, a bump), `bundle lock` flags, Composer's `require`, `cargo vendor`; a transitive package after its parent moves; the group commit's writes against the disk, dry runs, `..` paths; `--cwd` relative or linked; vex output channels; a Cargo name under both purl spellings, a spelling or a patch changed between runs; the eject, then a scan, a prune, a newer patch, each undo; a two-entry ledger; upward lookups under each spelling of a directory, a link and `..` (5 tools); pnpm after `update`; a formatted 5.4 / 6.0 lock; Rush after `rush update`; agent npm, PyPI by differential; PEP 440 pins (each kind; unlike the record: prune, `-g`, apply, `get`, an installed copy, one its build respelled), versioned specs; a crate's cache copy as its vendored entry goes; a newer hosted pin over an agent record; a Cargo undo on a second machine; a respelled TOML line (uv, Cargo); a Cargo mirror's copy: each undo, no archive, a hosted pin, a link; a uv pair a formatter respelled: a newer patch, each undo, comments | 11-25 to 12-17 | 332b3e8 to 952611e | PRs, issues; rest clean |

### Notes
- Build: `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0`, one core test build at once, no `CARGO_TARGET_DIR`.
- Set `SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1`; `env -i` drops the proxy, `unshare -n` the network; `CI=1` turns pnpm's global store off. A mock's pin is hosted only under `--patch-server-url`. A patch API: `socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir <dir>` builds a hosted project for 20 tools, no blobs.
- Vendored: no local build, use a suite's server (it packs the installed copy) or `papi.py` (entries 12-11 01Z, 07Z, 17Z; Maven: 23Z; any npm package: 12-12 07Z); `vendor_ecosystem_fixtures` has 10 projects; an ignored test holding `Server::project(<dir>)` open serves shell rows; any project: `tests/scratch_drive.rs` (12-12 19Z); Cargo mirror: 12-16 15Z.
- For a test that can't fail, grep the entries for the gate, mutate production at the call site; run survivors over all CLI suites, then `--ignored`.
- Notify the owner of harm issues. A fix built at the PR cap: `git format-patch` into `entries/refactor/<ts>.patch`; later, its red tests on the new `main`, then `git am --3way`. `main`'s binary: `git stash` the production files under the tests.
- A read or write around the group commit, a dry run that writes: the tracer and hook of entry 12-14 11:57Z. A `--cwd` spelling against the absolute one: `reldrive.py`, and again inside `git init`, through `..`, as the default `.` and as a bare name. A walk fix keeps the start's spelling: path scoping and skip lists compare by it (#2887).
- Run `/code-review high` before the PR body; passes repeating one question: ask a person (#2911). A pass rebuilds `target/debug/socket-patch`: run no CLI suite beside one. Run `cli` after a test-file change, CLI `--lib` after a core one, each mode's `--ignored` suite after a shared rule. After a fix changes one caller of a reader or a primitive, run its input through the others (#2872); a widened membership test: the installed side too (#2893). A hosted run writes nothing outside the project: keep the record and name the undo (#2886). Widen `apply`: widen each undo; run the undo where the config never was (#2911). A wider match: two records of one release, a record path in the old spelling (#2913). A `toml_edit` removal takes the comments above the item: diff the lines (#2916).
- Issue search: `gh api -X GET search/issues -f q='repo:SocketDev/socket-patch is:issue <words>'`. `git fetch --deepen=2500 origin main` for `git log -S`.
- Here: node, npm, pnpm 10.28, yarn 1, bun, uv, poetry, ruby, bundler, composer, java 21, mvn, gradle 8, go 1.24, gcc, cargo. PDM `==2.29.7` (later: #2398; drop `.pdm-python`), Pipenv, pip-tools, Poetry 1.x (`--python 3.11 --prerelease=allow`): `uvx`. Composer clones (its dist is refused: install a `file://` zip of `git archive` at the locked reference); after a patch, `COMPOSER_DISCARD_CHANGES=true` (#2387). `dockerd` starts Docker: its suites, .NET 6 to 10 and scala-cli run; `docker cp` an image's `/usr/share/dotnet` for `SOCKET_PATCH_DOTNET`. A tool release: `npm i pnpm@<v>`, `@yarnpkg/cli-dist@<v>`, `@socketsecurity/socket-patch@<v>`; uv: the fetch in `scripts/uv-vex-matrix.sh`. Not here: deno, bazel, conda, pixi, JDK 8, turbo, public patch API, npm's key host, a scanner, formatters but prettier and rubocop (`gem install`; `uvx`: refused), a case-insensitive filesystem. A downloaded binary (`npx`, `.bin/`) is refused: hand-write its files.
- Ask the tool what it reads, which release runs: `cargo metadata` (`--no-deps --offline` needs no index), `uv run python`, `find_spec`, `bundle exec ruby -e`, `go list -m`, `mvn dependency:list`, `go mod edit -json` over generated files and a `go.work`. An agent or `-g` run can write the OS Python or npm's packages: `--dry-run`, or roll back.
- After a bump (`<tool> add pkg@other`): the tool's lock check and frozen install, the undo, both again. After a removal: again with the lock left empty (#2767). Freeze with the patch installed, in place (#2761). After a tool's copy step (`cargo vendor`): the undo, then a build (#2768). After a file moves to its other name, a build gains a file between two patches, or a tool first writes a file while patched: each undo order, then a build (#2770 to #2773).
- Pick an area by a "not run" or "read only" line no later entry ran, a header's or the contract's claim, new merges (`bughunt` issues first), a parser guessing what its caller holds, a rewired file's other readers, the project's own build, a flag, source file or contract heading no entry names, kind of tool or arms a fix's `match` left out, an old fix's twin, a hosted undo beside its agent twin, a record a new merge drops against a copy no install replaces (#2884), a fix's tests' other fixture, a merged PR's "not changed here", a text match beside a parsed read (#2905), a cache keyed by source (#2909).
- Before filing lock-reader drift: `docs/design/lock-model-divergences.md`. Give each rewriter every source its tool writes, generated files, the tool's lock and regenerate, `--check` after each, in both modes. Follow a printed remedy to its end with the real tool, with and without a manifest, offline, verbatim after `--cwd`, in a checkout with a lock, in a tree whose projects read two stores, then the check again, into each mode it names, then the undo, a newer patch (#2769).
- An issue's test may call what production does not; its planned fix is a lead too. Before a shared reader gains a shape, list who splices by it. Run a rule fix's test through every writer of `Recorded`, and a stale-rule fix for a project below `--cwd`. Refetch the ledger before numbering leads. Search issues and Next PR for the symptom's word and the file's name before a row or a run (#2689). Give a lane's refusal the tool's other files and a second installer (#2783).
- Nothing pushed names a model (`Assisted-by: Claude Code`). Never call the PR-subscription, session-listing or `send_later` tools: they wait on approval. A `ready` PR can have a live run: reread its heartbeat. A reviewer's note with no ask still gates the merge: test a merge with `main`, answer, resolve.

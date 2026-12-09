<!-- arch-audit-register -->
## Register

[agent] From `register/10-refactor.md` on `arch-audit/ledger`.

_Updated 2026-12-09 · 157 charter runs · `main` at bea7de5._

### In flight
| PR | Issue | State |
|---|---|---|
| #2600 | #2598 | ready |
| #2603 | #2583 | ready |
| #2606 | #2592 | ready |

**Next PR:** #2576, #2572, #2590, #2591, #2585, #2578 to #2580, #2562 with #2331, #2557, #2552, #2551, #2554 with #2479, #2555, #2573, #2538, #2542, #2546, #2532, #2543, #2548 to #2550, #2525 to #2527, #2519, #2513, #2516, #2536, #2537, #2450, #2547 and #2413's second point, #2348 (Cargo, Go, Composer), #2512, #2490 with #2489, #2494, #2498, #2501, #2503 to #2507, #2509, #2474, #2380, #2387, #2359, #2362, #2360, #2375, #2305, #2308, #2310, #2312, #2314, #2355, #2364, #2367, #2377, #2330, #2332, #2290, #2299, #2327 with #2334, #2318, #2351, #2321, #2286 with #2466 to #2469, #2472, #2477, #2315, #2336, #2337, #2345, #2339, #2349 and #2361. Then the low and test-only lists in the entry of 12-09 05:00Z. #2455. #2277, #2297, #2309, #2340, #2347, #2366, #2475, #2480, #2496, #2523, #2541, #2561, #2577 and #2601 await an answer. Contract sentences for #2393, #2396, #2427, #2453, #2458, #2598, #2583: due. #2592's old env pin unwind: after #2600.

### Merged
| PR | Fixed |
|---|---|
| 11 PRs, #2390 to #2461 | #2301 (cleanup deleted user files); #2378, #2382, #2404, #2403, #2381, #2439 (false `not_affected`); #2414 (a Go undo unpatched the build); #2413's workspace half; #2287, #2448 (printed credentials) |
| #2564, #2567, #2571 | #2560 (unloaded gem copies patched, attested); #2539 (vendored npm prereleases misread); #2534 (false `not_affected`, Hatch) |

### Leads
| ID | Problem | Where | Status |
|---|---|---|---|
| 152 leads, L01 to L433 | — | in the entries | rejected (149) or already fixed (L05, L11, L12) |
| 21 leads, L04 to L378, and #2448 | — | named in the PRs | fixed (16 PRs, #2261 to #2571) |
| L432, L408, L420, L421 | — | #2598, #2583, #2592 | in PR #2600, #2603, #2606 |
| L434 to L436 | A paid record still swapped | #2598's last comment | to verify |
| L448 | Vendored pnpm splitter refuses a CRLF two-document lock | `pnpm/lines.rs` | to verify |
| 51 leads, L119 to L447 | — | in the entries | filed as comments, #2312 to #2592 |
| 56 leads, L08 to L439 | — | in the entries | out of charter; L09, L15, L26, L31, L87, L110, L112 need a decision; the contract allows L27 to L29, L32, L35, L45. L130, L131: #2419 |
| other leads, L06 to L437 | — | in the issues | filed #2259 to #2601; L22: #1910: in Next PR |

Issues: #1910 fixed in part (#2246, #2261); #1014, #1963, #717, #815 closed as false; 7 confirmed (in Next PR); 41 more out of charter. All open at 12-08 21Z seen.

### Areas examined
| Area | Date | `main` | Found |
|---|---|---|---|
| agent undo, prune, broken inputs, plain output; `--json`, `--silent`; Gradle, verification files; vlt heal; failing toolchains; credentials in files; purl spellings, local versions; cache crawls; hosted on 20 tools (undo, 7 registries, opt-outs, lock shapes), vendored 8; `socket.yml` policy, filter; telemetry; socket-cli config; monorepos; patch API failing, proxies, block pages; `report`, `show`; `--update` notice; newer patches, patch ranking, tiers, withdrawn pins, lock pins; linked `.socket/` stores, installs, hard links; `jq` recipes; in-memory engine; project-patch gate; Cargo agent mode, vendored updates, lint caps, floor, no lock; gems: native, refresh, added files, platform records, Gemfile readers, `gemspec`, `gems.rb`, bootsnap, lock sections, leftover copies, cache; copy each tool loads; VEX flags, product detection, PURLs, `--grype-config`, `--vex` after a failure; undo, lock, drift flags, orders (berry, vlt, Rush), `--preserve-state`; `-g` on 7 tools; committed, half-wired trees; gate, eject mutants; patch, npm mirrors; version, range, tarball, jar readers; env spellings; pnpm route cleanup, build approvals, overrides per reader, 10 maps, lock off, 7 and 8 locks, env doc; lock conflicts; path arguments, `--cwd`; `--prune` under filters; modes, owners; signals, closed pipes, webpack caches; installs, commands, removes after a rewire; Bazel; v4.0.0, v5.1.0 projects, saved files; escaping, hostile paths; Go, NuGet Docker suites, layers; real .NET, scala-cli, sbt, Rush; release variants; `get` targets; `repair --download-only`; bundled copies; PyPI installs in place, editable; settings encodings; sources per mode; `core.autocrlf` clones; patch file shapes; pip requirement files, directory, `pip freeze`; Maven reactors, versions, pom sections, deployed poms, classifiers, scope, Enforcer; `--offline`, `--dry-run`; Composer autoloaders, source installs, ports, mirror, installers; npm aliases; ecosystems per root; outside manifests; documented variables; Coursier, Ivy, shared Gradle homes; file modes, permissions, failed operations; Go: env, directives, crawl scope, stale records, old graphs, `go.mod` edits, readers, pre-modules, pseudo-versions; URL redactor; Yarn berry linkers, zip checksum; NuGet: re-evaluated locks, agent advisories, two stores, solution roots, two versions; pip, uv `RECORD`, wheel `.data`; undo, prune across scopes, caches, unread locks, absent ecosystems; PDM, Pipenv wheels, places, two venvs, nested; Hatch layouts, upgrades; remedies, verbatim and by mode; unreadable metadata, wiring files; stray vendored files; nine ports, workspace readers, uv views; uv scripts, two modes, forks; specifiers, catalogs; Yarn 1 (git, link, file), berry, vlt shapes; Bun 1 locks; members as public names; merge roots; API windows, re-scans; vendor plan, retries; leaf names, entities; pyc prefix; `pnpm deploy`, `fetch`; project's own build; `--omit=dev`; `npm version`, `pack`; Poetry, PDM exports; CI lints, audits; formatters; compiled modules; shipped `.gitattributes`; rollout caps; apply lock; platform-only packages; two processes, one copy; shared stores, linked sources; npm lock settings; stale patches; legacy blobs; entrypoint mode; a paid record without paid access; shared interpreters; pnpm env document | 11-25 to 12-09 | 332b3e8 to bea7de5 | PRs, issues; rest clean |

### Notes
- Build: `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0`, one core test build at once, no `CARGO_TARGET_DIR`.
- CI's clippy: `cargo clippy --locked --workspace --all-features -- -D warnings`, no `--all-targets`.
- `--cwd` defaults to `.`: absolutize before `ancestors()`; test via chdir, `#[serial]`.
- Set `SOCKET_TELEMETRY_DISABLED=1 SOCKET_NO_CONFIG=1`; `env -i` drops the proxy; `CI=1` turns pnpm's global store off. A patch API: `socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir <dir>` builds a hosted project for 20 tools, no blobs; its env refuses outside registries; a dead `--api-url` asks the public proxy. A tiered proxy stand-in: entry 12-08 21Z. PDM reaches loopback only with no proxy; 2.29.8's lock is refused (#2398): `uvx pdm==2.29.7`.
- Vendored: `vendor_ecosystem_fixtures` has 10 projects; an ignored test holding `Server::project(<dir>)` open serves shell rows (a probe test in `e2e_vendor_<eco>_build.rs`; a stub artifact: upstream's, unpacked under a sibling `store/`); Maven shapes: `vendor_jvm_cli.rs`'s `fixture()`, a real `mvn` (an empty `MAVEN_REPO_LOCAL` per cell; ask it what a module builds). A test build rebuilds `target/debug/socket-patch`: copy it aside. Red on `main`: its binary under `target/debug/deps/<suite>-*`.
- For a test that can't fail, mutate production at the call site (#2267); trace which suites reach each gate, `--ignored` ones too. For a crash: stop the binary before each rename or unlink (`faultshim.c`). Force a platform's `cfg!` by env.
- Notify the owner of harm issues (to #2601).
- Run `/code-review high` until a pass is clean, before the PR body. A review's regression against `main` beyond the fix: narrow the rule. Run `cli` after a test-file change, CLI `--lib` after a core one, each mode's `--ignored` suite after a shared rule. After a clean editor fuzz, ask the file's other readers and the tool's loader. Fuzz a text helper alone (`rustc --test`), against `main`'s copy for a byte only it hides, grep the suites for a changed message.
- Issue search: `gh api -X GET search/issues -f q='repo:SocketDev/socket-patch is:issue <words>'`. `git fetch --deepen=2500 origin main` for `git log -S`.
- Here: node, npm, pnpm 10.28, yarn 1, bun, uv, poetry, ruby, bundler, composer, java 21, mvn, gradle 8, go 1.24, gcc, cargo. PDM (drop `.pdm-python`), Pipenv install from PyPI. `dockerd` starts Docker: its suites, .NET 6 to 10 and scala-cli run. Rush: `npm x -y @microsoft/rush@5.182.1`, `RUSH_*` unset. A tool release: `npm i pnpm@<v>`, `@yarnpkg/cli-dist@<v>`, `@socketsecurity/socket-patch@<v>`. corepack: pnpm 11, 12 (no `packageManager` pin), no Yarn: a `PATH` script over cli-dist's. Not here: deno, bazel, conda, pixi, JDK 8, turbo, public patch API, npm's key host, a scanner, formatters but prettier.
- Real vlt: `scripts/install-vlt.sh 1.2.0 <dir>` prints `SOCKET_PATCH_VLT_E2E_JS` (set `_VERSION`, `_REQUIRED=1`); `vlt.json` needs `config.registries.npm`. Real Gradle: `SOCKET_PATCH_GRADLE_E2E_REQUIRED=1`, `--ignored`; cells: a copy of the suite. Real Hatch: `SOCKET_PATCH_HATCH_E2E_VERSION=<v>`, `_REQUIRED=1`, `e2e_vex_build -- hatch::`; no `uvx`, no 1.8.
- Fail as root only: chmod tests in `tests/repair`, `in_process_redirect`, `vlt_heal`. Or `setpriv` to uid 1000, `TMPDIR` in `target`.
- Ask the tool what it reads, which release runs: `cargo metadata`, `uv run python`, `find_spec`, `bundle exec ruby -e`, `java -XshowSettings`, `go list -m`, `mvn dependency:list`, `go mod edit -json` over generated files and a `go.work`, at each release boundary the code names, across one, on its newest. An agent or `-g` run can write the OS Python or npm's packages: `--dry-run`, or roll back, `dpkg --verify`. After a rewire: the plain install over the old tree, each setting keyed by the package's id, a cache-warm build, a deploy.
- Put each wiring file back alone, change each lock pin alone, run `vendor --check`, `vex` and `vendor --dry-run`. Build a vendored tree with CI's strict flags. A file one mode deletes may be what another's check reads: grep its name.
- Pick an area by a "not run" line no later entry ran, a header's or the contract's claim, new merges (`bughunt` issues first), a parser guessing what its caller holds, a rewired file's other readers, the project's own build, an unnamed flag, kind of tool or arms a fix's `match` left out, one mode's warning, an old fix's twin; a repair's state, under each record; a success path twice, a lock-reading guard with no lock, a scope fix one directory up, a caller with less access. Probe each level of a rule in each store; a command's twin on one state, per scope; a rule's contract verbs, an everyday command and a refusal across backends.
- A narrower crawl is a prune hazard: run `scan --sync` and `apply --check` where only `main` finds a package, after a bump in each shared cache, over each unreadable lock, with one ecosystem absent.
- Before filing lock-reader drift, read `docs/design/lock-model-divergences.md`. Give each rewriter every source its tool writes, generated files, the tool's lock and regenerate, `--check` after each, in both modes. Follow a printed remedy to its end with the real tool, with and without a manifest, offline, verbatim after `--cwd`, in a checkout with a lock, in a tree whose projects read two stores, then the check again, into each mode it names, ask which file loads, rerun the refusing command, on its printer's tree. Declare a dependency as `add` writes it and by tag, in a member and a dependency.
- An issue's test may call what production does not (#2598). A free-only listing lists no paid patch (#2601). Hand-pin a lock as the tool writes it, integrity too. Ask the tool for its smallest project. A refusal set vetoes every lock.
- Nothing pushed names a model (`Assisted-by: Claude Code`). Re-check PRs mid-run. `main` wants threads resolved.

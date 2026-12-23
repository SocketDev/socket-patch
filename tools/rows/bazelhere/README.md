# bazelhere: the real-Bazel tests in the cloud sandbox

Real Bazel runs here. The register said "Not here: bazel" until
2026-12-22; what was missing is three settings, none of them in the
repository's files.

1. **The binary.** `scripts/install-bazel.sh <release> <dir>` takes a
   pinned release from its GitHub release and checks its sha256 (3 s).
2. **The registry.** `bcr.bazel.build` is outside the session's network.
   The registry's own repository serves the same files:
   `common --registry=https://raw.githubusercontent.com/bazelbuild/bazel-central-registry/main/`.
3. **The trust store.** The harness of `e2e_bazel_build` starts Bazel with
   `--nosystem_rc`, so the block the session keeps in `/etc/bazel.bazelrc`
   (the JVM trust store with the session proxy's CA) is not read. The same
   `startup --host_jvm_args=…` line in the workspace's `.bazelrc` is.

`rc.sh on <repo> <fixture>` appends 2 and 3 to every `.bazelrc` of a
fixture under `tests/fixtures/bazel/` (the tests copy the fixture at run
time, so no rebuild), and for a fixture that names a remote JDK the lines
that build with the machine's JDK 21 (`cdn.azul.com` is outside the
network too). `rc.sh off` puts the fixture back. Never commit the result.

`run.sh <repo> <release> <cache name> <log> <exact test name>…` runs tests
of the built target (`cargo test -p socket-patch-cli --test
e2e_bazel_build --no-run`) on the installed release, with a repository
cache per name under the scratch directory. `THREADS=3` runs three flows
at a time on the four cores here.

`hooks.patch` is the local diff of the test files used on 2026-12-22, for
a fixture moved to a newer ruleset release than the suite expects. It is
not for a commit:
- `BAZELHERE_LOCK_OUT=<file>` copies the lock the ruleset pinned (Maven)
  or Bazel's lock (PyPI);
- `BAZELHERE_NO_LOCK_READ=1` lets a Maven flow go on when the test's own
  read of the lock fails, and a PyPI flow take what Bazel's lock holds for
  what a release is expected to hold;
- `BAZELHERE_FORMAT=4` is the lock format a Maven flow expects;
- `maven::bazelhere_agent_beside_a_pinned_hub` prints, as `ROW` lines,
  what `scan --mode agent --vex`, `apply --vex`, `apply --check` and `vex`
  say beside a pinned hub, and what Bazel builds after;
- the PyPI helper `forget` also drops a `<name>@<index>` key (the facts
  of rules_python 2.5.2).

## What ran, and how long

Bazel 9.3.2, Linux x86_64, four cores.

| Suite | At the pin | Seconds a flow |
|---|---|---|
| `pypi::` (3 flows, rules_python 2.5.0-rc4) | all pass | 35 to 110 |
| `maven::` (8 flows, rules_jvm_external 7.2, local JDK 21) | all pass | 55 to 120 |
| `cargo::` (4 flows, rules_rust 0.75.0) | all pass | 180 cold; 4 flows three at a time: 145 to 300 in all |
| `npm::` (11 flows, aspect_rules_js 3.6.0) | all pass | 11 flows three at a time: 180 in all |
| `nuget::` (4 flows, rules_csharp 0.5.0) | all pass | 4 flows three at a time: 290 in all |
| `go::` (4 flows, gazelle 0.54.0 and rules_go 0.65.0, the machine's Go SDK: below) | all pass | 184 one flow cold; 3 flows three at a time: 300 in all |
| `ruby::` (4 flows, rules_ruby 1.0.0-rc2) | all pass | 4 flows three at a time: 326 in all |
| `composer::` (5 flows, no ruleset; the machine's php and composer) | all pass | 5 flows three at a time: 50 in all |

Not reachable from here: `go.dev` and `dl.google.com` (the Go SDK that
rules_go downloads), `cdn.azul.com` and `mirror.bazel.build` (a remote JDK),
`releases.bazel.build` and `bcr.bazel.build`. Not tried: Bazel 8.8.2 and
7.7.2 (the JDK lines name the canonical repository of Bazel 8 and 9).

**The Go flows** need the SDK alone from a refused host. In the working
tree, replace `go_sdk.download(version = "1.26.0")` in
`gazelle/bzlmod/e9/MODULE.bazel` with `go_sdk.host()`: Bazel then builds
with the machine's Go (1.27.5 on 2026-12-23). `proxy.golang.org` and
`sum.golang.org` are inside the network. `rc.sh on <repo> gazelle` makes
the `.bazelrc`; `rc.sh off` and `git checkout` put the fixture back.

`go-hook.patch` is the local diff of `go.rs` for a gazelle whose `go_deps`
runs `go list -m` (0.55.0 and later). It is not for a commit:
- `BAZELHERE_GOSUMDB=sum.golang.org` replaces the flows' stand-in name of
  the checksum database, which that step refuses;
- `BAZELHERE_PUBLIC_PROXY=https://proxy.golang.org` adds the public proxy
  to a flow's proxy list that lacks it (the hosted flow's).

The `cargo::`, `npm::` and `nuget::` fixtures have no `.bazelrc`; `rc.sh on`
makes `common/.bazelrc` for each, and the flows pass with it there. Their
toolchains (Rust, Node and pnpm, the .NET SDK) come through the session's
network.

A Bazel release that `scripts/bazel-pins.txt` does not list (9.4.0 on
2026-12-22): take `bazel-<release>-linux-x86_64` and its `.sha256` from the
release's GitHub page into `bazel-bin/`, compare the two, `chmod +x`.
`run.sh <repo> 9.4.0 …` then runs it; the fixture tables take every 9.x.

A fixture moved to a newer ruleset: `sed` the release in its
`e9/MODULE.bazel` (both lines), run, and `git checkout` the file after. A
flow that stops there has to be read: it can be the flow's own expectation
of the pinned release (below), with the product's answer still right.

## What it found on 2026-12-22

- rules_jvm_external 7.3 (the suite pins 7.2) writes `maven_install.json`
  in format 4, which `main` does not read: #3009, and the comment there
  about agent mode and `vex`.
- rules_python 2.5.2 (the suite pins 2.5.0-rc4): hosted mode patches the
  build; the vendored download cache declines by its list of measured
  releases, with its reason; the suite's own helper keys Bazel's lock by
  the package name, and 2.5.2 keys its facts by `<name>@<index>`.

## What it found on 2026-12-22, second run

Nothing of harm. Bazel 9.3.2 unless said.

- rules_rust 0.76.2 (the suite pins 0.75.0; the hub now keeps its
  resolution in Bazel's lock as facts, fetches crates with its own
  `crate_archive` rule and copies a path crate with `repository_ctx` calls):
  the four `cargo::` flows pass as they are.
- aspect_rules_js 3.6.1 (3.6.0; the diff is an image layer rule, a coverage
  file and two pnpm releases on its list, 11.28.11 and 12.18.0; its own pnpm
  pick is still its newest pnpm 10): the eleven `npm::` flows pass. With the
  flows' pnpm 11 made 12.18.0 (one constant of `npm.rs`), four of the five
  flows on a hub that keeps the lock up to date pass; the fifth
  (`…_with_a_registry_by_package_manager`) stops at its unpatched build,
  before any `socket-patch` command: pnpm 12 resolves the `packageManager`
  of `package.json` from the registry, and the flow's stand-in registry
  holds no `pnpm`.
- rules_csharp 0.13.0 (0.5.0; the hub now reads `<packageSourceMapping>`
  and `<clear />`, and each `name` is a hub of its own): `hosted_no_config`
  and `agent_from_lock` pass. `hosted_from_lock` stops twice on what 0.5.0
  did and 0.13.0 does not: the hub no longer asks the Socket source for the
  other package of the lock (the flow's `KNOWN GAP`, the token in Bazel's
  warning, is gone), and in the tamper step it no longer goes on to
  nuget.org after it refused the patch host's file. With `nuget-hook.patch`
  and `BAZELHERE_MAPPED=1` the flow runs past the first: patched build,
  second scan, `vex`, `rollback` and the first tamper build all hold.
  `vendored_from_lock` declines with `vendor_nuget_bazel_workspace` and the
  words "Bazel selected rules_csharp 0.13.0, and the block was built with
  rules_csharp 0.5.0 alone", which is the contract's row.
- Bazel 9.4.0 with the pinned rulesets: see the entry of this run.

## What it found on 2026-12-23

Nothing of harm. Bazel 9.3.2 unless said.

- The `go::`, `ruby::` and `composer::` flows pass at their pins (rules_ruby
  1.0.0-rc2 is the registry's newest).
- gazelle 0.55.0 with rules_go 0.66.0 (the suite pins 0.54.0 and 0.65.0;
  the archive of gazelle 2.0.0-beta.3 is the same files as 0.55.0's). Its
  `go_deps` selects versions with `go list -m` in a scratch workspace,
  takes `.mod` files with Bazel's downloader from the first `GOPROXY`
  entry and keys a `replace` by path and version. As they are, the four
  flows stop in their own unpatched build, before any `socket-patch`
  command: the hosted flow's proxy list has no public proxy (`404 Not
  Found` for a module gazelle is built from), and every flow's
  `GOSUMDB=sum.invalid.example` is refused (`invalid GOSUMDB: malformed
  verifier id`). With `go-hook.patch` and its two variables all four pass:
  the hosted build takes the patch host's module and a tampered one fails
  on `checksum mismatch`; the vendored and agent builds take the copy in
  the checkout, also after `bazel run //:gazelle`. The real checksum
  database was on and knows neither module of the test, so a lookup of
  either would have failed the build.
- The eight `maven::` flows pass on Bazel 9.4.0 at rules_jvm_external 7.2.

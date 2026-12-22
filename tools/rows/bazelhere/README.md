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

Not reachable from here: `go.dev` (the Go SDK of rules_go, so `go::`),
`cdn.azul.com` and `mirror.bazel.build` (a remote JDK), `releases.bazel.build`
and `bcr.bazel.build`. Not tried: `npm::`, `cargo::`, `ruby::`, `nuget::`,
`composer::`, Bazel 8.8.2 and 7.7.2 (the JDK lines name the canonical
repository of Bazel 8 and 9).

## What it found on 2026-12-22

- rules_jvm_external 7.3 (the suite pins 7.2) writes `maven_install.json`
  in format 4, which `main` does not read: #3009, and the comment there
  about agent mode and `vex`.
- rules_python 2.5.2 (the suite pins 2.5.0-rc4): hosted mode patches the
  build; the vendored download cache declines by its list of measured
  releases, with its reason; the suite's own helper keys Bazel's lock by
  the package name, and 2.5.2 keys its facts by `<name>@<index>`.

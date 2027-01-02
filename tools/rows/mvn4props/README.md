# mvn4props: Maven 4's properties files, which no reader opens

Rows for #3173 (entry 01-02 13Z). Maven 4 reads a project's user properties
from `<root>/.mvn/maven-user.properties` and `<root>/.mvn/maven.properties`
(and the same two under `~/.m2`); a `-D` line of `.mvn/maven.config` wins
over all of them; Maven 3 reads none. Real Maven 4.0.0-rc-7
(`scripts/install-maven.sh 4.0.0-rc-7 <dir>` in the repository).

What Maven reads, with no plugin and no network: a pom whose `<name>` is
`${foo.where}`, then `MAVEN_OPTS=-Duser.home=<dir> mvn -B -ntp -o validate`
and the `Building …` line. `mvn -X validate` prints `Using local repository
at …`.

## Hosted: Trusted Checksums and the prefix filter

Append `scratch_trusted_checksums.rs` and `scratch_repository_filter.rs` to
`crates/socket-patch-cli/tests/e2e_redirect_maven_build.rs` (never
committed), then from `crates/socket-patch-cli`:

```
cargo test -p socket-patch-cli --test e2e_redirect_maven_build --no-run
export SOCKET_PATCH_MAVEN_E2E_MVN=<maven 4>/bin/mvn
TCK_SHAPES=maven-config-explicit,user-properties-explicit,user-properties-default \
  <test binary> scratch_user_trusted_checksums_over_a_hosted_pin --ignored --nocapture
TCK_WRAPPER=4 TCK_SHAPES=user-properties-explicit <test binary> scratch_user_trusted… --ignored --nocapture
<test binary> scratch_user_repository_filter_over_a_hosted_pin --ignored --nocapture
```

The first file is `../tckuser/`'s with three shapes more and
`TCK_WRAPPER=4` (a Maven Wrapper that pins 4.0.0-rc-7). The second gives
the project a prefix file of its own for Central that lists every artifact
directory of the warmed local repository but `commons-lang3`, and builds
with `commons-lang3` deleted from the local repository.

On 585a105 (`rows-585a105.txt`), each cell before the scan / after it /
after `rollback`:

| The project's settings in | Lines the scan adds | Tampered `commons-lang3` jar |
|---|---|---|
| `.mvn/maven.config`, all six (control) | none; `redirect_maven_trusted_checksums_conflict` | rejected / rejected / rejected |
| `.mvn/maven-user.properties`, all six | all six | rejected / **accepted** / rejected |
| the same, two left at Maven's defaults | all six | rejected / **accepted** / rejected |
| the same, all six, wrapper pins Maven 4 | all six | rejected / **accepted** / rejected |

| The project's prefix filter in | Scan | A build that fetches `commons-lang3` |
|---|---|---|
| `.mvn/maven.config` (control) | `redirect_maven_repository_filter_conflict` | refused / refused / refused |
| `.mvn/maven-user.properties` | both lines added, `redirect_maven_repository_filter_enabled` | refused / **fetched** / refused |

With the fix (`rows-fix.txt`) no line is added in any row, each conflict
warning names the file, and every cell reads rejected or refused.

`zz_red.rs` is the unit test as it ran red on 585a105 (for
`patch/redirect/mod.rs`, after `maven_pom_trusted_checksums_conflict`).

## Agent: the local repository

`repolocal.sh <name> <props|config|props-alone>` (sources
`../mvnlayout/common.sh`: `ROWS`, `SP`; put Maven 4's `bin` first on `PATH`).
`maven.repo.local=${session.rootDirectory}/.m2repo`, on 585a105:

| Set in | Earlier copy in `~/.m2/repository` | `apply --offline` | `apply --check` | `vex` | The build's jar |
|---|---|---|---|---|---|
| `.mvn/maven.config` (control) | yes | exit 0, 1 applied | in sync | `not_affected` | PATCHED |
| `.mvn/maven-user.properties` | yes | exit 0, 1 applied | in sync | **`not_affected`** | **upstream**; the `~/.m2` copy PATCHED |
| `.mvn/maven-user.properties` | no | exit 1, "matched no installed package" | 1 not installed, skipped | exit 1, `package_not_found` | upstream |

`rollback` restores the `~/.m2` copy in the second row.

## Gotchas

- **The suite's `skip()` fails a required leg.** `maven_build_common::skip`
  asserts that `SOCKET_PATCH_MAVEN_E2E_REQUIRED` is unset, and CI sets it on
  Maven 3.6.3, 3.8.9, 3.9.3, 3.9.4, 3.9.16 and 4.0.0-rc-7. A test that applies
  to some releases only must print and return, not call `skip()`. The test
  stored with #3082's fix (12-24 20Z patch) calls it for Maven 4 and for
  Maven before 3.9.4; this run's patch corrects that first.
- **Maven 4 weighs the prefix filter for artifacts the local repository
  holds** ("present, but unavailable"), so a prefix file that leaves out the
  plugins fails the build before the scan as well. List what the build uses
  and leave out one dependency.
- A project's Trusted Checksums in a properties file leave hosted mode's
  filter lines alone, and the other way round: each feature is judged by
  its own switch.
- Run the real-Maven rows with the repository's `target/debug/socket-patch`
  swapped for another build to see a test red on it: the suite takes the
  binary from `CARGO_BIN_EXE_socket-patch`.

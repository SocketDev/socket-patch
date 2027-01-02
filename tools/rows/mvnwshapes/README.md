# mvnwshapes: what the real Maven Wrapper starts from each `distributionUrl`

Rows for #3166. Core reads `.mvn/wrapper/maven-wrapper.properties` two ways:
`gradle_cache::wrapper_distribution_version(.., "maven")` (as Java reads a
properties file; the selection model, the mirror settings, the vendored gate)
and `declared_maven::wrapper_maven_version` (line by line, first key, only
`apache-maven-<v>-bin.zip|.tar.gz`; `DeclaredMaven`, so every hosted decision
about the project's Maven). L1227 (12-23) compared the two on 24 spellings and
called the six they part on hand-made; the 01-02 01Z entry left "what `mvnw`
itself does" as not run. This directory runs it.

```
WRAPPER=3.4.1 ./shapes.sh <work> [port]     # 25 spellings x two wrapper kinds, `./mvnw -v` each
SHAPES_ONLY=1 ./shapes.sh <work>            # only write <work>/shapes/*.properties
```

`shapes.sh` downloads the real 3.9.11 and 4.0.0-rc-7 distributions from Maven
Central once, serves them on 127.0.0.1 under each name a spelling asks for,
generates the wrappers with `maven-wrapper-plugin:<WRAPPER>:wrapper -Dtype=…`
and runs each with an empty `MAVEN_USER_HOME`. For another wrapper release,
use another work directory with `dist` linked to the first one's.

`zz_wrapper_shapes_probe.rs` (for the end of `crawlers/maven_selection/tests.rs`;
`WRAPPER_SHAPES=<work>/shapes <core test binary> zz_probe_wrapper_shapes --nocapture`)
prints both readers for every file.

01-02 03Z, 585a105. Four wrappers: 3.4.1 (its `only-script` and `bin` kinds
are the same 1,395-line script and gave the same lines), 3.3.2 `only-script`,
3.3.2 `bin` (the jar), 3.1.1 `bin` (3.1.1 has no `only-script`).

| Shape | 3.4.1 | 3.3.2 script | 3.3.2 jar | 3.1.1 jar | Properties reader | Line reader |
|---|---|---|---|---|---|---|
| 01 default, 3.9.11 | 3.9.11 | 3.9.11 | 3.9.11 | 3.9.11 | 3.9.11 | 3.9.11 |
| 02 default, 4.0.0-rc-7 | 4.0.0-rc-7 | 4.0.0-rc-7 | 4.0.0-rc-7 | 4.0.0-rc-7 | 4.0.0 | 4.0.0-rc-7 |
| 03 `-bin.tar.gz` | refused: must end with .zip | refused | fails | fails | 4.0.0 | 4.0.0-rc-7 |
| 04 `http\://…\:port` | 4 | wget fails on the escaped URL | 4 | 4 | 4.0.0 | 4.0.0-rc-7 |
| 05 ` = ` | 4 | refused: cannot read | 4 | 4 | 4.0.0 | 4.0.0-rc-7 |
| 06 `: ` | refused | refused | 4 | 4 | 4.0.0 | 4.0.0-rc-7 |
| 07 CRLF | 4 | 4 | 4 | 4 | 4.0.0 | 4.0.0-rc-7 |
| 08 a continuation line | refused | refused | 4 | 4 | 4.0.0 | **none** |
| 09 the key twice, 3 then 4 | 4 | 4 | 4 | 4 | 4.0.0 | **3.9.11** |
| 10 the key twice, 4 then 3 | 3.9.11 | 3.9.11 | 3.9.11 | 3.9.11 | 3.9.11 | **4.0.0-rc-7** |
| 11 `maven-4.0.0-rc-7.zip` | 4 | refused: must match *-bin.zip | 4 | 4 | 4.0.0 | **none** |
| 12 `apache-maven-4.0.0-rc-7.zip` | 4 | refused | 4 | 4 | 4.0.0 | **none** |
| 13 `…-bin.zip?token=x` | refused | refused | 4 | 4 | 4.0.0 | **none** |
| 14 a trailing space | 4 | 4 | fails | fails | 4.0.0 | 4.0.0-rc-7 |
| 15 a BOM on the key's line | refused | refused | fails | fails | 4.0.0 | **none** |
| 16 a BOM on a comment line | 4 | 4 | 4 | 4 | 4.0.0 | 4.0.0-rc-7 |
| 17 a leading space | 4 | refused | 4 | 4 | 4.0.0 | 4.0.0-rc-7 |
| 18 a tab separator | refused | refused | 4 | 4 | 4.0.0 | 4.0.0-rc-7 |
| 19 a version-like directory | 4 | 4 | 4 | 4 | 4.0.0 | 4.0.0-rc-7 |
| 20 a commented-out line first | 4 | 4 | 4 | 4 | 4.0.0 | 4.0.0-rc-7 |
| 21 `maven-3.9.11.zip` | 3.9.11 | refused | 3.9.11 | 3.9.11 | 3.9.11 | **none** |
| 22 `apache-maven-3.9.11.zip` | 3.9.11 | refused | 3.9.11 | 3.9.11 | 3.9.11 | **none** |
| 23 `…3.9.11-bin.zip?token=x` | refused | refused | 3.9.11 | 3.9.11 | 3.9.11 | **none** |
| 24 `…-bin.zip#x` | refused | refused | 4 | 4 | 4.0.0 | **none** |
| 25 `…-bin.ZIP` | refused | refused | 4 | 4 | 4.0.0 | **none** |

Where a wrapper starts a Maven, the properties reader names it. The line
reader does not on 12 of the 25. Neither reader is asked anything by a file
no wrapper reads (03, 15), so those two rows are no harm either way.

## What the scan does with it (`e2e-wrapper-shape.diff`)

The diff is a scratch change to `tests/e2e_redirect_maven_build.rs`
(`git apply`, never committed): `SP_WRAPPER_SHAPE=no-bin|mirror-name|twice`
picks the wrapper line `maven_scan_hosted_fresh_checkout_install_and_manifestless_vex`
writes, and three `eprintln!` lines print the wrapper file, the scan's warning
codes and `.mvn/maven.config`.

```
cargo test -p socket-patch-cli --test e2e_redirect_maven_build --no-run
cd crates/socket-patch-cli
SOCKET_PATCH_MAVEN_E2E_REQUIRED=1 SOCKET_PATCH_MAVEN_E2E_VERSION=4.0.0-rc-7 \
  SOCKET_PATCH_MAVEN_E2E_MVN=<4.0.0-rc-7>/bin/mvn SP_WRAPPER_SHAPE=no-bin CARGO_MANIFEST_DIR=$PWD \
  <test binary> --include-ignored --nocapture --exact maven_scan_hosted_fresh_checkout_install_and_manifestless_vex
```

| Maven | Wrapper line | Scan | Warnings | `maven.config` names the directories through | The re-signed jar |
|---|---|---|---|---|---|
| 4.0.0-rc-7 | default | exit 0, applied 1 | `…_repository_filter_enabled` | `${session.rootDirectory}` | rejected (the test passes) |
| 4.0.0-rc-7 | no-bin | the same | the same | `${maven.multiModuleProjectDirectory}` | **accepted**: "must reject a re-signed jar against .mvn/checksums: exit Some(0)" |
| 4.0.0-rc-7 | mirror-name | the same | the same | the same | **accepted** |
| 4.0.0-rc-7 | twice (3.9.11, then 4.0.0-rc-7) | the same | the same | the same | **accepted** |
| 3.8.9 | default | exit 0, applied 1 | `…_filter_enabled`, `…_trusted_checksums_unenforced`, `…_repository_filter_unread` | `${maven.multiModuleProjectDirectory}` | not enforced, and said (the test passes) |
| 3.8.9 | no-bin | the same | `…_filter_enabled` only | the same | not enforced, **not said** (the test fails at "the unenforced-pin warning must match") |

Each row ran once (the three red Maven 4 rows twice). The renamed archive was
not run under the real wrapper with 3.8.9 itself.

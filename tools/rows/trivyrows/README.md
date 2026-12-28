# trivyrows: the documented `trivy fs --vex socket.vex.json` over a patched project

`docs/usage.md` tells a user to give the VEX document to Trivy. These rows
run that for real (entry 12-28 23Z): one project on a release with a live
advisory, locked and installed by the real tool; `trivy fs .` before; the
patch in one mode; `trivy fs .` again; `socket-patch vex --output
socket.vex.json`; `trivy fs --vex socket.vex.json --show-suppressed .`.
Rows for #2494 (the document names another PURL than Trivy reads) and for
#3123 (Trivy stops reporting the package at all).

## Trivy in the sandbox

No step was refused on 12-28. The binary comes out of the Docker Hub image,
and Trivy fetches its own database (`mirror.gcr.io/aquasec/trivy-db:2`,
150 MiB, 2 GB unpacked):

```
dockerd &                                   # stop it by pid afterwards
docker pull aquasec/trivy:latest            # 0.77.0 on 12-28
id=$(docker create aquasec/trivy:latest); docker cp $id:/usr/local/bin/trivy <dir>/trivy; docker rm $id
<dir>/trivy --cache-dir <cache> image --download-db-only > /dev/null    # never read its progress bar
export TRIVY=<dir>/trivy TRIVY_CACHE=<cache>
```

Every scan here is offline (`--skip-db-update --offline-scan
--skip-java-db-update --skip-version-check`). Without the last flag Trivy
asks `check.trivy.dev` for a newer release on every run, and the network
policy refuses that host. Grype's and osv-scanner's databases are out of
reach.

## The patch must claim a real advisory

Trivy matches a statement by the advisory's id or alias and by the package
PURL. The stand-ins used to claim a made-up advisory; each now takes the
record's `vulnerabilities` map from the environment: `HAPI_VULNS`
(`../hapi.py`), `PYAPI_VULNS` (`../pypi/pyapi.py`), `STAGE_VULNS`
(`../stage.py`, `../mvnlayout/stagejar.py`), `SVC_VULNS`
(`../wrapgem/svc.rb`). The scripts here set them. Give the CVE as an alias:
Trivy reports most findings under the CVE id.

## Scripts

- `tv.sh <label> <project> [vex-file]`: one scan, one line per finding
  (REPORTED or suppressed, the package as Trivy names it, its PURL, the
  advisory) and Trivy's exit with `--exit-code 1`.
- `lib.sh`: `after <label> <project>` runs Trivy, `vex --output
  socket.vex.json` in the project, prints the statements and runs Trivy
  with the document. `SPENV` adds environment for the CLI; `VEXARGS` adds
  arguments (`--product pkg:generic/app@1` where no product is detected: a
  Gemfile or a requirements file alone).
- `js.sh <new-work-dir> <cli> <npm|pnpm|yarn1|bun|berry> <agent|vendored|hosted>`:
  `minimist` 1.2.5 (CVE-2021-44906). `agent` stages a record with
  `../stage.py` and runs `apply --offline` (`get <uuid>` against this
  stand-in writes a hosted pin, so it is no agent row). pnpm 11 and 12: a
  `pnpm` shim on `PATH` (`../auditrows/README.md`).
- `py.sh <new-work-dir> <cli> <rq|uv|poetry> <vendored|hosted>`: `idna` 3.6
  (CVE-2024-3651 claimed; CVE-2026-45409 is the advisory the patch does not
  fix). `poetry` runs `uvx poetry` (2.4.3 on 12-28).
- `cargo.sh <new-work-dir> <cli>` with `REPO`: `smallvec` 1.6.0
  (CVE-2021-25900); agent, vendored through `../undofail/drive.sh`, and the
  control (the user's own path `[patch]`).
- `go.sh <new-work-dir> <cli> <repo>`: `golang.org/x/text` v0.3.6; agent,
  vendored, hosted, the control.
- `mvn.sh <new-work-dir> <cli> <repo>`: `org.yaml:snakeyaml` 1.33
  (CVE-2022-1471); agent and vendored (`MAVEN_REPO_LOCAL` hands the suites'
  stand-in the repository). The stand-in packs the installed jar, so the
  vendored jar holds no marker and `vex` warns `vendored_tree_out_of_sync`
  (#3108); the row is about the version in the pom.
- `composer.sh <new-work-dir> <cli> <repo>`: `firebase/php-jwt` v5.5.1
  (CVE-2021-46743); agent and vendored. The record's PURL carries the bare
  version, as the crawler's `normalize_version` says patch PURLs do.
- `gem.sh <new-work-dir> <cli> <repo> <vendored|hosted>`: `rack` 2.2.3
  (CVE-2022-30123 claimed, 38 more); run it with
  `VEXARGS='--product pkg:generic/app@1'`.
- `handvex.py <document> <out> <product purl> <advisory> [alias ...]`: a
  copy of a document this CLI wrote, moved to another package and advisory,
  for asking Trivy how it matches a spelling. Not a socket-patch run.
- Trivy's own package list: add `--list-all-pkgs --format json` and read
  `Results[].Packages[]` (`Name`, `Version`, `Identifier.PURL`).

## On 585a105, Trivy 0.77.0, the database of 2026-12-28

The document suppresses the claimed finding (and an unclaimed advisory
stays reported):

| Project | Modes |
|---|---|
| npm 10.9.9 | agent, hosted, vendored |
| pnpm 10.28.0 | hosted, vendored |
| pnpm 11.29.1, 12.31.0 | vendored |
| Yarn 1.22.22 | hosted, vendored |
| uv 0.11.32 | hosted, vendored |
| Poetry 2.4.3 | hosted, vendored |
| Bundler 4.0.18 | hosted, vendored |
| Cargo 1.100.1, Maven 3.9.11 | agent |

The document suppresses nothing, exit 1 (#2494):

| Project | Trivy reads | The document names |
|---|---|---|
| Maven, vendored | `pkg:maven/org.yaml/snakeyaml@1.33-socket.ffffffff` | `…@1.33` |
| Maven, hosted (the bench's project, package lists only) | `…/bech2-client@3.3.7-socket.07ea3d34` | `…@3.3.7` |
| Cargo, vendored | `pkg:cargo/smallvec@1.6.0%2Bsocket.<uuid>` | `pkg:cargo/smallvec@1.6.0` |
| Composer, agent and vendored | `pkg:composer/firebase/php-jwt@v5.5.1` | `…@5.5.1` |
| by hand: NuGet | `pkg:nuget/Newtonsoft.Json@12.0.3` | lower case: no match |
| by hand: PyPI | `pkg:pypi/oslo.messaging@5.0.0` | `oslo-messaging`: no match |

A hand-edited document that names `…@1.33-socket.ffffffff`, or
`pkg:cargo/smallvec@1.6.0+socket.<uuid>` (the `+` as it is or as `%2B`), or
a record spelled `…/php-jwt@v5.5.1`, is matched: exit 0, 1 suppressed.

Trivy stops reporting the package, exit 0 with nothing (#3123):

| Project | Modes | Trivy's package list |
|---|---|---|
| requirements file | hosted, vendored | `idna` not listed |
| pnpm 11.29.1, 12.31.0 | hosted | `minimist`, no version (`version: socket-<id>:1.2.5`) |
| Yarn 4.9.2 | hosted, vendored | not listed |
| Bun 1.4.5 | hosted, vendored | `minimist`, no version |
| Go 1.27.5 | agent, vendored, hosted | the module is gone; hosted lists `patch.socket.dev/gopatch/<uuid>` |

Controls with no socket-patch go quiet the same way: the user's own URL
line in a requirements file, a `file:` resolution on Yarn 4.9.2, a tarball
URL dependency on Bun, a directory `replace` in `go.mod`.

Seen and not followed: in an agent or vendored Go project Trivy also reads
the patched copy's own `go.mod` under `.socket/` and lists what it
requires (`golang.org/x/tools` at an old pseudo-version). Nothing was
reported for it here.

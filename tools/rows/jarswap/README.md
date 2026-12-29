# jarswap: the whole-jar swap of agent mode, run through the real CLI

Rows for #3132 and the 12-29 17Z entry. A Maven or Gradle record keyed by
members inside the jar is applied by swapping in the patch service's
build of the jar. Agent mode refuses that offline
(`jvm_agent_service_required`), so the offline row tools
(`../mvnlayout/stagejar.py`) never reach it. These rows need a stand-in
that is both the patch API and the patch service.

The stand-in is in `entries/refactor/20261229T171601Z.patch`
(`serve_patch` in CLI `tests/maven_sidecar_cli.rs`): wiremock, one
patch per call, the view keyed `package/<member>`.

- **The service's grant route depends on the credentials.** With a token
  and an org the CLI posts to `/v0/orgs/<org>/patches/package`; without
  them to `/patch/package`. The suites' `mount_download` mounts the
  second only, so a `scan` or `get` with `--api-token` gets a 404
  and the nested apply fails with `jvm_agent_service_required`
  ("package request failed with status 404"). Mount the grant on both.
- A plain `scan` that fails its nested apply for that reason prints no
  cause ("Applied 0 of 1 patch: 1 failed."); read the `--json` row.
- A Maven scan finds a release by its jar: a version directory with a pom
  alone scans as 0 packages.
- Read the installed jar by its bytes against the three builds (original,
  older patch, newer patch), and list `.socket/jvm-originals/`.

```
git apply entries/refactor/20261229T171601Z.patch
cargo test -p socket-patch-cli --test maven_sidecar_cli a_newer_patch
```

On 585a105: the jar-member test is red, the pom control and the
shared-copy guard are green. The Gradle row was a temporary test in
`tests/gradle_agent_cli.rs`: `apply` with the suite's service, the
record replaced with `f.manifest(...)`, then `apply`, the check and
`rollback --offline` against a service that serves the newer jar.

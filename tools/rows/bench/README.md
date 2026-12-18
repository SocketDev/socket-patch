# Rows on a bench fixture, against the bench's own patch API

`socket-patch-bench serve <pm>/hosted` builds a project for any of 21 tools
and serves a patch API for it. These scripts copy that project, change the
copy, and run the CLI on it with the environment `serve` prints (entry
12-18 05Z). Hosted mode works in full; the API serves no vendorable
artifact and no blob, so a vendored or agent run gets as far as its
refusals and then fails the download.

Set `ROWS_HOME` to a work directory that holds `sp-main` (the built CLI)
and, for each tool, the output of

    socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.05 \
        --work-dir $ROWS_HOME/fx/<pm> > $ROWS_HOME/fx/<pm>.serve.log &

- `sp.sh <pm> <project> <args...>`: the CLI on `<project>` with that
  environment (`BIN` names another binary, `EXTRA_ENV` adds variables).
- `stage_py.py <pm> <fixture> <dest>` (poetry, pip, pipenv, uv, pdm,
  pylock) and `stage_other.py <variant> <fixture> <dest> <purl>`
  (`cargo-git`, `cargo-reg`, `composer-vcs`, `bundler-src`, `bundler-git`,
  `nuget-src`, `maven-repo`, `gradle-repo`): a copy whose index, source or
  repository URL carries a made-up credential, where the tool's own files
  would hold one.
- `rows.sh <pm> <staged> <token> [purl]`: 42 commands, each from a fresh
  copy of the staged project, of the project a hosted scan pinned, or of
  the one a vendored scan left; the exit code and how many output lines
  (and files under `.socket/`) hold the token.
- `badreg.py <log>` and `mirror_rows.sh <pm>...`: every undo with each
  upstream-restore variable (`SOCKET_NPM_REGISTRY`, `SOCKET_PYPI_JSON_API`,
  `SOCKET_PACKAGIST_URL`, `SOCKET_RUBYGEMS_URL`, `SOCKET_CRATES_INDEX`,
  `SOCKET_GOPROXY`, `SOCKET_GOSUMDB_URL`, `SOCKET_NUGET_URL`,
  `SOCKET_MAVEN_REGISTRY`) on a stand-in registry behind a URL with
  userinfo: one that answers 401, one `{}`, one bytes that are not UTF-8,
  and a closed port.
- `policy_rows.py <pm>...`: seven ways of excluding the patched packages
  (`--min-severity`, its variable, and five `socket.yml` blocks), each as
  a wet hosted scan from the fresh project and from the pinned one: did
  the tree change, the exit code, and what the `policy` block reports.
  `policy_modes.py <pm>...`: the same exclusions through vendored and
  agent scans, the dry runs, and `get` (which must warn `policy_bypassed`).

A Composer entry on another git remote at another commit is pinned by
hosted mode: that is #2474's "not in this issue" (decision: #2475), not a
new finding.

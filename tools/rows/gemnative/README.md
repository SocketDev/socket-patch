# A gem's native extension: the source gem out of reach, no compiler, a build that dies (entry 12-28 13Z)

Real gems from rubygems.org under Ruby 3.3.6 and Bundler 4.0.18, each in a
Bundler project with `path vendor/bundle`, and an agent record that appends
one line to a C source (staged by `../stage.py`; the patch is a stand-in).
`lib.sh` holds the `step` printer the three scripts share.

- `native.sh <work> <cli> <row>`: `bcrypt` 3.1.20, a gem RubyGems built at
  install. Rows: `control`; `pruned-offline` and `pruned-online` (the gem
  home's `cache/` emptied first, as `rm -rf "${BUNDLE_PATH}"/ruby/*/cache`
  in a Dockerfile leaves it: offline the rebuild runs in place, online the
  archive is downloaded); `nocc`, `nocc-pruned`, `nomake` (a PATH without
  the compilers); `killed` and `killed-pruned` (a signal while a compiler
  runs: `KILLSIG` 9, TERM or INT, `KILLWHAT=all|cli`, `KILLAT` the process
  to wait for, then `THEN=apply|rollback|remove|bundle`, or
  `apply-now|rollback-now|remove-now` to run that command before anything
  else, while the dead CLI's build may still run).
- `precompiled.sh <work> <cli> <offline|online|fetched|nocc|all>`: a
  precompiled platform gem (`google-protobuf` 4.33.6 by default; `nokogiri`
  1.18.10 through the variables its header names). The refusal offline,
  then each half of its remedy.
- `mirror.sh <work> <cli> <port> <dir of .gem files>`: the same gem from a
  gem server of the project's own (a local compact index over the real
  archives), without and with `SOCKET_RUBYGEMS_URL`.

On 585a105:
- Every row but one is as the contract says. The precompiled gem is
  refused offline with nothing written, and each remedy works: the
  registry in reach (the row within 15 s; nokogiri, with its libxml2 and
  mini_portile2 from the registry, built in 69 s), the source gem put in
  `cache/`, the variable naming the project's server. Ruby loads the
  grafted binary, the check passes, `vex` attests, the undo is byte for
  byte, and nothing is added to the user's gem home.
- With no compiler the run exits 1, names `gcc`, and leaves the tree as it
  was. SIGTERM and SIGINT end the build with the CLI; the copy is then
  unloadable (the contract's parked build) until `apply`, `rollback`,
  `remove` or `bundle install`, each of which puts it right.
- **SIGKILL to the CLI alone** leaves its in-place build running. A
  `rollback` or `remove` at once exits 0 and the build then installs its
  patched binary over the restored copy (6 of 6); an `apply` at once fails
  on the other build's objects (3 of 3). Filed; the red test is the patch
  beside the entry.

Caveats: the shim PATH of the `nocc` rows takes this sandbox's `rm` guard
for `rm`, so make's `clean` step prints "rm: command not found" (ignored
by make; the failure quoted is `gcc`'s). A signal sent with `pgrep -g`
never lands: the build leads its own process group, so walk the CLI's
descendants. A shell's background job ignores SIGINT: the launcher resets
it. `mirror.log` holds NUL bytes after its truncation: read it with
`grep -a`.

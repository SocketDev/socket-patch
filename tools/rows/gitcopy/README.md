# A second copy of a patched package from a credentialed git remote, hosted

Rows for #2676's family on a project hosted mode patched (entry 12-18 05Z).
`../hapi.py` is the patch service (`HAPI_BERRY=<yarn.js>` for berry).

- `remote.sh <dir>`: a git remote of `left-pad` over loopback HTTP, with a
  fork tagged `v1.3.1` and its tarball.
- `mk.sh <tool> <dir> [spec]`: a workspace locked by the real tool (berry,
  npm, pnpm, yarn1, bun): the root on `left-pad@1.3.0`, a member on the fork.
  The fork's version differs on purpose: at the same version hosted mode
  declines the package on berry, and no takeover happens.
- `rows.sh <binary> <project>` (`PORT`, default 8473): a hosted scan, then
  18 commands, each from a fresh copy of the hosted project, with the exit
  code and the number of output lines that hold the token.

The berry rows are a test now:
`in_process_vendor::berry_takeover_refusal_shows_no_credential_of_a_lock_key`
(in the `.patch` beside the entry).

Added by the run that opened #2956 (entry 12-18 08Z):

- `mk.sh` reads `BERRY_JS`, not `YARN_JS`: berry takes any `YARN_*`
  variable for a setting and stops with a usage error.
- A password is whatever the spec holds: `mk.sh berry <dir>
  'git+http://ci-user:pa|<token>@127.0.0.1:18440/left-pad.git#v1.3.1'`.
  Yarn 4.12.0 locks `|`, `]`, `}`, `>`, a backtick and a space as written,
  and cannot install `/`, `?` or `#`.
- A `patch:` source (`%3A//`): a project on `left-pad@1.3.0` with
  `"resolutions": {"left-pad": "patch:left-pad@git+http%3A//ci-user%3A<token>@127.0.0.1%3A18440/left-pad.git%23v1.3.0#~/.yarn/patches/<file>"}`
  and that file from a `yarn patch` / `yarn patch-commit -s` of the fork.
  socket-patch skips the package unless `--allow-patch-conflicts` (#2957).
- The fork alone at the patched version (`#v1.3.0`) is the hosted warning
  row of #2957.


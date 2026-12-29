# The registry a hosted undo asks, against the one the tool installs from

Rows for #3135 (Bun) and #3136 (pnpm), run on 585a105 with Bun 1.4.2 to
1.4.5 and pnpm 10.28.0 (entry 12-29 23:40Z).

## Stand-ins (loopback, started by hand, stopped by process id)

    python3 sink.py sink.log 18801 18802 18803 18804 18805 &     # answers 404, logs the port asked
    python3 rewritemirror.py 18811 mirror.log &                   # the public registry, tarball URLs re-based on itself
    python3 offpathmirror.py 18813 offpath.log &                  # the same, tarballs under /download/ only
    python3 privreg.py 18831 priv.log &                           # /reg/: @acme-rows/pkg behind a token; /npmjs/: 404
    python3 privreg.py 18832 squat.log squat &                    # /npmjs/ holds another @acme-rows/pkg@1.0.0
    python3 ../hapi.py 18821 hapi.log is-number@7.0.0 &           # the patch API for undo.sh, pnpmmirror.sh
    NPM_CONFIG_USERCONFIG=<a file naming the scope on 18831 and its token> \
      python3 ../hapi.py 18841 hapi2.log @acme-rows/pkg@1.0.0 &   # the patch API for scope.sh, pnpmscope.sh

Every driver unsets the ambient registry and userconfig variables first.
`CLI=<binary>` names the build under test.

## What reads which file

`row.sh <bun> <label> <pkg> key=value...`: one `bun add` in an empty project
with a fresh cache; prints the sink port Bun asked. Keys write the project
`.npmrc` / `bunfig.toml`, `~/.npmrc`, `~/.bunfig.toml`, the two under
`$XDG_CONFIG_HOME`, a variable, or a file a variable can name.

| The user's config | Bun 1.4.2, 1.4.3 | Bun 1.4.4, 1.4.5 |
|---|---|---|
| `~/.npmrc`, the variable unset | `~/.npmrc` | `~/.npmrc` |
| `NPM_CONFIG_USERCONFIG` or `npm_config_userconfig` names a file | `~/.npmrc` | the named file |
| it names a file that is not there, or a directory | `~/.npmrc` | no user `.npmrc` |
| `$XDG_CONFIG_HOME/.npmrc` and the variable | the XDG file | the named file |
| a project `.npmrc`, a project or global bunfig beside it | those win | those win |

On 1.4.5: upper case over lower case; empty is unset; `~/x` under the home
directory; a relative path from where Bun runs. Every 1.4.x writes
lockfileVersion 2. The order between `.npmrc` and bunfig, the XDG rules and
the registry variables are as the code says (13 rows, 1.4.3 and 1.4.5).

Bun 1.4.4 also began to honor `install.globalDir` of the user bunfig for
`bun add -g` and `bun pm ls -g` (the project bunfig still not). The global
crawl asks `bun pm ls -g` first, so it follows; only its fallback with no
`bun` on PATH reads the old directory.

## The undo

- `undo.sh <label> home|var|both-differ`: a default-registry mirror; `bun
  install`, a hosted scan, `rollback`, a cold frozen install. `RESTORE_ENV`
  adds variables to the rollback alone (a dead proxy: only loopback answers).
- `scope.sh <label> home|var <18831|18832>`: a private scope with a token.
- `pnpmscope.sh`, `pnpmmirror.sh <label> project|home|var|env|pnpmrc|workspace
  [mirror-only]`: the pnpm twins. `MIRROR_PORT=18813 COLD=1` runs the
  off-path mirror and a cold frozen install after the rollback.

Results on 585a105 are in the two issues. With the stored fix, the Bun rows
whose two readings differ refuse and ask no registry; the controls restore
the lock byte for byte.

## Lessons

- A stand-in server that logs the port asked turns "which file did the tool
  read" into one line per row. Run two releases of the tool side by side.
- The sandbox exports `NPM_CONFIG_USERCONFIG`. The first rows read as "Bun
  1.4.4 ignores `~/.npmrc`" until the variable was unset. Print the ambient
  `npm_config_*`, `NPM_CONFIG_*` and `BUN_*` names before the first row.
- `a && b &` puts the whole list in the background, assignments included.
- A row's control must go through the same network as the row: the pnpm
  "asked the mirror" count read another port's log for the off-path rows.

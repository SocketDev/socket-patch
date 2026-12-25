# A tool planted in the scanned project, and the Pipenv installer override (entry 12-25 07Z)

Core `utils/process.rs` says every tool the CLI starts is looked up on
absolute `PATH` entries only, so a tool planted in the scanned project
never runs. `ROWS_HOME` holds `sp-main`; `PIPENV` is the real pipenv; the
patch service is `../pypi/pyapi.py 8473 <log> <six-1.16.0 wheel> six
1.16.0 six.py`.

- `planted.sh <label>`: a git checkout with a Pipenv project (six pinned),
  an installed `package.json`, a `Gemfile` with its lock and a `go.mod`.
  An executable that records its name and arguments is planted under 44
  tool names in the project root and in `./bin`. Fifteen commands (hosted,
  vendored and agent scans, a `-g` scan, `list`, `vex`, the undos,
  `vendor --check`, `apply`, `repair`) run under four `PATH` shapes: `.`
  first, an empty entry first, an empty entry last, a relative `bin`
  first. The control puts the same `bin` on `PATH` by its absolute name
  and prints what the CLI starts.
- `major.sh <label>`: in that project, `SOCKET_PIPENV_MAJOR` at fifteen
  values in hosted mode and six in vendored mode, with a recording
  `pipenv` on an absolute entry so that a probe is visible.

12-25 on 585a105, clean. No planted tool ran in the 60 commands of the
four shapes. The control ran one in 6 of its 15 commands: `gem env
gemdir` and `gem env gempath` (each also with `--norc`), `pipenv
--version`, `git -C . rev-parse --is-inside-work-tree`, and under `-g`
`bun pm ls -g`, `composer global config home`, `npm root -g`, `pnpm root
-g`, `python --version`, `python3 --version` and `yarn global dir`.

The override: a value that parses (`11`, ` 11 `, `v11.10.4`, `11.x`,
`2026.15.0`) pins the installer with no spawn. 7 to 2017 writes `path`
references in hosted mode and is refused in vendored mode
(`pypi_pipenv_installer_unsupported`, exit 1); 2018 and later writes
`file`. Anything else (`eleven`, an empty value, `-11`, the whole
`pipenv --version` line) is ignored and the probe runs, as the function's
comment says.

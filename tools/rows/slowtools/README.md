# slowtools: a tool that works and is slower than socket-patch's limit on it

socket-patch kills a probe of a tool at 10 s (core `utils/process.rs`, `PROBE_TIMEOUT`) and reads
it as "no information"; the `git` exchange of the vendor engine has 30 s (`vendor/npm_dir.rs`).
The 11-26 entry put tools on `PATH` that never return and saw every spawn end; these rows ask
what a command then reports, against the same run with tools that answer at once.

- `mkshims.sh <dir> <log> <seconds> [name...]`: one wrapper per tool found on `PATH` (default:
  49 names of package managers, interpreters, `git` and JVM tools; 33 are installed here) that logs its arguments, sleeps
  and runs the real tool. `0` seconds is the control and the log of what socket-patch starts.
- `slowrows.sh <cli> <work> <port> <shim-dir> <shim-log> <label>`: one real npm project
  (`<work>/seed`, `../hapi.py` on `<port>`) per mode, with the shims first on socket-patch's
  `PATH` and the real npm for `npm ci`. Per step: the exit code, the seconds, the tools started.

12-31 05Z on 585a105, npm 10.9.9:

    step                 tools socket-patch starts              12 s tools            git at 32 s
    hosted, every step   none                                   as the control        -
    vendored scan        git x10 (rev-parse, check-ignore)      120 s, same output    150 s, exit 0, one warning a package:
                                                                                       "could not check whether git would commit the
                                                                                       vendored artifact ... (`git rev-parse` did not
                                                                                       run to completion); make sure no ignore rule
                                                                                       covers .socket/ before committing it"
    agent scan           git x2                                 24 s, same output     -
    agent rollback       npm, pnpm, yarn, bun (the global       40 s, same output     -
                         directories), node x3 under them

A slow tool changes how long a command takes and nothing it reports here. The global-directory
probes that give up at 10 s are #2286's (a manager's global install read as absent). Read, not
run: `pipenv --version` (a timeout picks the lock reference shape of Pipenv 2018 and later),
`hatch --version` (a timeout refuses vendoring with "require Hatch >=1.2 on PATH"), the PDM
interpreter probe, `go version -m` (60 s), the gem extension probes (60 s).

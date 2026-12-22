# A project's hosted pin under a global run

`rows.sh <cli> <work-dir>`: an npm project (`has-flag@4.0.0`, `../hapi.py`)
and a pip project (`itsdangerous` 2.2.0 in `.venv`, `../pypi/pyapi.py`),
each installed by the real tool and pinned by `scan --mode hosted` with no
reinstall. Then `vex --product …` as a project run, with `--global`, and
with `--global-prefix` naming an empty directory; and the same over a copy
with the install removed.

On 585a105 the project run omits the package (`not_applied`, exit 1). Both
global runs exit 0 and write `not_affected (redirected)`: discovery reads
the project's lock under global scope, the crawl reads the global roots,
and the lockfile-basis gate takes "no copy found" for "nothing installed".
A comment on #2502 (`vex -g` names the project as the product). The
lock-only copies attest in all three runs.

`vex --cwd <other> --manifest-path <project>/.socket/manifest.json` is
clean: the crawl follows the project the manifest path names.

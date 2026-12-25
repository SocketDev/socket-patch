# The PyPI launcher under a stop signal (entry 12-25 09Z; #2345 is the npm one)

`row.sh <work-dir> <repository> <cli>` puts the launcher in front of the
binary and signals the launcher's pid during a scan that waits on an API
that never answers.

12-25 on 585a105, Linux: clean. On POSIX the launcher `execv`s the
binary, so the pid is the binary's: no child, exit 143, 130 and 129 for
TERM, INT and HUP, nothing left running; the bare binary exits 143 too.
The Windows branch (`subprocess.call`, SIGINT ignored while it waits)
was read, not run.

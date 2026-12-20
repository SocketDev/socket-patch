# Commands on a pseudo-terminal

- `ptyrun.py [--rows N] [--cols N] [--cwd DIR] [--pipe-out] [--pipe-err]
  [--step SPEC]... [--out FILE] -- <argv>`: run a command with a
  terminal on stdin, stdout and stderr (`--pipe-out` / `--pipe-err` send
  one elsewhere), in a scrubbed environment (no agent variable, so menus
  and the full-screen browser come up; `ROW_HOME` is its `HOME`,
  `ROW_ENV_<NAME>` sets `<NAME>`). Steps: `wait:<s>`, `until:<text>`,
  `keys:<python escapes>`, `sig:<NAME>`, `size:<rows>x<cols>`. It prints
  the exit status, the terminal's `ICANON`/`ECHO`/`ISIG` before and after,
  and whether the alternate screen and the cursor were left switched;
  `--out` keeps the raw bytes (count hostile ones there).
- `mkproxy.py`: a patch-service stand-in for a run without a token; one
  release named twice gets two free patches, which brings up the menus.

Entry 12-20 17Z (#3013): the menus of `get` and `show` panic on a
terminal of one or two rows, when they open and after a key once the
terminal is that short; `get` with stderr in a file reports a cancelled
selection. The full-screen `list` and `show` draw at every size tried
and hold none of a hostile record's bytes; `show`'s "The others:" lines
do (comment on #3011). A signal from another process leaves the terminal
changed (raw; the browser: alternate screen, hidden cursor).

The built fix and its red tests: `entries/refactor/20261220T173038Z.patch`.

12-20 19Z: a menu of 14 options (`mkproxy.py`'s stand-in with one release
named 14 times) at 24, 6, 4 and 3 rows: it pages (`[Page 1/2]`, the left
and right arrows), wraps, and the patch recorded is the one picked.

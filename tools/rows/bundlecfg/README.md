# A `.bundle/config` spelling, as Bundler reads it and as a scan does

`rows.py <cli> <work-dir> <api-port> <api-log> [variant ...]`: 35
spellings of the `BUNDLE_PATH` setting (quoted, bare, CRLF, a comment,
blanks before and after the value, no blank after the colon, a quoted
key, a duplicate, `~`, the global file, the environment over each file,
`BUNDLE_DEPLOYMENT`, `BUNDLE_PATH__SYSTEM`). Each is a fresh project with
one gem (`rainbow` 3.1.1), a fresh `HOME` and a fresh `GEM_HOME`. Real
Bundler installs, `bundle exec ruby` says where the gem loads from, and an
agent dry-run scan runs against `../mvnscope/emptyapi.py <port> <log>`.

The batch names a locked gem whether or not it is installed, so "the scan
asks about it" proves nothing. The oracle is the scan's note "N package
from project lockfiles is not yet installed (lockfile-only)".

Entry 12-27 09Z (#1935), Bundler 4.0.18, 585a105: the scan sees the gem
where Bundler loads it in 23 rows, every spelling Bundler writes among
them. It differs in eight hand-typed ones, where Bundler's loader keeps
what the scan trims: two blanks or a tab after the colon, a blank or a
tab after the value (Bundler installs into a directory whose name holds
them, and the quotes of a quoted value), no blank after the colon and a
`: ` inside the value (Bundler ignores the line). `~` in the project's
file resolves outside the project: the scan refuses it with a warning
that names the remedy, and follows it from the environment and the global
file. Three spellings stop Bundler itself (an indented key, a byte order
mark, `BUNDLE_PATH__SYSTEM` in the file).

Not in the script: `BUNDLE_PATH: ""`. Bundler installs into `/ruby/<abi>`
at the root of the filesystem for it (run once; the scan says the gem is
not installed).

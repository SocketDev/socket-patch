# homename: real installs under a home directory with a non-ASCII name, or behind a link

L1632 (12-30 21Z) put an npm project under non-ASCII directory names in hosted and vendored
mode and left "agent mode, other package managers, a non-ASCII name of the home directory"
not run. These rows run them (entry 12-31 01Z; L1638, L1642).

- `rows.sh <work-dir> <cli> <rows-dir>`: per home name, eight installs with the real tools,
  each tool left to find its home from `HOME`: a crate in `~/.cargo/registry/src`, a module in
  `~/go/pkg/mod`, `pip install --user` (`~/.local/lib/python3.x/site-packages`), a venv in
  `~/.virtualenvs/app` named by `VIRTUAL_ENV`, `gem install --user-install`
  (`~/.local/share/gem`), an npm and a Composer project, and a Maven local repository
  (`MAVEN_OPTS=-Duser.home=<home>` for Maven and for socket-patch: a JVM takes its home from
  the passwd entry, entry 11-27 13Z). Per install: an agent-mode `scan --json` against `api.py`
  (the purls its batch asks about), then over a record staged with `../stage.py`:
  `apply --offline`, `apply --check --offline`, `vex --output`, `list`, `rollback --offline`,
  with the installed file's hash after each. Maven: the scan only.
  `NAMES='plain|jörg|ユーザー|josé maría'` (the default), `ECOS`, `WHERE=aside` (the project on
  an ASCII path) or `under` (the project in `<home>/src`).
- `api.py <port> <log>`: a patch API that knows no patch and logs every purl of a batch.
  `../emptyapi.py` kept 400 bytes of a body until this run, which cut the list past about ten
  packages (the first pass here read "the package is not asked about" off that); it logs whole
  bodies now. This one writes one purl per line, which `rows.sh` counts.
- A home behind a symbolic link: make `<work-dir>/h/linked` a link to a directory elsewhere
  before the run, then `NAMES='plain|linked'`.

12-31 01Z on 585a105, Linux, root: every row of `jörg`, `ユーザー` and `josé maría` equals the
row of `plain`, in both placements, and so does `linked`. The Go row's installed file stays
as it was in every home (agent mode patches a copy and points the build at it).

Caveats:
- Maven refuses a non-ASCII `user.home` under the POSIX locale ("Malformed input or input
  contains unmappable characters"); its rows ran with `LC_ALL=C.UTF-8`. `MAVEN_OPTS` cannot
  carry a name with a space, so `josé maría` has no Maven row.
- Not run: hosted and vendored mode for the tools other than npm (L1632 ran npm), NuGet,
  Gradle's cache, pnpm's and Yarn's stores, Windows and macOS (NFD file names), a non-ASCII
  name of the package itself.

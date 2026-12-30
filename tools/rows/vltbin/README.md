# A vendored vlt directory whose bin file `vlt install` makes executable (#3143's rows; L1618)

vlt's install (`reify`) ends with `binChmodAll(diff.nodes.add)`: for every
added node with a `bin`, the target file gets `mode & 0o777 | 0o111` when it
lacks any of the three execute bits. A vendored vlt package is a `file:`
directory under `.socket/vendor/npm/<uuid>/`, so the file changed is a
committed one.

`probe.py <name>@<version> ...` prints, from the registry tarball, the mode
of each `bin` target and the six scripts vlt builds for.

`rows.sh <socket-patch binary> <work dir> <vlt.js> [<name>@<version>=<file>]`
makes the project (default `json5@2.2.1`, bin `lib/cli.js` at 0644), runs a
vendored scan against `../hapi.py`, commits, and prints `git status` after:
`vlt install`; `vlt ci` and `vlt install --frozen-lockfile` in a fresh
clone; a second scan, `repair` and a fresh clone once the mode change is
committed; a newer patch of the same release (`HAPI_SEED=1`) and the install
after it. Control: `he@1.2.0=he.js` (its bin is 0755 in the tarball).

    npm i --no-save --prefix <dir> vlt@1.10.1
    rows.sh <cli> <work> <dir>/node_modules/vlt/vlt.js
    PORT=18743 rows.sh <cli> <work2> <dir>/node_modules/vlt/vlt.js he@1.2.0=he.js
    VLT_JSON='{"config":{"registries":{"npm":"https://registry.npmjs.org/"}}}' rows.sh <cli> <work3> <vlt 1.2.0's vlt.js>

Run on 12-30 17Z with vlt 1.2.0, 1.5.0 and 1.10.1, Node 22, Linux, as root.
Piping the script into `head` can leave its `hapi.py` running: stop it by
its process id.

`gemprobe.py <name>@<version> ...` is the twin's probe (L1619): from each
`.gem` on rubygems.org, the mode of every executable in `data.tar.gz` and
whether the gem has extensions. RubyGems' `generate_bin` sets
`mode | 0o111` on a path gem's executables in place, and Bundler's path
installer calls it; 0 of 44 sampled gems ship one without the owner's bit.

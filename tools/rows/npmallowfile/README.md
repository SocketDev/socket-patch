# Vendored npm under `allow-file`

`rows.sh <cli> <work> <npm-cli.js> <label>` (`PORT`, `TOOLS=<tools/rows>`,
`ROWS="trans:root direct:none"` for some rows alone): the patched package
a direct dependency (`is-odd@3.0.1`) or a transitive one
(`is-number@6.0.0`), under `allow-file` unset, `all`, `root`, `none` in
the project `.npmrc` and `root` from the environment. Each row: the
vendored scan (is `vendor_npm_allow_file` among its warnings?), `npm ci`
of the scan's commit in a fresh clone (EALLOWFILE?), `vendor --check`.
It starts two `../hapi.py` (ports `PORT` and `PORT+1`) and stops them by
pid. Another npm: `npm i --prefix <dir> npm@<v>`, then
`<dir>/node_modules/npm/bin/npm-cli.js`.

12-31 17Z on 585a105: on npm 11.21.3 and 12.2.3 the warning appears in
exactly the rows where `npm ci` fails (10 of 10 each). `allow-file`
defaults to `all` on both. `root` refuses a transitive `file:` tarball
from 11.15.0 on: 11.14.0 and 11.14.1 install it, so there the warning and
`vendor --check` (exit 1) are a false alarm. npm 11.13.0 has no such
setting and installs every row.

# How npm reads `omit-lockfile-registry-resolved` (entry 12-30 01Z, L1582)

Core `patch/redirect/npmrc.rs` `npm_config_bool` decides whether a hosted
npm scan warns `redirect_npm_omit_lockfile_registry_resolved`. Its test
says "measured on npm 10.9.4 (`c.flat` after `validate()`)". These rows
ask the command line instead: does a real install write `resolved`?

- `lock.sh <npm> <label> <cache-dir>`: 52 spellings of the value in a
  project `.npmrc` (the unit test's 36, quoted ones, and `${V}` with six
  values), one `npm install --package-lock-only` of `is-number@7.0.0`
  each. Prints `omitted`, `resolved` or the error.
- `layers.sh <npm> <label> <cache-dir>`: `0`, `false`, `1`, `true` as
  the lower and upper case variable, the flag and `~/.npmrc`; then a
  plain `npm install` over a lock that has `resolved`.
- `scanrow.sh <cli> <npm> <api-port> <label> [<.npmrc line>]`: a real
  project, a hosted scan against `../hapi.py <port> <log>
  is-number@7.0.0`, the scan's warning codes, the pin after a plain `npm
  install`, and a cold `npm ci`.

Another npm: `npm i npm@<major>` in an empty directory, then its
`node_modules/.bin/npm`. Every driver unsets `NPM_CONFIG_USERCONFIG`,
which this sandbox exports.

On 585a105:

| The value | npm 8.19.4 | npm 9.9.4, 10.9.9, 11.21.3, 12.2.3 | `npm_config_bool` |
|---|---|---|---|
| empty, `true`, `1`, `yes`, `False`, `no`, `off` | true | true | true |
| `false`, `null`, `undefined`, as written or quoted | false | false | false |
| `0`, `-0`, `0.0`, `0x0`, `0b00`, `00`, `"0"` (14 spellings) | false | **true** | false |
| `${V}` with `V=false`, `V=null` or `V=0` | false | **true** | false |
| `${V}` with `V` empty | false | false | false |

The four layers agree with the project file on npm 10, 11 and 12 (the
others were not asked). So the port holds npm 8's reading. npm 9 and later hand the unvalidated string
to the lock writer, and any non-empty string but the three keywords is
true. With `=0` in the project `.npmrc` the scan prints no warning, a
plain `npm install` drops the pin's `resolved` and keeps the patched
integrity, and a cold `npm ci` fails `EINTEGRITY`: #1871's outcome.

Not filed: nobody is known to write a zero here, npm itself does the
opposite of what such a line asks, and the install fails closed. The
change, if a project shows up: in `npm_config_bool`'s last arm return
`!setting.value.is_empty()`, drop `js_numeric_zero`, flip the unit
test's zero and `${V}` rows, and correct the contract's sentence. npm 8
would then get the warning for a zero it reads as false.

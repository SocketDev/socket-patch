# A Composer mirror declared outside the project (#3137; entry 12-30 01Z)

`mirror_row.sh <work-dir> <cli> <global|home|project|packagist>
[rollback|remove|dryrun|withdrawn|workaround]`, with `ROWS` naming this
`tools/rows` directory (it starts `relochint/capi_zip.py` as the patch
service).

It installs `psr/log` 3.0.0 from Packagist once, zips the installed
package, and serves it from a `composer` repository on loopback
(`python3 -m http.server` over a `packages.json` and a `p2/` copy). The
project then resolves from that mirror alone (`"packagist.org": false`),
declared

- `global`: in `$COMPOSER_HOME/config.json`;
- `home`: in `~/.config/composer/config.json`, `COMPOSER_HOME` unset;
- `project`: in the project's `composer.json` (the control the undo
  refuses);
- `packagist`: nowhere (the control on Packagist).

Each row: `composer install`, a hosted scan, a fresh checkout of the
pinned lock, the undo, the lock entry and a diff against the lock
Composer wrote, then a fresh checkout of the lock after the undo with a
cold cache in a shell whose proxy variables name a closed port, and the
same for the lock Composer wrote. `withdrawn` restarts the stand-in with
the patch withdrawn and scans; `workaround` runs the rollback with
`SOCKET_PACKAGIST_URL` naming the mirror.

On 585a105 with Composer 2.8.12:

| The mirror is declared | `rollback` | The entry afterwards |
|---|---|---|
| `composer.json` | exit 1, `hosted_restore_refused` | the pin |
| nowhere | exit 0 | byte for byte |
| `$COMPOSER_HOME/config.json` or `~/.config/composer/config.json` | exit 0 | Packagist's GitHub archive, `shasum ""` |

`remove`, `rollback --dry-run` and the scan over a withdrawn patch
report the same success for the global file. The fresh checkout of that
lock fails behind the closed proxy (exit 1); the lock Composer wrote
installs from the mirror. `workaround` gives the lock back byte for byte.

With the fix stored beside the entry the global rows refuse and name
the file, the withdrawn row keeps the pin and warns
`redirect_withdrawn_restore_failed`, and `workaround` is refused too.

Composer's dist download from GitHub is refused in this sandbox, so the
seed install clones. A lock entry from the mirror has no
`notification-url`: Composer writes one only for a repository whose
`packages.json` has `notify-batch`.

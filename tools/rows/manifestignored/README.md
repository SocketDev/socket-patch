# A manifest that git ignores, by mode

`rows.sh <dir> <cli> <rule> [vendored|agent|hosted]`, against `../hapi.py`:
an npm project whose `.gitignore` holds `<rule>` (for example
`.socket/manifest.json`), the scan, what git would commit, then a fresh
clone of that commit: `npm ci`, `list`, `apply --check`, `apply`, `vex`,
the scan again, `rollback`.

12-28 05Z on 585a105, vendored mode: clean. A vendored scan writes no
manifest (the contract: "manifest-free"), and the clone lists, attests,
rescans and rolls back from the ledger's embedded record.

# replacedfail: the remedy of a patch update that fails after its rollback

An agent-mode `scan` or `get` that replaces a recorded patch rolls it
back first when the newer patch lists fewer files. If the manifest write
then fails, the error says the old patch is still recorded and names
`socket-patch apply` to put it back.

- `rows.sh <cli> <work dir> [port]`: real npm and `left-pad` 1.3.0;
  `../multiapi.py` offers patch A (two files), then patch B (one file).
  Rows: the control; the manifest unwritable (`chattr +i`) under `scan`,
  `get <uuid>` and `get <purl>`, each followed by `apply --offline` and
  `apply --check`; a patched file unwritable.

12-27 19Z, `main` 585a105: clean. Each unwritable-manifest row exits 1
with both files original and patch A recorded; `apply --offline` puts A
back and the check passes. With `test.js` unwritable the update is
refused before anything is restored ("stays recorded and applied").
The "some of its files were restored" branch was not reached.

A newer patch that lists every file of the recorded one rolls nothing
back: the nested apply overwrites and warns "did not match the patch's
expected original content" (entry 12-09 15Z).

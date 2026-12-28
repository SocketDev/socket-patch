# uv's link modes (entry 12-28 09Z)

`rows.sh <dir> <cli> <clone|copy|hardlink|symlink>`: two uv projects on
`six==1.16.0` installed with `UV_LINK_MODE=<mode>` from one cache of their
own, an agent record for `six.py` staged by `../stage.py`, then
`apply --offline` in the first, what each project's Python imports, the
cache's copy of the file, `apply --check`, `vex`, a new environment for the
second project from the same cache, `rollback`, and the reads again. No
patch service; no network after the first install.

The hosted and vendored rows are `../pycaches/two.sh <label> uv <mode>`
with `UV_LINK_MODE=symlink` exported.

On 585a105 with uv 0.11.32, on ext4 (all four modes): under `symlink`
each installed file is a link into `<cache>/archive-v0/…`; under
`hardlink`, and under `clone` here, a third name of the cache's file.
`apply` leaves a regular file of its own in the patched project; the other
project, a new environment and the cache keep the upstream bytes;
`rollback` restores them. Hosted and vendored under `symlink`: the scanned
project installs the patch, the other never does, `uv.lock` comes back
byte for byte.

# A project or a tool's packages in a lower image layer (entry 12-26 15Z, #3099)

Docker keeps image layers on overlayfs. With `redirect_dir` off (the kernel's default, and
what Docker 29.10 mounts) `rename(2)` of a directory that a lower layer holds fails with
EXDEV; a file renames, and so does a directory the current layer made. `mv` hides it (it
copies). Hard links between two lower files break when one is written (the other keeps the
old bytes and `st_nlink` 2). The kernel here has overlayfs (`/proc/filesystems`), root can
mount it, and `dockerd` runs on it (storage driver `overlayfs`).

- `seal.sh <state> <mnt>`: the first call mounts an empty stack on `<mnt>`; each later call
  makes what is on the mount a lower layer and puts a new upper layer over it, as the end
  of a Dockerfile `RUN` does. `<state>` must not be on the mount. `umount -l <mnt>` when done.
- `scratch_overlay.rs`: copy to `crates/socket-patch-cli/tests/` (never commit it), build
  with `cargo test -p socket-patch-cli --test scratch_overlay --no-run`, run the binary from
  `crates/socket-patch-cli` with `NO_PROXY=127.0.0.1,localhost`:
  `scratch_sweep --ignored --exact --nocapture` takes the ten `vendor_ecosystem_fixtures`
  through nine agent steps, twelve vendored ones and a tampered-copy sequence
  (`SCRATCH_MODE=agent|vendored|tampered`, `SCRATCH_ECO=<fixture>`, `SCRATCH_SHOW=1` for the
  outputs). `TMPDIR=<mnt> SCRATCH_SEAL="seal.sh <state> <mnt>"` seals once the fixture is
  built; `SCRATCH_SEAL_EACH=1` seals after every step too. Run it with a plain `TMPDIR` and
  `diff` the outputs.
- `ovlfold.py <work> <mnt> <bench> <cli> <pm>...`: `../casefold/cifold.py` with `SEAL` (a
  command, run after the copies are made) and `SEAL_EACH`: the bench's hosted project per
  tool on a plain directory and on the mount, eight steps, everything compared.
- `gemext_ovl.sh <work> <cli> <../stage.py> plain|image|same`: real Bundler, `bcrypt` 3.1.20
  built from source, an agent record for one of its C files; `image` seals between
  `bundle install` and `apply`, `same` does not. `CMDS` (`|`-separated) and `SEAL_EACH`.
- `gemhosted_ovl.sh <work> <cli> <url> plain|image|same`: `rack` 3.2.9 installed, then a
  hosted scan against the repository's gem stand-in (`ruby ../wrapgem/svc.rb
  <repo>/tests/nokogiri/patch_service.rb rack 3.2.9 <uuid> <dir> socket-patched` prints
  `<url>`; set `NO_PROXY`), the frozen install, what Bundler loads, `vex`, the undo.
  `REMEDY=1` follows the warning's two remedies first.
- `docker/ctx.sh <dir> <cli> <../stage.py>` builds the context for `docker/Dockerfile.layers`
  (the gems in one `RUN`, `apply` in a later one) and `docker/Dockerfile.onerun` (one `RUN`).

12-26 on 585a105: the sweep's 230 lines are the same on a plain directory, sealed once and
sealed after every step; 20 of 21 hosted tools are the same in every step. What differs is
every move of a whole directory that a lower layer holds (#3099): the rebuild of a gem's
native extension in agent mode (exit 1, in a real `docker build` too), the hosted gem
refresh (falls back to its warning; `rm -f … && bundle install` works, a rescan does not),
and `vendor` over a copy that no longer verifies (Cargo, Go, gem, Composer, Maven).

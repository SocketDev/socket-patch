# A Bundler mirror set at the user level, and the hosted gem undo (L1601; entry 12-30 07Z)

The line three entries carried: Bundler's `mirror.https://rubygems.org`
in the user's config, through `rollback`.

`rows.sh <work-dir> <cli> <repo> <tools/rows>` (a fresh work dir per run):

1. Real Bundler locks `rainbow` 3.1.1 with no mirror and with the mirror
   in the user's Bundler config (`revproxy.py`, a loopback pass-through
   to rubygems.org that logs each path), and compares the two locks.
2. The repository's hosted gem fixture (`redirect/gem/bundler/basic`,
   `input/` committed and `expected/` over it), `rollback`: with the
   registry in reach, behind a dead proxy, and behind it with
   `SOCKET_RUBYGEMS_URL` naming `../wrapgem/gemreg.py` over the fixture's
   own lock.

On 585a105, Bundler 4.0.18: the mirror is asked and the two locks are
byte for byte the same (`remote: https://rubygems.org/`). The undo with
the registry in reach exits 0 (the `CHECKSUMS` line is rubygems.org's
real one, where the fixture's is made up); behind the dead proxy it
exits 1 with `hosted_restore_refused`, naming the request and `git
checkout -- Gemfile Gemfile.lock`, and changes nothing; with the variable
it exits 0 and both files are byte for byte the input. That is what the
contract's `SOCKET_RUBYGEMS_URL` row and `docs/ecosystems.md` say.

# Bun's default trust, by where a package resolves from

`rule.sh <bun> <label> <work>`: one project per source of `vue-demi@0.14.10`
(a default-trusted name with a `postinstall`), no `trustedDependencies`:
the registry, a tarball URL, a `file:` tarball (two spellings), and a
tarball URL with the name declared. Prints whether `bun install` blocked
the script and whether `bun pm untrusted` lists the package. No
socket-patch in it: it asks Bun the rule the hosted and vendored rewrites
skip by (#371, core `vendor/bun_lock_text.rs`).

12-31 17Z on 585a105, Bun 1.4.5 and 1.5.0 (`npm i bun@1.5.0`): the
registry copy runs its script, the three others are blocked and listed,
the declared one runs. `../bunlist.py` on the 1.5.0 binary: 366 names,
none that the copy lacks; the copy keeps `@softvisio/core`, which 1.5.0
dropped (the copy is the union of the releases).

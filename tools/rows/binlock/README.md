# binlock: every byte of every binary Bun lock fixture, through every entry point of the codec

`vendor/bun_lockb.rs` reads and rewrites `bun.lockb` by absolute offsets taken from the file,
and its `read_config_version` runs inside a blocking task whose failure the caller answers
with "untagged" (`hosted/governing_root.rs`, line 1213; L1639). The bench has no binary-lock
fixture, so `../filefuzz/` never reached the codec, and the codec's own
`deterministic_malformed_byte_corpus_never_panics` flips one to four bytes 512 times over two
fixtures and calls five entry points.

`zz_corpus.rs` is a scratch test for the end of the codec's test module (it closes the
module: replace the file's last `}` with it). Over the 58 `*.lockb` files under
`crates/socket-patch-core/tests/fixtures/`: each byte xor 1, xor 0x80, zeroed, set to 0xff
and incremented; the lock cut at each offset; and at each 4-byte boundary nine 8-byte and
nine 4-byte edge values (0, 1, the length and its neighbours, the sign bit, the maxima).
Each result goes under `catch_unwind` through `read_config_version`, `parse_packages`,
`parse`, `packages`, `validate_mutation`, `normalized_flags`, `demote_legacy_format`, `workspace_paths`,
`workspace_paths_reaching`, `bytes`, and for the first five packages `snapshot`,
`rewritten_snapshot`, `matches_snapshot`, `find_snapshot_id`, `set_package`,
`set_registry_package`, `restore`, `restore_toward`, then `merge_packages`. A panic hook
keeps each site; the last lines are `ZZ DONE ...` and one `ZZ SITE` per site.

```
python3 - <<'PY'      # from the repository root
p='crates/socket-patch-core/src/vendor/bun_lockb.rs'; s=open(p).read().rstrip('\n')
open(p,'w').write(s[:-1]+open('zz_corpus.rs').read())
PY
cargo test -p socket-patch-core --lib --no-run        # copy the test binary, then git checkout the file
cd crates/socket-patch-core && <binary> vendor::bun_lockb::tests::zz_corpus --exact --nocapture --test-threads=1
```
`ZZ_ONLY=<substring of a fixture path>`, `ZZ_STEP=<n>` (every n-th offset). The 28 KB
fixture (`bun-lockb-bundled/transitive`) takes about ten minutes at `ZZ_STEP=3`; the others a
few seconds each. The summary prints only at the end: a killed run says nothing.

12-31 01Z on 585a105 (debug build, one core each):

```
bun-lockb/ (52 fixtures), every offset                        1,143,593 locks, 861,574 still parse   no panic   16 min
bun-lockb-bundled, -trusted, -user-tarball (6), every third     123,711 locks,  94,530 still parse   no panic   13 min
```

No abort and no hang either: both runs ended with `test result: ok`. Not run: a lock read
through the commands (a project with a `bun.lockb`, garbled, under `scan` in each mode), two
bytes changed at once, an insertion or a deletion (they move every offset after them, so the
header's sizes refuse them first), Bun's own answer to each lock.

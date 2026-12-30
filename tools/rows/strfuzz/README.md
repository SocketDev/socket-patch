# strfuzz: every function that takes only text, called with multibyte text

A panic on text a project supplies ends a command with exit 101 and no `--json` envelope.
`gen.py` appends a scratch test module to each production file of a crate. The module calls
every function of the file whose parameters are all text (`&str`, `&[u8]`, or two `&str`;
free functions and associated ones, private ones included) with a corpus, under
`catch_unwind`, and prints one `ZZPANIC` line per function and panic site. `corpus.py` builds
the corpus: the raw string literals of the repository's Rust sources (its inline lock
fixtures) and its fixture files, each as written and with one character replaced by a 2-, 3-
or 4-byte one, and hand strings with such a character at every offset up to 71.

```
python3 corpus.py <repo> corpus.json 1500
python3 gen.py crates/socket-patch-core/src          # or crates/socket-patch-cli/src
cp zzfuzz_support.rs crates/socket-patch-core/src/ && printf '\n#[cfg(test)]\nmod zzfuzz_support;\n' >> crates/socket-patch-core/src/lib.rs
cargo check -p socket-patch-core --lib --tests --message-format=short    # delete the lines it rejects
cargo test -p socket-patch-core --lib --no-run       # copy the test binary, then:
git checkout -- crates/ && rm crates/socket-patch-core/src/zzfuzz_support.rs
```

Run the copy as another user, in an empty directory, with no network: the functions are picked
by signature, and one that writes or deletes would do it with the corpus as its path.

```
mkdir run && chmod 777 run && cd run
(exec 3<../core-fuzz-bin 4<../corpus.json; unshare -n setpriv --reuid=65534 --regid=65534 --clear-groups \
  env -i HOME=. TMPDIR=. PATH=/usr/bin:/bin ZZCORPUS=/proc/self/fd/4 /proc/self/fd/3 zzfuzz --nocapture --test-threads=4 2> err)
grep ZZPANIC err          # file:line, function, panic site, message, the input
```

`ZZONLY=<function or file suffix>[,…]` runs a part. A `ZZBEGIN` line precedes each function,
so a hang or a stack overflow names it.

12-30 21Z, on 585a105: core, 1,366 functions, 37,168 strings: ten panic sites. One is real
(`from_scheme`, #3145). Nine are behind a guard of their callers: `single_quoted` (pnpm
workspace), `string` (Starlark), `parse_bounds` (Maven), `decode_integrity` (bun.lockb),
`indent_unit` (Composer), `names_dot_dir`, `lines_containing`, and two sites of `classify`
(Gemfile declarations: text and mask of one range). `formats/xml.rs` `attr` loops forever on
an empty attribute name; every caller passes a literal. Kill it or `--skip formats::xml`.
The CLI crate: 113 functions, no panic. A corpus of 20,000-deep nesting ended at the first
stack overflow, `inert_arg` of `formats/gem/gemfile.rs` (117 functions run); no Gemfile nests
so.

What it does not reach: a function with `self`, a path, a struct or a third parameter; a
signature on more than one line; a function whose body names a process, a file write or a
request (`SIDE` in `gen.py`). Two generated lines did not compile and were deleted (a result
that borrows for `'static`).

- `plus1.py <src>...`: `find` or `rfind` with a predicate whose index is then used `+ 1`.
  Seventeen hits on 585a105; `from_scheme` is the only one that steps past a character it
  did not test for ASCII.
- `casefold_idx.py` (run in the repository): an index taken in a case-folded copy. Six sites,
  each folds ASCII only, which keeps byte lengths.
- `note_rows.sh <cli> <work> <port>`: #3145's rows (`../hapi.py <port> <log> left-pad@1.3.0`
  first).
- `dir_rows.sh <cli> <work> <port>`: the same project under non-ASCII directory names, per
  mode. Hosted and vendored are as the ASCII control. The agent column says nothing: the
  stand-in serves no blob.

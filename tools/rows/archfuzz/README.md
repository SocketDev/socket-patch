# archfuzz: cut and garbled archives through every reader that takes archive bytes (entry 12-31 09Z)

`../filefuzz/` garbles text files and `../binlock/` the binary Bun lock. The 12-25 corpus
(`../depbump/zipcorpus`, 1,314 real archives) showed that no reader refuses a good archive. No row had given the
readers a bad one: a jar cut by a full disk, a tarball with a flipped byte.

`zz_archfuzz.rs` is a scratch test module (its header says how it is wired in):

```
cp zz_archfuzz.rs <repo>/crates/socket-patch-core/src/zz_archfuzz.rs
printf '#[cfg(test)]\nmod zz_archfuzz;\n' >> <repo>/crates/socket-patch-core/src/lib.rs
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p socket-patch-core --lib --no-run   # 3 min
# copy the test binary, then: git checkout crates/socket-patch-core/src/lib.rs; rm the module
cd <repo>/crates/socket-patch-core
(ulimit -v 8000000; ZZ_CRATES=~/.cargo/registry/cache/<index dir> NO_PROXY=127.0.0.1,localhost \
  <binary> zz_archfuzz::zz_archfuzz --exact --nocapture --test-threads=1)
```

`ulimit -v` turns a reader that allocates what a header claims into an abort that names its
seed (the last `ZZ SEED` line; `ZZ_TRACE=1` with `ZZ_ONLY=<seed>` names the mutant).

Seeds: an npm tarball with a pax long name, an sdist, a wheel, a nupkg, a multi-release jar, a
Go module zip and a gem, all built by the test; the twelve signed jars of
`tests/data/resigned-provider/`; the four smallest `.crate` files of `ZZ_CRATES`.

Mutants of a seed: a cut at every sampled offset; a bit flipped, the top bit flipped, a zero
and 0xff there; 2-, 4- and 8-byte edge values there (0, 1, the maxima, the sign bits, the
length and its neighbours); the seed doubled, with noise after and before, and empty.

Entry points, each under `catch_unwind`: `patch::package` (`read_archive_bytes_to_map`, its
strict twin, the sdist reader, `read_archive_member`, `_any_root`, `limit_exceeded`),
`patch::jar_members` (`Digests::of_bytes`; `Jar::of_bytes` with the member names, the
signature probe, the content digests, a member's bytes and its digest),
`patch::multi_release::check_bytes`, `formats::nuget::package::package_content_hash`,
`vendor::verify` (`read_zip_bytes_to_map`, `archive_limit_exceeded`),
`vendor::pypi_distribution::read_members` as a wheel and as an sdist, and
`vendor::registry_fetch` (`go_h1_of_zip`; for every fourth mutant `extract_zip`, `extract_tgz`,
its strict twin, `extract_gem_data` and its strict twin into a fresh directory).

Not reached: the readers that take a path (`read_archive_to_map`, the wheel reader of
`vendor/verify.rs`), the self-update download, and the commands above the readers.

12-31 09Z, on 585a105 (a debug build, root):

```
run                         seeds   mutants     calls        panics   calls over 1.5 s   aborts
first build                 23      1,495,694   24,305,025   0        0                  0
second build (controls in)  23      1,561,857   25,380,175   0        0                  0      6,639,116 calls returned without an error
ZZ_CONTROL=1                23      1,561,857   1,561,857    10,981   -                  -      the planted reader, named by file and line
```

The control lines show a jar taken by the jar, zip, wheel, nupkg-hash and Go-hash readers and
the zip extractor, the npm tarball by the five tarball readers, the sdist reader and both
tarball extractors, and the gem by both gem extractors.

Caveats:
- The crate seeds are the four smallest of the registry cache at the time: a build between two
  runs can add one (`tower-layer` in the first run, `cfg_aliases` in the second).
- "Returned without an error" includes the two limit probes and every reader that does not
  look at the byte that changed. It shows the readers get past the first header, no more.
- A mutant changes one place. A reader that needs two fields wrong together is not reached.


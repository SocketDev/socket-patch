# groupmerge: the hosted rewriter groups against their own serial chain

`group_equivalence_tests.rs` compares the parallel merge with a hand-written
serial oracle that predates five rewriters the groups now hold (Gradle, sbt,
the Mill and scala-cli guidance, the Bazel Maven lane, `warn_no_pypi_wiring`),
and its fixtures feed none of them. `group_scratch.rs`, appended to that file,
compares `merge_group_outputs` with `rewrite_groups_serial` over the production
groups for every golden case alone, with each of nine extra file sets, and
with all of them. `snippet_scratch.rs` replaces the last `}` of
`scala_guidance.rs` and prints both snippets for a suffixed and an unsuffixed
grant.

```
cargo test -p socket-patch-core --lib --no-run
<test binary> scratch_ --nocapture --test-threads=1
git checkout -- crates/socket-patch-core/src/patch/redirect
```

12-30, `main` 585a105: 2,110 inputs, 6,330 comparisons, all equal, no fallback.
The Bazel Maven lane wrote nothing for the hand-made `MODULE.bazel`.

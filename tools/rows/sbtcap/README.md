# `vex` over a hosted sbt pin whose build is past a walk cap (#3169)

Rows of entry 01-02 07Z. No sbt and no JVM: the project, the records and
the stand-in patch service are the CLI's hermetic `e2e_sbt_hosted` suite's.

`zz_probe_vex_over_a_walk_cap.rs` is one test. Append it to
`crates/socket-patch-cli/tests/e2e_sbt_hosted.rs`, then:

```
cargo test -p socket-patch-cli --test e2e_sbt_hosted zz_probe -- --nocapture --test-threads=1
```

`ZZ_HOW=<a row's name>` runs one way of tripping the walk. Each row is the
suite's committed project (gson 2.8.9 pinned, the patched copy under
`.socket/sbt-hosted`), a build edit or none, and one thing that stops
`crawlers::sbt_evidence::scan`: 513 subprojects with a `build.sbt`, 513
records (`m<i>/target/scala-2.12/update/update_cache_2.12/output`), one
record of 9 MiB, 200,001 files under `docs/`. It prints what `scan`
returns, whether `vex.json` holds `not_affected`, the envelope's status and
the two sbt warnings. The 200,001-file row takes about ten seconds.

01-02 on 585a105: every tripped row, with `dependencyOverrides := Seq()`,
`Global / onLoad := identity` or no edit, is `not_affected`, status
`success`, and the warning "no sbt resolution evidence under target/ …;
run `sbt update`". The control with an edit is no statement and
`vex_sbt_pin_bypassed`.

Records a project leaves, counted in the repository's fixtures
(`crates/socket-patch-core/tests/fixtures/sbt/evidence/`): one with
Coursier (sbt 1.3 and later), seven with Ivy (0.13.18, 1.2.8, and 1.9.9
with `useCoursier := false`): six configuration reports and one update
record. `inputs` files are dated and not counted.

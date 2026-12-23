# Two readers of the Maven release a wrapper pins

`formats/maven/declared_maven.rs` (`wrapper_maven_version`, for the
root-directory property and the "too old" gate of hosted Maven) and
`crawlers/gradle_cache.rs` (`wrapper_distribution_version(…, "maven")`,
for how `.mvn/maven.config` is split) each read `distributionUrl` from
`.mvn/wrapper/maven-wrapper.properties` their own way. Each doc comment
calls its function the one reader.

- `mk.py <repository> <new-dir>`: copies both functions verbatim into a
  scratch cargo project and runs them over 24 spellings of the line.
  `cargo run -q` there prints both answers and `DIFFER` where they part.

12-23 21Z on 585a105 (L1227): they agree on the 18 spellings a wrapper
writes (the default line, `https\://`, `.tar.gz`, Maven 4 rc, beta and
snapshot, a two-part version, `:` and whitespace separators, comments,
CRLF, a BOM ahead of a comment, mvnd). They part on six hand-made ones:
the key twice (the first against Java's last), a continuation line, an
archive not named `apache-maven-<v>-bin`, a query string, a BOM on the
key's own line. No wrapper writes those, so nothing was filed.

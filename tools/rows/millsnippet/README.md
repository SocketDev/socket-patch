# millsnippet: the Mill snippet of hosted mode, pasted into real Mill

`redirect_mill_manual_snippet` prints two lines per Mill line (1.x; 0.11 / 0.12).
These rows paste them into a one-module Mill build and ask Mill which
`commons-lang3` the module resolves. No socket-patch binary is needed: the
snippet is a format string (`patch/redirect/scala_guidance.rs`), and
`../groupmerge/snippet_scratch.rs` prints it from `main` to compare.

```
python3 serve.py 8791 <repo dir> <request log> &        # the stand-in Maven repository
./rows.sh <mill launcher> <work dir> 8791 <rows...>
./samecold.sh <mill launcher> <work dir> 8791            # an unsuffixed grant, nothing cached
./jvmopts.sh <mill launcher> <work dir> <patched jar>    # the design doc's .mill-jvm-opts recipe
```

- The repository holds `suffixed/maven2/org/apache/commons/commons-lang3/3.11-socket.abcdef12/`
  and `same/maven2/.../3.11/` (and `commons-collections4/4.4/` for `samecold.sh`):
  the upstream jar with one more entry, a pom with no parent, `.sha1` beside each.
- Launchers: `mill-dist-<v>.jar` (0.11) or `mill-dist-<v>.exe` (0.12, 1.x) from
  Maven Central, saved as `mill-<v>`. Mill 1.1 and later download a JDK unless
  the build says `//| mill-jvm-version: system`: pass `HEADER=$'//| mill-jvm-version: system\n'`.
- Maven Central answered 429 to one request in three on 12-30. The scripts set
  `COURSIER_REPOSITORIES` to Central's Google-hosted mirror, so "from" names it.
- Rows: `base-t`/`base-d` (no snippet; `-t` depends on commons-text 1.9, `-d`
  on commons-lang3 3.11 itself), `snip-*` (the snippet; on 0.x merged into the
  module's own `ivyDeps`), `literal-t` (the 0.x lines pasted as printed),
  `same-t` (an unsuffixed grant), `both-d` (both versions, no force),
  `edit-d` (the module's own version edited), `force-t`/`force-d` (1.x:
  `.forceVersion()` in `mvnDeps`), `dm-t`/`dm-d` (0.12: `depManagement`).
- A row directory is never reused: Mill keeps a task's result in `out/`, and a
  changed environment variable or JVM option does not invalidate it. The first
  `jvmopts.sh` rows read "unpatched" for that reason alone.
- Coursier takes a module any repository has in its cache before asking an
  earlier repository over the network. A same-version row means nothing unless
  no cache holds the artifact (`samecold.sh`; move the cache entry aside
  between launchers).

Results on 12-30 (`main` 585a105): the issue filed that day.

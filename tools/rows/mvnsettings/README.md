# mvnsettings: a `settings.xml` as Maven reads it and as the mirror gate does

The hosted mirror gate reads `<mirror>`s with the span scanner of
`formats/xml.rs` (`parse_mirrors` in
`crawlers/maven_crawler/settings_mirrors.rs`) and takes any failure for
"no mirror". Encodings are #2375. This is the XML itself.

- `python3 mk.py <dir>` writes 42 settings files.
- Maven's side, its own settings builder, no build and no network:
  `env -u JAVA_TOOL_OPTIONS -u _JAVA_OPTIONS PROBE_MIRROR_OF='*' java
  -Duser.home=/home/probe -cp "<maven home>/lib/*" Probe.java <dir>`
  prints `id|mirrorOf|mirrorOfLayouts` per file, `FAILS` where Maven
  does not start, `warn:` where it reads the file leniently.
- The gate's side: `zz_probe.rs` appended to `settings_mirrors.rs`
  (never committed).

01-02 09Z on 585a105, Maven 3.9.11 (entry 01-02 09Z, L1774):

| shape | Maven | `parse_mirrors` |
|---|---|---|
| 29 shapes: a namespace, CDATA or a character reference or a comment in the value, an attribute (one holding `>`), a BOM and CRLF, no declaration, a DOCTYPE, a commented-out block, unknown children, `${user.home}`, `${env.X}`, an undefined property, layouts, a tab in an open tag, no `<id>`, a prefixed root, `<Mirrors>`, a `<mirror>` outside `<mirrors>` | the mirror, or none | the same |
| 5: a blank or a newline before the `>` of an end tag (`</mirror >`, `</mirrorOf >`, `</mirrors >`, `</mirror` and a newline, every tag wrapped) | `corp`, `*` | **none** |
| 1: a processing instruction above the root that holds the text `<settings>` | `corp`, `*` | **none** |
| 1: `<mirrors>` inside a server's `<configuration>` | none | a mirror `x` of `*` (errs toward withholding) |
| 3: two `<mirrors>` blocks, two `<mirrorOf>`, an unterminated comment after the root | does not start | reads a mirror |
| 3: no `<mirrorOf>`, an empty one, a CDATA plugin group | does not start | none |

Maven's effective `mirrorOfLayouts` is `default,legacy` where the file
names none; the gate keeps none, which matches any layout.

The end-tag blank is the one row where a catch-all mirror is not seen.
No settings file a tool writes has it, and the entries of 12-04 and
12-05 name the same difference for poms. Not filed.

Not run: a real build behind each file; Maven 4 (its settings reader is
another parser); `-D` properties from `.mvn/maven.config` or
`.mvn/jvm.config` in a `<mirrorOf>` (the gate looks in `MAVEN_ARGS` and
`MAVEN_OPTS`).

# filefuzz: one file garbled at a time, then the commands

`../strfuzz/` calls every function that takes only text. These scripts reach the rest: they
garble a file on disk and run the CLI, so a reader that takes a path, a struct or `self` is
called the way a command calls it. A run is recorded when a command ends on a signal or with
a status other than 0, 1 or 2, prints a panic, runs past its time limit, or prints something
that is not one JSON document under `--json`. Entry 12-30 23Z; #3146, and #3145's comment.

Mutations, per file: 34 whole-file forms (empty, a BOM, UTF-16, CRLF, doubled, a conflict
marker, a multibyte character before or after every url, version, quote or hash, ...), then
at sampled offsets a character replaced by a 2-, 3- or 4-byte one, one inserted, a cut, a
deleted byte, an invalid byte and a NUL, then for a JSON file values of another type, a key
gone and a key respelled.

- `crawlfuzz.py <cli> <project> <ecosystem> <out.jsonl> <file>...`: an agent-mode scan
  against a patch API (a thread of the script) that knows no patch and records the purls
  each batch asks about. The files are the installed packages' own metadata and the
  project's files; ask the scan which it opens with `strace -f -e trace=openat`. It also
  records a run that stops asking about more than one package of the control. `FZ_ENV`
  carries the tool's home (`CARGO_HOME=...;GOMODCACHE=...`, `HOME=` for Maven).
- `hostfuzz.py <fx dir> <pm> <out.jsonl> [<file>...]`: the bench's hosted fixture of one
  tool (`socket-patch-bench serve <pm>/hosted --bin <cli> --scale 0.02 --work-dir
  <fx dir>/<pm> > <fx dir>/<pm>.serve.log &`, left running). Per mutation: a fresh copy of
  the project, the file garbled, then `FZ_CMDS` in order (default `scan,vex,rollback`; also
  `list`, `dry`, `vendored`, `check`, `repair`). `FZ_BASE=pinned` starts from the project
  after one hosted scan and garbles the files that scan wrote. `FZ_KINDS=trunc` cuts the
  file at every change of character class instead. `FZ_BIN=<cli>` runs another binary.
  Four fixtures at once: `printf '%s\n' npm pnpm ... | xargs -P 4 -I{} sh -c '...'`.
- `notes.py <fx dir> <cli> [<cli with the fix>]`: #3145 by a real note. Per fixture: one
  hosted scan, then a comment `<lead><a pin's url>` in each file that takes one, and the
  scan again; leads `patch: ` and `パッチ：`.
- `gradle_rows.sh <fx dir> <cli> <work dir>`: #3146's rows (`BASE=pinned` for a project a
  hosted scan pinned first).
- `gradle_race.py <fx dir> <cli> <work dir>`: writes the init script N ms after a scan
  starts, on its own copy of the fixture's home. Between 13 and 17 ms the scan's second
  read of the scripts panics in a blocking task and the scan exits 0.

12-30 23Z, on 585a105 (debug build):

```
agent crawl, 7 ecosystems (npm, PyPI, gem, Composer, Go, Cargo, Maven), 28 files   11,552 runs    no panic
fresh hosted projects, 21 fixtures, every project file                              9,573 projects no panic
pinned hosted projects, the files the scan wrote                                    9,344          44 at #3145's line, 1 at #3146's
the same on a binary with #3145's fix                                               9,344          the 1 of #3146
cuts, pinned (16,147) and fresh (17,514)                                           33,661          #3146's again (4 cuts of settings.gradle)
```

A garbled root manifest or lock (`package.json`, `composer.lock`, `Cargo.lock`) makes an
agent scan ask about nothing, exit 0, with `user_patch_conflict` naming the file: handled.
A garbled pom of a dependency drops that dependency's own dependencies from a Maven scan
without a warning; Maven builds without them too ("The POM for ... is invalid, transitive
dependencies (if any) will not be available").

Caveats:
- **A fixture's home is shared.** `gradle_rows.sh` puts its init script into the fixture's
  `work/home`; run beside `hostfuzz.py` on the gradle fixture it gave eight false rows
  (`gradle.lockfile` cuts that "panicked": the message says `len is 3`, the init script's
  three tokens). Run hand rows when no pass is running, or on a copy of the home as
  `gradle_race.py` does.
- The bench's API serves no blob and no vendorable artifact: agent and vendored runs end at
  the download. `vex` and `rollback` after a scan that pinned nothing read little.
- One project per tool, at scale 0.02. A reader of a shape the fixture does not have (a
  workspace, a second lock, Kotlin scripts, `buildSrc`) is not reached.

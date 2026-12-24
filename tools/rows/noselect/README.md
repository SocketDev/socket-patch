# A hosted scan with no patch to take, by output mode

The hosted rewrite still has two writes to make when a scan selects no
patch: it respells the `.mvn/maven.config` line that releases up to 5.1.0
wrote, and it takes out what is left of a pnpm registry route. These rows
ask which exits reach it (#2328, #3075), and what the route's cleanup says
of a lock it cannot parse (#2327). Entry 12-24 09Z, on 585a105.

Stand-ins for the patch API: `../emptyapi.py <port> <log>` (no patch) and
`paidapi.py <port> <log>` (one paid-plan patch for every purl asked, to an
organization without paid access). `ROWS_API=<url>` names one to the
Python rows; `repair` never needs it.

- `rows.py <cli> <work-dir> [row ...]`: the fixture of
  `in_process_pnpm_registry_cleanup.rs` (`departed_project`) with one
  thing changed about a lock: `control`, `mixed` (one CRLF), `paragraphs`
  (a `deprecated: |` text of two paragraphs), `no-snapshots`, `not-utf8`,
  and `member-control`, `member-mixed`, `member-not-utf8` for a workspace
  with one lock per member. `repair --offline` (dry, human, `--json`),
  `scan --prune` and `scan --mode hosted`: the exit code, the entries
  removed, the warnings and the files changed.
- `one.py <row> scan --mode hosted [--prune]`: one row of `rows.py` under
  `--json`, plain, `--silent`, `--dry-run` and both, each from a fresh
  copy: which files changed.
- `mvnheal.py <cli> <work-dir> <api-url> [trusted|filter]`: the project of
  `scan_hosted_with_nothing_to_redirect_heals_the_maven_config`, scanned in
  each output mode: was the line respelled.
- `mvnstart.sh <cli> <work-dir> <api-url> <maven-home>...`: the same
  project, and `mvn -B -o -q -f proj/pom.xml validate` from outside it
  before a scan, after a person's scan and after a `--json` scan. Maven
  3.9.6 is `repo.maven.apache.org/maven2/org/apache/maven/apache-maven/
  3.9.6/apache-maven-3.9.6-bin.tar.gz`.
- `mvnempty.sh <cli> <work-dir> <api-url>`: the same config with a crawled
  package and with nothing the crawl finds, through `scan` in four forms,
  `repair`, `rollback` and `list`.
- `mvnoffer.sh <cli> <project> <work-dir> <hapi-port>`: the control. A
  project `npm install left-pad@1.3.0` locked, the stale config added,
  `../hapi.py <port> <log> left-pad@1.3.0` offering a patch.

On 585a105: the four locks the edits refuse remove nothing and warn of
nothing in every command; the two that are not UTF-8 warn
`registry_cleanup_skipped`. A person's hosted scan (and `--silent`) leaves
the route's entries and the Maven line on the "no patch" and "paid only"
exits, where `--json` writes both; Maven 3.9.6 then exits 1 with `-f`
("Illegal use of undefined property: session.rootDirectory"), 3.9.11
exits 0. With nothing crawled no mode respells the line. With a patch on
offer a person's scan respells it. `repair` and `rollback` exit 1 there
("No patches in this project").

# The files a hosted scan wrote, after a formatter

`fmtrows.sh <tool> <label> <files...> -- <command; {} is each file>` runs
on a finished `../update/wdb.sh <tool>` directory (`../update/up.sh
$W/<tool>` restarts its servers; a parallel `wdb.sh` run leaves none).
The scanned project's files go through the command, then a rescan, a
newer patch, the pin withdrawn and replaced, and `rollback` start from
that state. Each end state is compared with the reference tree through
the same command, so `same` means the CLI left what a first scan plus the
formatter would. Calibrate with `-- true`: the control's own differences
(Maven's older `prefixes-…txt`, NuGet's set-aside mapping of #2933, an
undo with no registry stand-in) show up there first.

- XML: `xmllint --format {} -o {}`, with `XMLLINT_INDENT` of four spaces
  or a tab (the bench's files are already in xmllint's two-space style).
- `fold_uv.py <pyproject.toml> fold|indent|subtable`: hand-made stand-ins
  for pyproject-fmt and taplo over uv's `[tool.uv]` lines.
  `respell_cargo.py <Cargo.toml> reorder|features|spaces|subtable`: the
  rewritten dependency line in other spellings.
- `uvrows.sh <work-dir> <cli> [hosted|vendored]`: real uv, a patched idna
  3.6 as a direct and as a transitive dependency, each respelling through
  uv's check, a locked sync from a fresh checkout, a rescan, both undos,
  `vendor --check`, and a newer patch (`../pypi/pyapi.py` restarted with
  `PYAPI_UUID` and `PYAPI_MARKER`). `NOTES=1` prints the warnings.

The bench cannot run uv's update or undo (digest-only patches are skipped
as `python_metadata_unavailable`), nor an undo for Cargo, NuGet or uv
without the registry stand-in of `../bench/README.md`.

12-19 05Z: Maven, NuGet, Cargo and uv are clean. What stays after a
re-indented pom is whitespace: the repository block comes back at two
spaces, and the undo leaves an empty `<repositories>` element.

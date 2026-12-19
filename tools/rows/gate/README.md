# A tool's release-age gate against a pin

A package manager can refuse a release younger than a cutoff. These rows
set the gate where the project keeps it and ask whether a hosted pin and a
vendored override still install (entry 12-19 01Z). Give each gate a row
where it refuses every registry release: without a lock the tool must fail
(the gate has teeth), and with the patched lock it must install.

- `pre.sh`: sourced as `PRE` of `../berry/extrow.sh` (`PRE=". gate/pre.sh"`).
  Between the scan and the undo: a cold immutable install, a plain
  install, what `require` loads, `vendor --check`, `vex`, a second scan.
  Yarn 4.10 and later: `npmMinimalAgeGate: 7d` in `.yarnrc.yml` (4.19
  reports 1440 minutes when the project sets none).
- `row.sh <label> <port> <vendored|hosted> <pkg>...`: the same steps for a
  Bun (`bun*`), Yarn 1 (`yarn1*`) or npm (`npm*`) project under
  `$ROWS_HOME/proj/<label>/{proj,orig}` against `../hapi.py`. Bun 1.3 and
  later: `[install]` `minimumReleaseAge = <seconds>` in `bunfig.toml`.
- `pyrows.sh <work-dir> <cli>`: pip's `--uploaded-prior-to` (26.0 and
  later, as `PIP_UPLOADED_PRIOR_TO`) and uv's `--exclude-newer`
  (`UV_EXCLUDE_NEWER`) over a plain and a hashed `requirements.txt` pin of
  idna 3.6, against `../pypi/pyapi.py`, with a cutoff after the release and
  one before it.

12-19 01Z, `main` 585a105: Yarn 4.19.0 (7 days, 100 years), Bun 1.4.4
(7 days, 100 years), pip 26.2.2 and uv 0.11.32 (2024, 1990) all install
the patched file in both modes. A hosted pin and a vendored override are a
URL or a path, which no gate dates. pnpm's gates: `../pnpm/README.md`.

A hosted rollback of a hashed pin writes the registry's hashes on one
line; pip's parser reads the same requirement (`../shapes/req/oracle.py`).
That is #1130's decision, not a finding.

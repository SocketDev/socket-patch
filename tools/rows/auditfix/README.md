# auditfix: a tool's own audit fix over a pin

`../auditrows/` asks whether a project's audit still names a pinned
release. These rows ask what the audit's fix command then does to the pin
(entry 12-28 21Z). Take a release with a live advisory: on a package with
none the command has nothing to do, and an earlier "kept" was measured that
way (#2364's first comment).

- `rows.sh <new-work-dir> <cli> <rows-dir> <npm|pnpm> <control|vendored|hosted> <range|exact|force>`:
  `minimist` 1.2.5 against `../hapi.py`. `range`: the manifest says
  `^1.2.5` and the lock holds 1.2.5 (not a valid pnpm state under `CI=1`:
  use `exact` for pnpm). `exact`: no fixed release is in range. `force`:
  exact, with `npm audit fix --force`. `control` runs the fix with no scan.
  `PN`, `PV` and `DEPS` name another release, such as a transitive one:
  `PN=minimist PV=0.0.8 DEPS='{"mkdirp":"0.5.1"}'` with `exact`.
  `NPM=<command>` runs another npm: `npm i npm11@npm:npm@11
  npm12@npm:npm@12` in a scratch directory and a two-line wrapper around
  `node_modules/npm<N>/bin/npm-cli.js`.
  After the fix: the lock entry, the manifest's overrides, a frozen
  install of a fresh checkout from a cold cache, what `require` loads, the
  audit again, a dry scan, `vendor --check`, `vex`.
- `pyfix.sh <new-work-dir> <cli> <rows-dir> <control|vendored|hosted>`:
  `uvx pip-audit -r requirements.txt --fix` over `idna` 3.6 against
  `../pypi/pyapi.py`, then an install by uv and by pip into fresh
  environments.

On 585a105:

- **npm 10.9.9, 11.21.3, 12.2.3, no fix in range: the pin is lost.**
  `npm audit fix` exits 1, says "changed 1 package", and writes the
  registry's `resolved` and `integrity` over a hosted or a vendored lock
  entry; a fresh `npm ci` installs the upstream file. The control changes
  nothing. A comment on #2364.
- npm with the fix in range, or `--force`: the project moves to the fixed
  upstream release in all three columns.
- `pnpm audit --fix` (10.28.0): an override moves the control, the hosted
  and the vendored project to the fixed release; socket-patch names the
  unused vendored entry.
- `pip-audit --fix`: both pins hold. On the hosted line (`idna @ <url>`)
  pip-audit stops with an `AttributeError`; on the vendored line it prints
  "Successfully upgraded" and only moves the trailing marker comment to a
  line of its own. Every undo then restores the requirement and leaves that
  comment line behind (cosmetic; a second vendor and undo work).

A stand-in started again serves a tarball with other bytes than the lock
recorded (`npm pack` is not byte-stable), so a later install on a tree an
earlier server pinned fails EINTEGRITY: start one server per tree and keep
it for the whole row.

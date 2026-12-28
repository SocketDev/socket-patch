# A second copy of a patched release in a pnpm lock

Rows for the two issues of entry 12-28 05Z: the registry copy of
`left-pad@1.3.0` beside a copy of the same release from somewhere else.

`rows.sh <dir> <cli> <tarball|dir|url|githttp|none> [vendored|hosted]`,
against `../hapi.py`. A workspace by default: member `a` on the registry
release, member `b` on the copy. The scan, what `pnpm install` then holds
per member, `vex`, `vendor --check`, a frozen install in a fresh clone.
The script refuses a work directory that exists and stops its stand-in
and its file server by pid. Give each run its own `PORT` and `FPORT`.

- `SINGLE=1`: one package, the copy under the dependency name `lp2`.
  pnpm 8 and older need it (vendored mode refuses their workspace locks).
  `none` with it is the control: the registry copy alone.
- `FIRSTJSON=1`: the first scan runs with `--json`; its `warnings[]` and
  events are printed (`vendor_copy_unpatched`, `redirect_copy_unpatched`).
- `PNPMWS='lockfile:\n  format: v13\n'`: appended to `pnpm-workspace.yaml`
  before the install; pnpm 12 then writes the 13.0 lock.
- `CRED=user:password`: a credential in the git remote's URL, on
  `localhost`. With an IP address as the host the key has a digit after
  its last `@` and is read as a registry key (#2675).
- Another pnpm: `npm i pnpm13@npm:pnpm@13.0.0-alpha.0` (12.31.0, 11.29.1,
  8.15.9, 7.33.7) and a shim named `pnpm` first on `PATH`.

12-28 05Z on 585a105: a `file:` copy is named by both scans; a git or URL
copy is named by the hosted scan (twice, once under the wired entry's own
key) and not by the vendored one, on 9.0, 6.0, 5.4 and 13.0 locks; on a
13.0 lock a git copy is read by nothing, and `vex` attests `not_affected`.

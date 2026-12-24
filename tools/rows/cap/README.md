# The rollout cap (`scan --max-new-patches`)

Rows for what a capped scan lands, by mode, output form, directory and
failure (entry 12-24 11Z). All take a `<base project>`: an npm project of
`left-pad@1.3.0`, `has-flag@4.0.0` and `is-number@7.0.0`, installed by npm,
committed with `node_modules` ignored.

- `hapi_agent.py <port> <log> <name>@<version> ...`: `../hapi.py` with the
  blobs agent mode downloads, one advisory per package and
  `HAPI_SEV=low,medium,critical` (a severity per package, in argument
  order). With `../hapi.py` itself every patch carries the same advisory
  id and no advisory in the batch answer: the order is then by name, the
  deferred packages read "(unknown)" and the run closes with "Nothing left
  to patch." That is the stand-in's data, not the product.
- `capdiff.py <cli> <base> <work> <port> [mode ...]`: the capped scan three
  times per mode and output form (plain, `--json`, `--silent`, both), with
  the lock entries, patched files and manifest records after each run.
- `capmove.py <cli> <base> <work> <port>`: a project patched in one mode
  with no cap, then `scan --mode <the other> --max-new-patches 1`.
- `capdirs.py <cli> <base> <work> <port>`: the root and `svc/` in one
  checkout, a bare capped scan from the root. `SUBDEPS=left-pad,is-number`
  gives `svc/` two of the three packages.
- By hand, for a patch that cannot apply: append a line to
  `node_modules/is-number/index.js`, then `scan --mode agent
  --max-new-patches 1` three times against `hapi_agent.py`.

12-24 11Z, 585a105: clean. Every form lands the same package per run in
agent, hosted and vendored mode, most severe first (is-number, has-flag,
left-pad), exit 0. A capped move between hosted and vendored counts the
three pinned packages as already applied and moves all three. Two
directories share one budget: a package admitted at the root is admitted
free in `svc/`, another package there is deferred; `--json` scans `--cwd`
alone and warns `projects_not_scanned`. In agent mode a top-ranked patch
whose file does not match fails the run (exit 1 every time) and is
recorded, so the next run admits the next package: the queue is not held
(a refused vendored package does hold its slot: #3030, #2554).

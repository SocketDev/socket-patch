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

## Over incomplete data, and moves through agent mode (entry 12-24 13Z)

- `failproxy.py <port> <upstream port> <rules file> <log>`: a loopback proxy
  in front of `hapi_agent.py` (or `../hapi.py`) that answers chosen lookups
  with a 500. The rules file is read on every request: `batch <text>`,
  `bypkg <text>`, `package`, `view <text>`. Point `--api-url` at the proxy
  and `--patch-server-url` at the upstream.
- `capfail.py <cli> <base> <work> <proxy port> <upstream port> <rules>
  [mode ...]`: one directory, the capped scan while the batch (with
  `--batch-size 1`) or the by-package lookup of the top-ranked package
  fails, then with the failure lifted; per mode and output form.
- `capfaildirs.py <cli> <base> <work> <proxy port> <upstream port> <rules>`:
  the root and `svc/`, a bare capped scan while the lookup fails.
  `LAYOUT=root-fails` (default: the root holds the failing package) or
  `svc-fails`; `FAIL=bypkg` or `batch`; `MODES="hosted vendored"`.
- `capmove_agent.py <cli> <base> <work> <api port>`: `capmove.py` for the
  moves that start or end in agent mode.

12-24 13Z, 585a105. One directory: nothing new is admitted in any mode or
form, exit 0, the warning in the plain and `--json` forms (the hosted plain
form prints it without its code); the next run admits the top package.
Capped moves between agent mode and the other two move all three packages
in the first run (a move to agent mode from vendored leaves them vendored:
agent mode does not touch a vendored package). Two directories,
`root-fails`: the root admits nothing and `svc/` spends the slot (#3077);
`svc-fails`: the root spends it first, as the contract's directory order
says. With the fix of #3077 `root-fails` admits nothing in either.

A stand-in that names every package in every batch answer gives each
directory the failed lookup and hides #3077: answer a batch with the
packages it asks about (`hapi_agent.py` does).

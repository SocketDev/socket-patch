# closedfix: issues a maintainer closed as fixed, run again on `main`

On 12-15 a maintainer closed #2741, #2773 and #2783 as completed; no merged PR names them
(the fixes are #2814, #2812 and #2815). These rows run each issue's evidence on the new `main`
(entry 12-30 13Z: all three are fixed on 585a105).

- **Each issue's own red test**: the Rust block under "The test" (or "Evidence") of the issue
  body, put into the test module it names, then `cargo test -p socket-patch-core --lib --no-run`
  and the binary with the test's name. Red on c93ae85, green on 585a105.
- `nobinary.sh <new-work-dir> <cli> <tools/rows>`: #2783's hosted rows with real uv. A
  `requirements.txt` under `--no-binary` (in the file or in `uv.toml`) through
  `scan --mode hosted`, then `uv pip install -r`. Uses `../pypi/pyapi.py`.
- `cargoinline.sh <serve.out>`: #2741's rows with real cargo. Start
  `socket-patch-bench serve cargo/hosted --bin <cli> --scale 0.02 --work-dir <dir> > serve.out &`
  first and stop it by its process id afterwards. The fixture's `.git` is an empty directory,
  so the script's `git status` line prints an error; read the `config:` line instead.
- `gem_gems_rb_undo.rs`: #2773's two histories with the real Bundler, a scratch test for
  `crates/socket-patch-cli/tests/e2e_vendor_gem_build.rs` (append, build, run
  `gem_vendor_scratch_gems_rb_undo --ignored --nocapture`, then `git checkout` the file).

How the closed issues were found: `gh api -X GET search/issues -f q='repo:SocketDev/socket-patch
is:issue is:closed closed:>=2026-11-25' -f per_page=100 -f page=<n>` (two pages), and the
numbers on the register's Next PR line matched against the result.

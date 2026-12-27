# A hosted undo that is refused, and its remedy followed to the end

`rollback --offline` (or a registry that does not answer) refuses a pin
whose restore needs a lookup and names `git checkout -- <files>`. These
rows run that remedy verbatim over a project whose installed copy holds the
patched build, then ask what the tool loads (entry 12-27 01Z; #3103).

- `refused.sh <cli> <work> <base project> <service-url> <gem> offline|online`:
  Bundler. The base is a committed project with the gem installed in
  `vendor/bundle` (`.gitignore` it) from rubygems.org, e.g. `rack` 3.2.9
  with `ruby ../wrapgem/svc.rb <repo>/tests/nokogiri/patch_service.rb rack
  3.2.9 <uuid> <work>/svc 'socket-patched 1'`. `offline`: the scan, the
  refused undo, the checkout and `bundle install`, a frozen install,
  `list`, `vex`, `apply --check`, a second undo online, `bundle pristine`.
  `online` is the control. Export `BUNDLER_VERSION` for another Bundler.
- `pyrefused.sh <cli> <work> <api-url> offline|online`: pip, a
  `requirements.txt` with `six==1.16.0` and the wheel's `--hash`, against
  `../pypi/pyapi.py <port> <log> <six wheel> six 1.16.0 six.py`. The venv
  is made in place for each row: a copied venv's `pip` script runs the
  original's interpreter, and the first rows of this run installed into the
  wrong tree that way. The patched wheel is installed with
  `--force-reinstall` (a plain install keeps the upstream build: #2302).

On 585a105: after the checkout `bundle install` says "Bundle complete!" and
Bundler loads the patched `rack`; `pip install -r` says "Requirement
already satisfied" and `six.py` keeps the patch; `list` and `rollback` say
"No patches in this project"; `bundle pristine rack` exits 37 ("mismatched
checksums") and leaves the gem uninstalled. The successful undo replaces
the gem and prints pip's reinstall. uv 0.11.32 is clean: a plain `uv sync`
after `git checkout -- pyproject.toml uv.lock` replaces the patched build.

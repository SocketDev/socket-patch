# A gem source that carries a credential

A Bundler project whose `Gemfile` names its source as
`http://bot:<token>@127.0.0.1:<port>`, through every command, looking for
the token in each output, in each file a run writes, and in what reaches
the patch API (entry 12-27 01Z; the 12-18 03Z entry's "read, not run").

- `mkindex.sh <dir> <port>`: `credgem` 1.0.0 and `credwrap` 1.0.0 (which
  depends on it) on a local compact index. The server (`authlog.py`)
  ignores credentials and logs each request with its `Authorization`
  header, decoded, in `<dir>/index.log`. Prints the server's pid.
- The patch service is the repository's gem stand-in: copy
  `<dir>/repo/gems/credgem-1.0.0.gem` to `<work>/upstream-credgem-1.0.0.gem`,
  then `ruby ../wrapgem/svc.rb <repo>/tests/nokogiri/patch_service.rb
  credgem 1.0.0 <uuid> <work> <mark>`. It serves no agent blob.
- `fwd.py <port> <service-url> <log>`: put it in front of the service as
  `--api-url` to log each API request with its headers and body.
- `sweep.sh <cli> <work> <base project> <label> <api-url> <patch-url>`
  (`MODE=hosted|vendored|agent`, `ROW_ENV='NAME=value'`, `TOK=<token>`):
  the commands of one mode over a copy of the project; a line per command
  with `TOKEN in STDOUT|STDERR|files` when the token shows up anywhere but
  the `Gemfile`. Export `HOME`, `GEM_HOME` and `BUNDLE_USER_HOME` under
  `<work>` first, and `BUNDLER_VERSION` for a row on another Bundler.

Shapes run: the credential on the global `source`, on the gem's own
`source:` option, and on a `source … do` block; Bundler 4.0.18 (the lock's
`remote:` has no credential) and 2.3.27 (it has; 2.2.33 writes it too,
the lock only); a 2.3 lock given `CHECKSUMS` by Bundler 4
(`BUNDLER_VERSION=4.0.18 bundle lock --add-checksums`: the credentialed
`remote:` stays).

On 585a105: no output, written file or API request holds the token in any
row. The undo's refusal for a source that is not rubygems.org prints the
remote without its userinfo, and its remedy (`SOCKET_RUBYGEMS_URL` with the
credential) restores the pair byte for byte. A gem with its own `source:`
or in a block is skipped (hosted) or refused (vendored), as the 12-07 17Z
entry found.

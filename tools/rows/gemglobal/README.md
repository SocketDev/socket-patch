# Two Bundler projects on one user cache with `global_gem_cache` on (entry 12-25 13Z)

Bundler's `global_gem_cache` setting (`BUNDLE_GLOBAL_GEM_CACHE`) keeps
every downloaded `.gem` under the user home for all projects of the
account, where the default keeps it in the gem home's `cache/`. It is
Bundler's twin of the PDM setting behind #3091.

- `svc_port.rb`: `../wrapgem/svc.rb` on a fixed port (`SVC_PORT`), so a
  second start with another uuid and mark is a newer patch on the same
  host, as on the real patch registry.
- `two.sh <work-dir> <cli> <repo> <on|off> [hosted|vendored]`: projects A
  and B on `rack` 3.2.9, each with `path vendor/bundle`, one
  `BUNDLE_USER_HOME`. B is never scanned. Every check deletes
  `vendor/bundle` and installs frozen, then asks `bundle exec ruby` which
  build loads: before the scan, after it, after a newer patch, after the
  undo. It prints the `.gem` files of the user cache.

On 585a105 with Bundler 4.0.18: clean in hosted and vendored mode with
the setting on, and in hosted mode with it off. The cache directory is
`<host>.<port>.<md5 of host, port and path>` (`Remote#cache_slug`), and a
hosted source's path ends in the patch uuid, so the upstream gem, the
patch and the newer patch each get a directory. A vendored gem is a path
source and is never downloaded.

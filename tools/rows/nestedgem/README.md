# A nested Bundler project that loads the root Gemfile

A monorepo whose `services/api/Gemfile` loads the root `Gemfile` with
`eval_gemfile` and keeps its own lock and its own gem home (#2715, #2904,
#2907, #2908, #2921). Real Bundler, real gems from rubygems.org, and the
repository's stand-in patch service for one gem (entry 12-19 15Z; #2991
to #2993).

Setup, once:

```
export SP=<repo>/target/debug/socket-patch
export SOCKET_NO_CONFIG=1 SOCKET_NO_UPDATE_CHECK=1 SOCKET_TELEMETRY_DISABLED=1
export BUNDLE_USER_HOME=<work>/bhome GEM_HOME=<work>/gemhome; unset BUNDLE_APP_CONFIG
mkdir base && (cd base && printf 'source "https://rubygems.org"\n\ngem "rack-test", "2.2.0"\n' > Gemfile && bundle lock)
ruby ../wrapgem/svc.rb <repo>/tests/nokogiri/patch_service.rb rack 3.2.9 a0000000-0000-4000-8000-000000000001 <work>/svc 'socket-patched 1' &
export URL=<the URL it prints>
export SVC="--api-url $URL --org nokogiri-e2e --api-token fake --patch-server-url $URL"
```

Every command needs `$SVC`, `list` and `vex` too: without
`--patch-server-url` a pin on the stand-in's port is no Socket pin, and
`list` says "No patches in this project".

- `BASE=<base> mk.sh <dir> [loads-line]`: the monorepo in a git checkout,
  both projects installed into a `vendor/bundle` of their own. rack is a
  transitive gem of the root; add `gem "rack", "3.2.9"` to the base
  `Gemfile` for the direct control. The second argument is the nested
  `Gemfile`'s one line (default `eval_gemfile "../../Gemfile"`).
- Wire it: `$SP scan --mode hosted --yes $SVC` from the root (it runs in
  both projects), `BUNDLE_GEMFILE=services/api/Gemfile bundle install`,
  the scan again in `services/api` (it replaces the nested copy), then
  commit twice (`HEAD~2` is the pre-scan tree the post-checks diff
  against).
- `row.sh <mono> <label> <subdir> <command...>`: one command in a fresh
  copy, from the root (`.`) or `services/api`; the exit code, the tail of
  the output, what changed, and which build each gem home holds. With
  `POST=1`: a frozen install and the loaded build in both projects, and
  the four files against the wired and the pre-scan tree. The post-check's
  `bundle exec` rewrites a lock that is out of step: read the diff of a
  row whose frozen install failed by hand.
- `spell.sh <pre-scan mono>`: seven spellings of the load, each with what
  `Bundler::Dsl#eval_gemfile` reads and what the nested hosted dry run
  plans.

12-19 15Z: `list`, `vex`, `repair` and `vendor --check` agree in both
projects. The undo leaves a transitive gem's `DEPENDENCIES` entry in the
nested lock (#2992) and, by the named `bundle install`, the patched copy
in the nested gem home (#2993). A computed path is not followed (#2991).
The vendored undo is clean. A newer patch needs one host that serves two
patches: a second instance is another port, and so another patch host.

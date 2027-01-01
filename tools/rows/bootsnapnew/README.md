# bootsnapnew: a new bootsnap release over an agent-mode gem patch

`patch/gem_bootsnap.rs` treats every bootsnap from 1.17.1 as safe (its
`require` falls back to Ruby's own lookup for a feature the load path
cache lacks) and says nothing about the compiled-code cache. These rows
run that on a release no entry has run.

- `base.sh <work> <bootsnap version>`: a project with `multi_json` 1.15.0
  and that bootsnap in `vendor/bundle` (`config/boot.rb` requires
  `bootsnap/setup`; `app.rb` prints the gem's version and two constants).
- `stage2.py <project> <purl> <key>=<before|->=<after> ...`: one offline
  record with several files; `-` is a file the patch adds.
- `rows.sh <work> <cli> <version> [precompile]`: a warm cache (three boots,
  or `bootsnap precompile --gemfile` and read-only boots with
  `BOOTSNAP_READONLY=1`), then a record that changes `lib/multi_json.rb`,
  changes `lib/multi_json/version.rb` without changing its size, and adds
  `lib/multi_json/socket_guard.rb`; `apply --offline`, boots in production,
  test and development, `apply --check`, `rollback --offline`, boots, the
  record staged again (the undo drops it from the manifest), `apply`, boots.

01-01 03Z, `main` 585a105, Ruby 3.3.6, Bundler 4.0.18 (L1702): clean on
1.27.2 and 2.0.0.beta1, with a warm cache and with a precompiled read-only
one. Every boot after `apply` runs the patched code (the added file, the
changed file and the same-size file), and every boot after the undo runs
upstream's. 2.0.0.beta1 keeps one archive of compiled code per gem and
checks an entry by `stat`; `apply` and `rollback` write a new file, so the
modification time moves. The script sleeps 1.1 s between states: a change
within the same second as the cached file's time was not run.

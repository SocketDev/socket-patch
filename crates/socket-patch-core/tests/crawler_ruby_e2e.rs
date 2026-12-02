//! Integration coverage for `crawlers::ruby_crawler`. Drives
//! branches the apply-CLI suite skips: vendor/bundle local mode,
//! global gem discovery via `~/.gem/ruby/*/gems`,
//! `~/.rbenv/versions/*/lib/ruby/gems/*/gems`, system paths,
//! Gemfile vs Gemfile.lock vs neither.

use std::path::Path;

use serial_test::serial;
use socket_patch_core::crawlers::ruby_crawler::parse_gem_env_output;
use socket_patch_core::crawlers::types::CrawlerOptions;
use socket_patch_core::crawlers::RubyCrawler;

#[test]
#[serial_test::parallel]
fn parse_gem_env_output_well_formed() {
    assert_eq!(
        parse_gem_env_output("/Users/foo/.gem/ruby/3.2.0\n").as_deref(),
        Some("/Users/foo/.gem/ruby/3.2.0")
    );
}

#[test]
#[serial_test::parallel]
fn parse_gem_env_output_empty_returns_none() {
    assert_eq!(parse_gem_env_output(""), None);
    assert_eq!(parse_gem_env_output("   \n  "), None);
}

const ORG_PURL: &str = "pkg:gem/rails@7.1.0";

fn options_at(root: &Path) -> CrawlerOptions {
    CrawlerOptions {
        cwd: root.to_path_buf(),
        global: false,
        global_prefix: None,
    }
}

/// Stage a gem under <gem_path>/<name>-<version>/lib so verify_gem_at_path
/// accepts it.
async fn stage_gem(gem_path: &Path, name: &str, version: &str) -> std::path::PathBuf {
    let pkg_dir = gem_path.join(format!("{name}-{version}"));
    tokio::fs::create_dir_all(pkg_dir.join("lib"))
        .await
        .unwrap();
    pkg_dir
}

/// Install a fake `gem` executable into `bin_dir` that answers
/// `gem env gemdir` with `gemdir` and fails every other invocation.
/// Lets the local-mode `gem env gemdir` fallback be exercised
/// deterministically (asserting the resolved path) without a real Ruby
/// toolchain on the host — instead of the previous swallowed-result
/// "doesn't crash" smoke tests.
#[cfg(unix)]
fn install_fake_gem(bin_dir: &Path, gemdir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = env ] && [ \"$2\" = gemdir ]; then\n  printf '%s\\n' \"{}\"\n  exit 0\nfi\nexit 1\n",
        gemdir.display()
    );
    let bin = bin_dir.join("gem");
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Like [`install_fake_gem`], but also answers `gem env gempath` with the
/// OS-separated list of gem homes in `gempath` — the multi-home reality of
/// rvm gemsets (`@global` + app set) and `--user-install`.
#[cfg(unix)]
fn install_fake_gem_with_gempath(bin_dir: &Path, gemdir: &Path, gempath: &str) {
    use std::os::unix::fs::PermissionsExt;
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = env ] && [ \"$2\" = gemdir ]; then\n  printf '%s\\n' \"{}\"\n  exit 0\nfi\nif [ \"$1\" = env ] && [ \"$2\" = gempath ]; then\n  printf '%s\\n' \"{}\"\n  exit 0\nfi\nexit 1\n",
        gemdir.display(),
        gempath
    );
    let bin = bin_dir.join("gem");
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A `gem` that answers the way the real command does under a gemrc that
/// sets `gemhome` (#2317): `gem env gemdir` and `gem env gempath` name
/// `gemrc_home`, and only with `--norc` does it name the directories
/// Ruby itself uses, `ruby_gemdir` and `ruby_gempath`.
#[cfg(unix)]
fn install_fake_gem_with_gemrc(
    bin_dir: &Path,
    gemrc_home: &Path,
    ruby_gemdir: &Path,
    ruby_gempath: &str,
) {
    use std::os::unix::fs::PermissionsExt;
    let script = format!(
        "#!/bin/sh\n\
         [ \"$1\" = env ] || exit 1\n\
         norc=no\n\
         for arg in \"$@\"; do [ \"$arg\" = --norc ] && norc=yes; done\n\
         if [ $norc = no ]; then printf '%s\\n' \"{gemrc}\"; exit 0; fi\n\
         case \"$2\" in\n\
         gemdir) printf '%s\\n' \"{dir}\" ;;\n\
         gempath) printf '%s\\n' \"{path}\" ;;\n\
         *) exit 1 ;;\n\
         esac\n",
        gemrc = gemrc_home.display(),
        dir = ruby_gemdir.display(),
        path = ruby_gempath,
    );
    let bin = bin_dir.join("gem");
    std::fs::write(&bin, script).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Swap `PATH` for the duration of `f`, restoring the previous value (or
/// unsetting it when it started unset) even though `f` returns a value.
#[cfg(unix)]
async fn with_path<F, Fut, T>(bin_dir: &Path, f: F) -> T
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let prev = std::env::var("PATH").ok();
    std::env::set_var("PATH", bin_dir);
    let out = f().await;
    match prev {
        Some(v) => std::env::set_var("PATH", v),
        None => std::env::remove_var("PATH"),
    }
    out
}

// ── find_by_purls ──────────────────────────────────────────────

#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_finds_gem_in_gem_path() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg_dir = stage_gem(tmp.path(), "rails", "7.1.0").await;

    let crawler = RubyCrawler;
    let result = crawler
        .find_by_purls(tmp.path(), &[ORG_PURL.to_string()])
        .await
        .unwrap();
    assert_eq!(result.len(), 1);
    let pkg = result.get(ORG_PURL).unwrap();
    assert_eq!(pkg.path, pkg_dir);
    assert_eq!(pkg.name, "rails");
    assert_eq!(pkg.version, "7.1.0");
    assert_eq!(pkg.purl, ORG_PURL);
    assert_eq!(pkg.namespace, None);
}

#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_accepts_gem_with_gemspec_only() {
    let tmp = tempfile::tempdir().unwrap();
    // Stage with .gemspec but NO lib/ directory (alternate marker).
    let pkg_dir = tmp.path().join("rails-7.1.0");
    tokio::fs::create_dir(&pkg_dir).await.unwrap();
    tokio::fs::write(pkg_dir.join("rails.gemspec"), b"# gemspec")
        .await
        .unwrap();

    let crawler = RubyCrawler;
    let result = crawler
        .find_by_purls(tmp.path(), &[ORG_PURL.to_string()])
        .await
        .unwrap();
    assert_eq!(result.len(), 1);
    let pkg = result.get(ORG_PURL).unwrap();
    assert_eq!(
        pkg.path, pkg_dir,
        "gemspec-only dir must be the resolved path"
    );
    assert_eq!(pkg.name, "rails");
    assert_eq!(pkg.version, "7.1.0");
}

#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_rejects_dir_without_lib_or_gemspec() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg_dir = tmp.path().join("rails-7.1.0");
    tokio::fs::create_dir(&pkg_dir).await.unwrap();
    // Neither lib/ nor .gemspec → verify_gem_at_path returns false.

    let crawler = RubyCrawler;
    let result = crawler
        .find_by_purls(tmp.path(), &[ORG_PURL.to_string()])
        .await
        .unwrap();
    assert!(result.is_empty());
}

#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_no_match_returns_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let crawler = RubyCrawler;
    let result = crawler
        .find_by_purls(tmp.path(), &[ORG_PURL.to_string()])
        .await
        .unwrap();
    assert!(result.is_empty());
}

#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_invalid_purl_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    // Stage a gem dir that WOULD match `rails@7.1.0` on disk. The only
    // reason the lookup must come back empty is that the non-gem PURL
    // type fails `parse_gem_purl` and is skipped — not because there's
    // nothing to find. Without the staged dir this test passes
    // vacuously even if the ecosystem prefix were ignored.
    stage_gem(tmp.path(), "rails", "7.1.0").await;

    let crawler = RubyCrawler;
    let non_gem = "pkg:not-gem/rails@7.1.0".to_string();
    let result = crawler
        .find_by_purls(tmp.path(), std::slice::from_ref(&non_gem))
        .await
        .unwrap();
    assert!(
        result.is_empty(),
        "non-gem PURL must be skipped despite a matching rails-7.1.0 dir; got {result:?}"
    );
    assert!(!result.contains_key(&non_gem));

    // Control: the SAME on-disk layout resolves when the PURL is a real
    // gem PURL — proves the staged dir is genuinely discoverable, so the
    // emptiness above is attributable to the bad ecosystem, not a missing
    // fixture.
    let gem_result = crawler
        .find_by_purls(tmp.path(), &[ORG_PURL.to_string()])
        .await
        .unwrap();
    assert_eq!(gem_result.len(), 1, "control gem PURL must resolve");
}

// ── crawl_all ─────────────────────────────────────────────────

#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_discovers_gems_in_path() {
    let tmp = tempfile::tempdir().unwrap();
    stage_gem(tmp.path(), "rails", "7.1.0").await;
    stage_gem(tmp.path(), "nokogiri", "1.16.5").await;

    let crawler = RubyCrawler;
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: Some(tmp.path().to_path_buf()),
    };
    let result = crawler.crawl_all(&opts).await;
    assert_eq!(result.len(), 2);

    // len==2 alone would survive a regression that discovers two *wrong*
    // gems. Pin the exact (purl, name, version) set discovered.
    use std::collections::HashSet;
    let purls: HashSet<&str> = result.iter().map(|p| p.purl.as_str()).collect();
    assert!(
        purls.contains("pkg:gem/rails@7.1.0"),
        "rails must be discovered; got {purls:?}"
    );
    assert!(
        purls.contains("pkg:gem/nokogiri@1.16.5"),
        "nokogiri must be discovered; got {purls:?}"
    );
    let rails = result.iter().find(|p| p.name == "rails").unwrap();
    assert_eq!(rails.version, "7.1.0");
    assert_eq!(rails.path, tmp.path().join("rails-7.1.0"));
    let noko = result.iter().find(|p| p.name == "nokogiri").unwrap();
    assert_eq!(noko.version, "1.16.5");
    assert_eq!(noko.path, tmp.path().join("nokogiri-1.16.5"));
}

// ── get_gem_paths ──────────────────────────────────────────────

#[tokio::test]
#[serial_test::parallel]
async fn get_gem_paths_with_global_prefix_returns_only_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let crawler = RubyCrawler;
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: Some(tmp.path().to_path_buf()),
    };
    let paths = crawler.get_gem_paths(&opts).await.unwrap();
    assert_eq!(paths, vec![tmp.path().to_path_buf()]);
}

#[tokio::test]
#[serial_test::parallel]
async fn get_gem_paths_vendor_bundle_takes_precedence_over_global() {
    let tmp = tempfile::tempdir().unwrap();
    // Build a vendor/bundle/ruby/<ver>/gems layout. Bundler's scan
    // pattern is `vendor/bundle/ruby/<ver>/gems`.
    let vendor = tmp.path().join("vendor").join("bundle").join("ruby");
    let gems = vendor.join("3.2.0").join("gems");
    tokio::fs::create_dir_all(&gems).await.unwrap();

    let crawler = RubyCrawler;
    let paths = crawler
        .get_gem_paths(&options_at(tmp.path()))
        .await
        .unwrap();
    // `options_at` is local mode. Vendor discovery short-circuits and
    // returns ONLY the vendor gems dir — it must NOT fall through to the
    // `gem env`/global fallback (which is what "takes precedence" means).
    // An `any(...)` check would tolerate global paths leaking in
    // alongside vendor; require the exact singleton instead.
    assert_eq!(
        paths,
        vec![gems.clone()],
        "vendor/bundle gems dir must be the sole result (no global fallthrough); got {paths:?}"
    );
}

/// A JRuby deployment (`bundle install --deployment` under JRuby) puts
/// gems in `vendor/bundle/jruby/<version>/gems` — Bundler scopes the path
/// by `Gem.ruby_engine`, not the literal `ruby`. The crawler must discover
/// that layout end-to-end; hardcoding the `ruby` engine dir made JRuby and
/// TruffleRuby deployments silently yield zero gems. No Gemfile is staged,
/// so a regression cannot green via the `gem env` fallback.
#[tokio::test]
#[serial_test::parallel]
async fn get_gem_paths_vendor_bundle_jruby_engine_layout() {
    let tmp = tempfile::tempdir().unwrap();
    let jruby_gems = tmp
        .path()
        .join("vendor")
        .join("bundle")
        .join("jruby")
        .join("3.1.4.0")
        .join("gems");
    tokio::fs::create_dir_all(jruby_gems.join("rails-7.1.0").join("lib"))
        .await
        .unwrap();

    let crawler = RubyCrawler;
    let paths = crawler
        .get_gem_paths(&options_at(tmp.path()))
        .await
        .unwrap();
    assert_eq!(
        paths,
        vec![jruby_gems.clone()],
        "vendor/bundle/jruby/*/gems must be discovered; got {paths:?}"
    );

    // End-to-end: the gem inside the jruby scope is crawled.
    let crawled = crawler.crawl_all(&options_at(tmp.path())).await;
    let purls: Vec<&str> = crawled.iter().map(|p| p.purl.as_str()).collect();
    assert!(
        purls.contains(&"pkg:gem/rails@7.1.0"),
        "gem in a jruby vendor scope must be crawled; got {purls:?}"
    );
}

#[tokio::test]
#[serial_test::parallel]
async fn get_gem_paths_no_gemfile_returns_empty() {
    let tmp = tempfile::tempdir().unwrap();
    // No Gemfile, no Gemfile.lock, no vendor/bundle.
    let crawler = RubyCrawler;
    let paths = crawler
        .get_gem_paths(&options_at(tmp.path()))
        .await
        .unwrap();
    assert!(paths.is_empty(), "non-Ruby dir must return empty paths");
}

/// With a Gemfile present and no vendor/bundle, local mode falls back
/// to `gem env gemdir` and returns `<gemdir>/gems`. Driven
/// deterministically with a fake `gem` on PATH so the success arm is
/// actually asserted.
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn get_gem_paths_with_gemfile_no_vendor_returns_gemdir() {
    let tmp = tempfile::tempdir().unwrap();
    tokio::fs::write(tmp.path().join("Gemfile"), b"source 'https://rubygems.org'")
        .await
        .unwrap();

    // The dir the fake `gem env gemdir` reports; its `gems/` subdir is
    // what the crawler must return (it checks is_dir on `<gemdir>/gems`).
    let gemdir = tempfile::tempdir().unwrap();
    let gems = gemdir.path().join("gems");
    tokio::fs::create_dir_all(&gems).await.unwrap();

    let bin = tempfile::tempdir().unwrap();
    install_fake_gem(bin.path(), gemdir.path());

    let prev = std::env::var("PATH").ok();
    std::env::set_var("PATH", bin.path());

    let crawler = RubyCrawler;
    // Hermetic seam: a developer's ambient BUNDLE_PATH/BUNDLE_APP_CONFIG
    // must not add install roots to this assertion.
    let result = crawler
        .get_gem_paths_with_env(&options_at(tmp.path()), None, None, None, None)
        .await;

    if let Some(v) = prev {
        std::env::set_var("PATH", v);
    } else {
        std::env::remove_var("PATH");
    }

    let paths = result.unwrap();
    assert_eq!(
        paths,
        vec![gems.clone()],
        "Gemfile + `gem env gemdir` must yield exactly <gemdir>/gems; got {paths:?}"
    );
}

/// Same as above but only a Gemfile.lock is present — proves the lock
/// alone (not just a Gemfile) triggers the `gem env gemdir` fallback.
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn get_gem_paths_with_gemfile_lock_only_returns_gemdir() {
    let tmp = tempfile::tempdir().unwrap();
    tokio::fs::write(tmp.path().join("Gemfile.lock"), b"GEM\n")
        .await
        .unwrap();

    let gemdir = tempfile::tempdir().unwrap();
    let gems = gemdir.path().join("gems");
    tokio::fs::create_dir_all(&gems).await.unwrap();

    let bin = tempfile::tempdir().unwrap();
    install_fake_gem(bin.path(), gemdir.path());

    let prev = std::env::var("PATH").ok();
    std::env::set_var("PATH", bin.path());

    let crawler = RubyCrawler;
    // Hermetic seam: a developer's ambient BUNDLE_PATH/BUNDLE_APP_CONFIG
    // must not add install roots to this assertion.
    let result = crawler
        .get_gem_paths_with_env(&options_at(tmp.path()), None, None, None, None)
        .await;

    if let Some(v) = prev {
        std::env::set_var("PATH", v);
    } else {
        std::env::remove_var("PATH");
    }

    let paths = result.unwrap();
    assert_eq!(
        paths,
        vec![gems.clone()],
        "Gemfile.lock alone must trigger `gem env gemdir`; got {paths:?}"
    );
}

/// Bundler accepts `gems.rb` as the alternate spelling of `Gemfile`
/// (`Bundler::SharedHelpers.default_gemfile`). The crawler's project gate
/// must recognize the same spelling; otherwise a `gems.rb` project's
/// non-deployment install (no vendor/bundle) yields zero gem paths and
/// every scan/apply there is a silent no-op.
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn get_gem_paths_with_gems_rb_manifest_returns_gemdir() {
    let tmp = tempfile::tempdir().unwrap();
    tokio::fs::write(
        tmp.path().join("gems.rb"),
        b"source 'https://rubygems.org'\n",
    )
    .await
    .unwrap();

    let gemdir = tempfile::tempdir().unwrap();
    let gems = gemdir.path().join("gems");
    tokio::fs::create_dir_all(&gems).await.unwrap();

    let bin = tempfile::tempdir().unwrap();
    install_fake_gem(bin.path(), gemdir.path());

    let crawler = RubyCrawler;
    // Hermetic seam: ambient BUNDLE_PATH/BUNDLE_APP_CONFIG must not add
    // install roots to this assertion.
    let paths = with_path(bin.path(), || async {
        crawler
            .get_gem_paths_with_env(&options_at(tmp.path()), None, None, None, None)
            .await
    })
    .await
    .unwrap();

    assert_eq!(
        paths,
        vec![gems.clone()],
        "gems.rb (Bundler's alternate manifest) must trigger `gem env gemdir`; got {paths:?}"
    );
}

/// Same for `gems.locked`, the lock half of the alternate pair — mirrors
/// `Gemfile.lock` alone being enough.
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn get_gem_paths_with_gems_locked_only_returns_gemdir() {
    let tmp = tempfile::tempdir().unwrap();
    tokio::fs::write(tmp.path().join("gems.locked"), b"GEM\n")
        .await
        .unwrap();

    let gemdir = tempfile::tempdir().unwrap();
    let gems = gemdir.path().join("gems");
    tokio::fs::create_dir_all(&gems).await.unwrap();

    let bin = tempfile::tempdir().unwrap();
    install_fake_gem(bin.path(), gemdir.path());

    let crawler = RubyCrawler;
    // Hermetic seam: ambient BUNDLE_PATH/BUNDLE_APP_CONFIG must not add
    // install roots to this assertion.
    let paths = with_path(bin.path(), || async {
        crawler
            .get_gem_paths_with_env(&options_at(tmp.path()), None, None, None, None)
            .await
    })
    .await
    .unwrap();

    assert_eq!(
        paths,
        vec![gems.clone()],
        "gems.locked alone must trigger `gem env gemdir`; got {paths:?}"
    );
}

/// Local mode must scan every gem home `gem env gempath` reports, not just
/// `gemdir`. Bundler resolves a project's gems from all of `Gem.path`, so a
/// dependency installed into a non-`gemdir` home — rvm's shared `@global`
/// gemset, or `~/.gem`/`$XDG_DATA_HOME` under `--user-install` — is still
/// loaded by the project and must be discoverable (and patchable). Global
/// mode already walks both; local mode stopping at `gemdir` silently missed
/// those gems.
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn get_gem_paths_local_includes_every_gempath_home() {
    let tmp = tempfile::tempdir().unwrap();
    tokio::fs::write(
        tmp.path().join("Gemfile"),
        b"source 'https://rubygems.org'\n",
    )
    .await
    .unwrap();

    // Two gem homes: the active one (`gemdir`) and a second one that only
    // `gempath` names — e.g. rvm's `@global` gemset.
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    let gems_a = home_a.path().join("gems");
    let gems_b = home_b.path().join("gems");
    tokio::fs::create_dir_all(gems_a.join("rails-7.1.0").join("lib"))
        .await
        .unwrap();
    tokio::fs::create_dir_all(gems_b.join("rake-13.2.1").join("lib"))
        .await
        .unwrap();

    // `gempath` repeats the gemdir home first, as real RubyGems does — the
    // result must stay deduped and keep gemdir's precedence.
    let gempath = std::env::join_paths([home_a.path(), home_b.path()]).unwrap();
    let bin = tempfile::tempdir().unwrap();
    install_fake_gem_with_gempath(bin.path(), home_a.path(), gempath.to_str().unwrap());

    let crawler = RubyCrawler;
    let (paths, decoy, crawled) = with_path(bin.path(), || async {
        // Hermetic seam: ambient BUNDLE_PATH/BUNDLE_APP_CONFIG must not
        // add install roots to this assertion.
        let paths = crawler
            .get_gem_paths_with_env(&options_at(tmp.path()), None, None, None, None)
            .await
            .unwrap();
        // Control: the gate still holds with `gem env` answerable — a
        // non-Ruby cwd must not pull in the ambient gem homes.
        let non_ruby = tempfile::tempdir().unwrap();
        let decoy = crawler
            .get_gem_paths_with_env(&options_at(non_ruby.path()), None, None, None, None)
            .await
            .unwrap();
        let crawled = crawler.crawl_all(&options_at(tmp.path())).await;
        (paths, decoy, crawled)
    })
    .await;

    assert_eq!(
        paths,
        vec![gems_a.clone(), gems_b.clone()],
        "local mode must return gemdir's gems/ then every other gempath home's, deduped; got {paths:?}"
    );
    assert!(
        decoy.is_empty(),
        "non-Ruby cwd must still yield no gem paths; got {decoy:?}"
    );
    // End-to-end: the gem that lives only in the second home is crawled.
    let purls: Vec<&str> = crawled.iter().map(|p| p.purl.as_str()).collect();
    assert!(
        purls.contains(&"pkg:gem/rake@13.2.1"),
        "a gem installed only in a non-gemdir GEM_PATH home must be discovered; got {purls:?}"
    );
    assert!(
        purls.contains(&"pkg:gem/rails@7.1.0"),
        "the gemdir home's gem must still be discovered; got {purls:?}"
    );
}

/// An explicit env `BUNDLE_PATH` root must NOT suppress the `gem env`
/// fallback homes: default gems (rexml, json, …) ship with ruby in the
/// DEFAULT/system gem homes and never live in a bundle path. Before the
/// explicit-roots feature, an env-`BUNDLE_PATH` project with no
/// `vendor/bundle` reached the fallback (the vendor probe came back
/// empty); afterwards the env root tripped the same early-return and the
/// fallback vanished — a regression this pins closed. Only the implicit
/// project-local `vendor/bundle` probe keeps the early-return.
///
/// Order is bundler's precedence: the env store first, then the gem-env
/// homes (gemdir's, then every other gempath home's), deduped.
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn get_gem_paths_env_root_still_includes_gempath_homes() {
    let tmp = tempfile::tempdir().unwrap();
    tokio::fs::write(
        tmp.path().join("Gemfile"),
        b"source 'https://rubygems.org'\n",
    )
    .await
    .unwrap();

    // The env-designated bundle root, flat (bundler-1) layout.
    let env_root = tmp.path().join("bundle-store");
    let env_flat = env_root.join("gems");
    tokio::fs::create_dir_all(env_flat.join("rack-3.1.0").join("lib"))
        .await
        .unwrap();
    tokio::fs::create_dir_all(env_root.join("specifications"))
        .await
        .unwrap();

    // Two gem homes the fake `gem env` reports: gemdir + a gempath-only one.
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    let gems_a = home_a.path().join("gems");
    let gems_b = home_b.path().join("gems");
    tokio::fs::create_dir_all(gems_a.join("rexml-3.2.6").join("lib"))
        .await
        .unwrap();
    tokio::fs::create_dir_all(gems_b.join("json-2.7.2").join("lib"))
        .await
        .unwrap();

    let gempath = std::env::join_paths([home_a.path(), home_b.path()]).unwrap();
    let bin = tempfile::tempdir().unwrap();
    install_fake_gem_with_gempath(bin.path(), home_a.path(), gempath.to_str().unwrap());

    let crawler = RubyCrawler;
    let paths = with_path(bin.path(), || async {
        crawler
            .get_gem_paths_with_env(
                &options_at(tmp.path()),
                Some(env_root.as_os_str()),
                None,
                None,
                None,
            )
            .await
    })
    .await
    .unwrap();

    assert_eq!(
        paths,
        vec![env_flat, gems_a, gems_b],
        "env-root store first, then every gem-env home (fallback restored); got {paths:?}"
    );
}

/// #796: a Bundler 4 `bundle install --standalone` project has NO
/// `.bundle/config` — only `bundle/bundler/setup.rb` plus the
/// `bundle/ruby/<abi>/gems/` store the app loads. With the same
/// `name-version` also installed in an ambient gem home, the standalone
/// copy must be discovered, and ranked ahead of the `gem env` homes, so
/// apply patches the copy the app actually loads (and VEX judges it)
/// instead of patching only the ambient copy.
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn get_gem_paths_finds_bundler4_standalone_tree_before_gem_homes() {
    let tmp = tempfile::tempdir().unwrap();
    tokio::fs::write(
        tmp.path().join("Gemfile"),
        b"source \"https://rubygems.org\"\ngem \"rack\", \"~> 3.1\"\n",
    )
    .await
    .unwrap();
    let standalone = tmp.path().join("bundle");
    let standalone_gems = standalone.join("ruby").join("3.3.0").join("gems");
    let standalone_copy = stage_gem(&standalone_gems, "rack", "3.2.7").await;
    tokio::fs::create_dir_all(standalone.join("bundler"))
        .await
        .unwrap();
    tokio::fs::write(
        standalone.join("bundler").join("setup.rb"),
        "require 'rbconfig'\n",
    )
    .await
    .unwrap();

    // The ambient copy of the SAME version in the gem home `gem env` reports.
    let home = tempfile::tempdir().unwrap();
    let home_gems = home.path().join("gems");
    let ambient_copy = stage_gem(&home_gems, "rack", "3.2.7").await;
    let bin = tempfile::tempdir().unwrap();
    install_fake_gem(bin.path(), home.path());

    let crawler = RubyCrawler;
    let options = options_at(tmp.path());
    let paths = with_path(bin.path(), || async {
        crawler
            .get_gem_paths_with_env(&options, None, None, None, None)
            .await
    })
    .await
    .unwrap();
    assert_eq!(
        paths,
        vec![standalone_gems.clone(), home_gems.clone()],
        "standalone store first, then the gem-env home; got {paths:?}"
    );

    // Every physical copy the apply fan-out iterates includes the
    // standalone one, found under the PRIMARY store.
    let purls = ["pkg:gem/rack@3.2.7".to_string()];
    let mut found = Vec::new();
    for gems_dir in &paths {
        let hits = crawler.find_each_by_purl(gems_dir, &purls).await;
        found.extend(hits.into_iter().flatten().map(|p| p.path));
    }
    assert_eq!(found, vec![standalone_copy, ambient_copy]);
}

/// Bundler stops before the global path when the environment supplies
/// either path flag, even when the flag is false or an empty string.
#[tokio::test]
#[serial]
async fn global_bundle_store_is_shadowed_by_environment_path_flags() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let store = root.join("global-store/ruby/3.3.0/gems");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(root.join("Gemfile"), "gem 'rails'\n").unwrap();
    let global = tmp.path().join("config");
    std::fs::write(&global, "---\nBUNDLE_PATH: \"global-store\"\n").unwrap();

    let keys = [
        "BUNDLE_CONFIG",
        "BUNDLE_USER_CONFIG",
        "BUNDLE_APP_CONFIG",
        "BUNDLE_IGNORE_CONFIG",
        "BUNDLE_PATH",
        "BUNDLE_PATH__SYSTEM",
        "BUNDLE_DISABLE_SHARED_GEMS",
    ];
    let previous: Vec<_> = keys.iter().map(|key| std::env::var_os(key)).collect();
    for key in keys {
        std::env::remove_var(key);
    }
    std::env::set_var("BUNDLE_USER_CONFIG", &global);
    let control = RubyCrawler::discover_bundle_stores(&root).await.stores;
    let mut cases = Vec::new();
    for key in ["BUNDLE_PATH__SYSTEM", "BUNDLE_DISABLE_SHARED_GEMS"] {
        for value in ["true", "false", ""] {
            std::env::set_var(key, value);
            cases.push((
                key,
                value,
                RubyCrawler::discover_bundle_stores(&root).await.stores,
            ));
        }
        std::env::remove_var(key);
    }
    // Restore the ambient state before any assertion can panic.
    for (key, value) in keys.into_iter().zip(previous) {
        match value {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
    }
    assert_eq!(control, vec![store]);
    for (key, value, stores) in cases {
        assert!(stores.is_empty(), "{key}={value:?}: {stores:?}");
    }
}

/// #915: a project that moved from `vendor/bundle` back to system gems
/// (`bundle config set --local path.system true`, or the env
/// `BUNDLE_PATH__SYSTEM=true`) still has the gitignored `vendor/bundle`.
/// Bundler loads the system copy, so the ambient discovery must crawl the
/// `gem env` home and not the leftover store.
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn path_system_crawls_gem_env_home_not_leftover_vendor_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("app");
    let leftover = root.join("vendor/bundle/ruby/3.3.0/gems");
    stage_gem(&leftover, "colorize", "0.8.1").await;
    std::fs::write(root.join("Gemfile"), "gem 'colorize', '0.8.1'\n").unwrap();
    std::fs::create_dir_all(root.join(".bundle")).unwrap();

    let gemdir = tmp.path().join("system-gem-home");
    let system_gems = gemdir.join("gems");
    let loaded_copy = stage_gem(&system_gems, "colorize", "0.8.1").await;
    let bin = tmp.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    install_fake_gem(&bin, &gemdir);

    let keys = [
        "BUNDLE_CONFIG",
        "BUNDLE_USER_CONFIG",
        "BUNDLE_USER_HOME",
        "BUNDLE_APP_CONFIG",
        "BUNDLE_IGNORE_CONFIG",
        "BUNDLE_PATH",
        "BUNDLE_PATH__SYSTEM",
        "BUNDLE_DISABLE_SHARED_GEMS",
        "HOME",
    ];
    let previous: Vec<_> = keys.iter().map(|key| std::env::var_os(key)).collect();
    for key in keys {
        std::env::remove_var(key);
    }
    std::env::set_var("HOME", tmp.path().join("home"));
    let crawler = RubyCrawler;
    let options = options_at(&root);
    let mut cases = Vec::new();
    for (label, config, env) in [
        ("control", "---\n", None),
        ("local", "---\nBUNDLE_PATH__SYSTEM: \"true\"\n", None),
        ("env", "---\n", Some("true")),
    ] {
        std::fs::write(root.join(".bundle/config"), config).unwrap();
        if let Some(value) = env {
            std::env::set_var("BUNDLE_PATH__SYSTEM", value);
        }
        let paths = with_path(&bin, || async { crawler.get_gem_paths(&options).await })
            .await
            .unwrap();
        std::env::remove_var("BUNDLE_PATH__SYSTEM");
        let mut found = Vec::new();
        for gems_dir in &paths {
            let hits = crawler
                .find_each_by_purl(gems_dir, &["pkg:gem/colorize@0.8.1".to_string()])
                .await;
            found.extend(hits.into_iter().flatten().map(|p| p.path));
        }
        cases.push((label, paths, found));
    }
    // Restore the ambient state before any assertion can panic.
    for (key, value) in keys.into_iter().zip(previous) {
        match value {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
    }

    for (label, paths, found) in cases {
        if label == "control" {
            // No setting: the historic leftover heuristic is unchanged.
            assert_eq!(paths, vec![leftover.clone()], "{label}");
        } else {
            assert_eq!(paths, vec![system_gems.clone()], "{label}");
            assert_eq!(found, vec![loaded_copy.clone()], "{label}");
        }
    }
}

/// #967: under `simulate_version 5` (Bundler 4.x) or
/// `default_install_uses_path` (2.x), with no path in any tier, `bundle
/// install` puts the project's gems in `<root>/.bundle/ruby/<abi>/gems`
/// and `bundle exec` loads them from there. The ambient discovery must
/// crawl that copy, and keep the `gem env` home (default gems) after it.
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn dot_bundle_base_path_crawls_the_loaded_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("app");
    let dot_bundle = root.join(".bundle/ruby/3.3.0/gems");
    let loaded_copy = stage_gem(&dot_bundle, "colorize", "0.8.1").await;
    std::fs::write(root.join("Gemfile"), "gem 'colorize', '0.8.1'\n").unwrap();

    let gemdir = tmp.path().join("system-gem-home");
    let system_gems = gemdir.join("gems");
    let system_copy = stage_gem(&system_gems, "colorize", "0.8.1").await;
    let bin = tmp.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    install_fake_gem(&bin, &gemdir);

    let keys = [
        "BUNDLE_CONFIG",
        "BUNDLE_USER_CONFIG",
        "BUNDLE_USER_HOME",
        "BUNDLE_APP_CONFIG",
        "BUNDLE_IGNORE_CONFIG",
        "BUNDLE_PATH",
        "BUNDLE_PATH__SYSTEM",
        "BUNDLE_DISABLE_SHARED_GEMS",
        "BUNDLE_SIMULATE_VERSION",
        "BUNDLE_DEFAULT_INSTALL_USES_PATH",
        "HOME",
    ];
    let previous: Vec<_> = keys.iter().map(std::env::var_os).collect();
    for key in keys {
        std::env::remove_var(key);
    }
    std::env::set_var("HOME", tmp.path().join("home"));
    let crawler = RubyCrawler;
    let options = options_at(&root);
    let mut cases = Vec::new();
    for (label, config, env) in [
        (
            "local simulate_version",
            Some("---\nBUNDLE_SIMULATE_VERSION: \"5\"\n"),
            None,
        ),
        (
            "local default_install_uses_path",
            Some("---\nBUNDLE_DEFAULT_INSTALL_USES_PATH: \"true\"\n"),
            None,
        ),
        (
            "env simulate_version",
            None,
            Some(("BUNDLE_SIMULATE_VERSION", "5")),
        ),
        (
            "env default_install_uses_path",
            None,
            Some(("BUNDLE_DEFAULT_INSTALL_USES_PATH", "true")),
        ),
    ] {
        match config {
            Some(config) => std::fs::write(root.join(".bundle/config"), config).unwrap(),
            None => {
                let _ = std::fs::remove_file(root.join(".bundle/config"));
            }
        }
        if let Some((key, value)) = env {
            std::env::set_var(key, value);
        }
        let paths = with_path(&bin, || async { crawler.get_gem_paths(&options).await })
            .await
            .unwrap();
        if let Some((key, _)) = env {
            std::env::remove_var(key);
        }
        let mut found = Vec::new();
        for gems_dir in &paths {
            let hits = crawler
                .find_each_by_purl(gems_dir, &["pkg:gem/colorize@0.8.1".to_string()])
                .await;
            found.extend(hits.into_iter().flatten().map(|p| p.path));
        }
        cases.push((label, paths, found));
    }
    // Restore the ambient state before any assertion can panic.
    for (key, value) in keys.into_iter().zip(previous) {
        match value {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
    }

    for (label, paths, found) in cases {
        assert_eq!(
            paths,
            vec![dot_bundle.clone(), system_gems.clone()],
            "{label}"
        );
        assert_eq!(
            found,
            vec![loaded_copy.clone(), system_copy.clone()],
            "{label}"
        );
    }
}

// ── global gem discovery ───────────────────────────────────────

#[tokio::test]
#[serial]
async fn global_gem_discovery_via_home_dotgem_layout() {
    let tmp = tempfile::tempdir().unwrap();
    // Build a ~/.gem/ruby/3.2.0/gems layout.
    let gems = tmp
        .path()
        .join(".gem")
        .join("ruby")
        .join("3.2.0")
        .join("gems");
    tokio::fs::create_dir_all(&gems).await.unwrap();

    let prev = std::env::var("HOME").ok();
    std::env::set_var("HOME", tmp.path());
    let crawler = RubyCrawler;
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: None,
    };
    let paths = crawler.get_gem_paths(&opts).await.unwrap();
    if let Some(v) = prev {
        std::env::set_var("HOME", v);
    }

    assert!(
        paths.iter().any(|p| p == &gems),
        "~/.gem/ruby/*/gems must be discovered; got {paths:?}"
    );
}

#[path = "common/mod.rs"]
mod common;

/// `scan_gem_dir` yields nothing when the gem path is unreadable
/// (`list_dir_entries` degrades to empty).
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_handles_unreadable_gem_dir() {
    if common::uid_is_root() {
        eprintln!("SKIP: chmod 000 is a no-op under root");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let gem_dir = tmp.path().join("blocked-gems");
    tokio::fs::create_dir(&gem_dir).await.unwrap();
    let _ = stage_gem(&gem_dir, "rails", "7.1.0").await;
    common::chmod_unreadable(&gem_dir);

    let crawler = RubyCrawler;
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: Some(gem_dir.clone()),
    };
    let result = crawler.crawl_all(&opts).await;
    common::chmod_readable(&gem_dir);

    assert!(result.is_empty(), "unreadable gem dir must yield empty");
}

/// `RubyCrawler::default()` should forward to `new()`.
#[test]
#[serial_test::parallel]
fn ruby_crawler_default_and_new_construct_cleanly() {
    let _a = RubyCrawler;
    let _b = RubyCrawler::new();
}

/// With a Gemfile present and `gem` not on PATH, the local-mode
/// `gem env gemdir` fallback must short-circuit cleanly
/// (run_gem_env returns None when the command runner yields no output). The
/// crawler then exits the if-block and returns an empty Vec.
#[tokio::test]
#[serial]
async fn get_gem_paths_local_gemfile_no_gem_binary_returns_empty() {
    let tmp = tempfile::tempdir().unwrap();
    tokio::fs::write(
        tmp.path().join("Gemfile"),
        b"source 'https://rubygems.org'\n",
    )
    .await
    .unwrap();

    let empty_path = tempfile::tempdir().unwrap();
    let prev = std::env::var("PATH").ok();
    std::env::set_var("PATH", empty_path.path());

    let crawler = RubyCrawler;
    // Hermetic seam: ambient BUNDLE_PATH/BUNDLE_APP_CONFIG must not add
    // install roots to this assertion.
    let paths = crawler
        .get_gem_paths_with_env(&options_at(tmp.path()), None, None, None, None)
        .await
        .unwrap();

    if let Some(v) = prev {
        std::env::set_var("PATH", v);
    } else {
        std::env::remove_var("PATH");
    }

    assert!(
        paths.is_empty(),
        "no gem binary + no vendor must yield empty"
    );
}

/// Global mode with `gem` not on PATH and HOME pointing at a tempdir
/// containing no gem layouts at all must yield an empty result. This
/// drives the `run_gem_env` Err arms for both `gemdir` and `gempath`,
/// and the fallback_globs loop's read_dir-Err arm for each candidate.
#[tokio::test]
#[serial]
async fn global_gem_discovery_no_binary_no_home_layout_returns_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_path = tempfile::tempdir().unwrap();

    let prev_path = std::env::var("PATH").ok();
    let prev_home = std::env::var("HOME").ok();
    std::env::set_var("PATH", empty_path.path());
    std::env::set_var("HOME", tmp.path());

    let crawler = RubyCrawler;
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: None,
    };
    let paths = crawler.get_gem_paths(&opts).await.unwrap();

    if let Some(v) = prev_path {
        std::env::set_var("PATH", v);
    } else {
        std::env::remove_var("PATH");
    }
    if let Some(v) = prev_home {
        std::env::set_var("HOME", v);
    } else {
        std::env::remove_var("HOME");
    }

    // The crawler also probes system paths like /usr/local/lib/ruby/gems;
    // those may or may not exist on the test host. The contract here is
    // that the crawler does not panic and returns *no* paths sourced from
    // HOME (which had nothing staged).
    assert!(
        paths.iter().all(|p| !p.starts_with(tmp.path())),
        "no HOME-derived path should be returned; got {paths:?}"
    );
}

/// `~/.rvm/gems/<set>/gems` layout — exercises the third fallback in
/// the rbenv/rvm/gem fallback_globs loop.
#[tokio::test]
#[serial]
async fn global_gem_discovery_via_rvm_layout() {
    let tmp = tempfile::tempdir().unwrap();
    let gems = tmp
        .path()
        .join(".rvm")
        .join("gems")
        .join("ruby-3.2.0")
        .join("gems");
    tokio::fs::create_dir_all(&gems).await.unwrap();

    let prev = std::env::var("HOME").ok();
    std::env::set_var("HOME", tmp.path());
    let crawler = RubyCrawler;
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: None,
    };
    let paths = crawler.get_gem_paths(&opts).await.unwrap();
    if let Some(v) = prev {
        std::env::set_var("HOME", v);
    }

    assert!(
        paths.iter().any(|p| p == &gems),
        "~/.rvm/gems/*/gems must be discovered; got {paths:?}"
    );
}

#[tokio::test]
#[serial]
async fn global_gem_discovery_via_rbenv_layout() {
    let tmp = tempfile::tempdir().unwrap();
    // Build a ~/.rbenv/versions/3.2.0/lib/ruby/gems/3.2.0/gems layout.
    let gems = tmp
        .path()
        .join(".rbenv")
        .join("versions")
        .join("3.2.0")
        .join("lib")
        .join("ruby")
        .join("gems")
        .join("3.2.0")
        .join("gems");
    tokio::fs::create_dir_all(&gems).await.unwrap();

    let prev = std::env::var("HOME").ok();
    std::env::set_var("HOME", tmp.path());
    let crawler = RubyCrawler;
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: None,
    };
    let paths = crawler.get_gem_paths(&opts).await.unwrap();
    if let Some(v) = prev {
        std::env::set_var("HOME", v);
    }

    assert!(
        paths.iter().any(|p| p == &gems),
        "~/.rbenv/versions/*/lib/ruby/gems/*/gems must be discovered; got {paths:?}"
    );
}

/// #952: `BUNDLE_GEMFILE=gemfiles/alt.gemfile` (the Appraisal / CI-matrix
/// layout) moves `Bundler.root` to `gemfiles/`. Bundler then reads
/// `gemfiles/.bundle/config` and resolves a relative bundle path, from
/// that config or from the env `BUNDLE_PATH`, against `gemfiles/`, so
/// `bundle install` puts the loaded copy in `gemfiles/vendor/bundle`.
/// The same holds when the project's own `.bundle/config` names the
/// gemfile. Discovery must crawl that copy as the project's store (so
/// apply patches it), and `vex` must treat the `gem env` home as one
/// Bundler never loads, rather than attest its patched copy.
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn moved_bundle_gemfile_root_crawls_the_loaded_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("app");
    std::fs::create_dir_all(root.join("gemfiles")).unwrap();
    let gemfile = "source \"https://rubygems.org\"\ngem \"colorize\", \"0.8.1\"\n";
    std::fs::write(root.join("Gemfile"), gemfile).unwrap();
    std::fs::write(root.join("gemfiles/alt.gemfile"), gemfile).unwrap();
    let loaded_store = root.join("gemfiles/vendor/bundle/ruby/3.3.0/gems");
    let loaded_copy = stage_gem(&loaded_store, "colorize", "0.8.1").await;

    let gemdir = tmp.path().join("system-gem-home");
    let system_gems = gemdir.join("gems");
    stage_gem(&system_gems, "colorize", "0.8.1").await;
    let bin = tmp.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    install_fake_gem(&bin, &gemdir);

    let keys = [
        "BUNDLE_CONFIG",
        "BUNDLE_USER_CONFIG",
        "BUNDLE_USER_HOME",
        "BUNDLE_APP_CONFIG",
        "BUNDLE_IGNORE_CONFIG",
        "BUNDLE_GEMFILE",
        "BUNDLE_LOCKFILE",
        "BUNDLE_PATH",
        "BUNDLE_PATH__SYSTEM",
        "BUNDLE_DISABLE_SHARED_GEMS",
        "HOME",
    ];
    let previous: Vec<_> = keys.iter().map(|key| std::env::var_os(key)).collect();
    for key in keys {
        std::env::remove_var(key);
    }
    std::env::set_var("HOME", tmp.path().join("home"));
    let crawler = RubyCrawler;
    let options = options_at(&root);
    let alt = root.join("gemfiles/alt.gemfile");
    let mut cases = Vec::new();
    // (label, project .bundle/config, gemfiles/.bundle/config,
    //  env BUNDLE_GEMFILE, env BUNDLE_PATH)
    let variants: [(
        &str,
        Option<String>,
        Option<&str>,
        Option<&Path>,
        Option<&str>,
    ); 4] = [
        (
            "env gemfile, root config path",
            None,
            Some("---\nBUNDLE_PATH: \"vendor/bundle\"\n"),
            Some(alt.as_path()),
            None,
        ),
        (
            "env gemfile, env path",
            None,
            None,
            Some(Path::new("gemfiles/alt.gemfile")),
            Some("vendor/bundle"),
        ),
        (
            "app config gemfile, root config path",
            Some("---\nBUNDLE_GEMFILE: \"gemfiles/alt.gemfile\"\n".to_string()),
            Some("---\nBUNDLE_PATH: \"vendor/bundle\"\n"),
            None,
            None,
        ),
        (
            "app config gemfile, env path",
            Some(format!("---\nBUNDLE_GEMFILE: \"{}\"\n", alt.display())),
            None,
            None,
            Some("vendor/bundle"),
        ),
    ];
    for (label, app_config, root_config, gemfile_env, path_env) in variants {
        for (dir, text) in [
            (root.join(".bundle"), app_config.as_deref()),
            (root.join("gemfiles/.bundle"), root_config),
        ] {
            let _ = std::fs::remove_dir_all(&dir);
            if let Some(text) = text {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join("config"), text).unwrap();
            }
        }
        if let Some(value) = gemfile_env {
            std::env::set_var("BUNDLE_GEMFILE", value);
        }
        if let Some(value) = path_env {
            std::env::set_var("BUNDLE_PATH", value);
        }
        let stores = RubyCrawler::discover_bundle_stores(&root).await.stores;
        let paths = with_path(&bin, || async { crawler.get_gem_paths(&options).await })
            .await
            .unwrap();
        let unused = with_path(&bin, || async {
            crawler.bundler_unused_system_gem_homes(&options).await
        })
        .await;
        std::env::remove_var("BUNDLE_GEMFILE");
        std::env::remove_var("BUNDLE_PATH");
        let mut found = Vec::new();
        for gems_dir in &paths {
            let hits = crawler
                .find_each_by_purl(gems_dir, &["pkg:gem/colorize@0.8.1".to_string()])
                .await;
            found.extend(hits.into_iter().flatten().map(|p| p.path));
        }
        cases.push((label, stores, found, unused));
    }
    // Restore the ambient state before any assertion can panic.
    for (key, value) in keys.into_iter().zip(previous) {
        match value {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
    }

    let previous: Vec<_> = keys.iter().map(|key| std::env::var_os(key)).collect();
    for key in keys {
        std::env::remove_var(key);
    }
    std::env::set_var("HOME", tmp.path().join("home"));
    let non_ruby = tmp.path().join("frontend");
    std::fs::create_dir_all(&non_ruby).unwrap();
    // `gemfiles/.bundle/config` recording `../vendor/bundle` installs back
    // in the project's own `vendor/bundle`: still inside the project, so
    // not refused by the containment guard.
    let climbing_store = root.join("vendor/bundle/ruby/3.3.0/gems");
    let climbing_copy = stage_gem(&climbing_store, "colorize", "0.8.1").await;
    std::fs::remove_dir_all(root.join(".bundle")).ok();
    std::fs::remove_dir_all(root.join("gemfiles/vendor")).unwrap();
    std::fs::create_dir_all(root.join("gemfiles/.bundle")).unwrap();
    std::fs::write(
        root.join("gemfiles/.bundle/config"),
        "---\nBUNDLE_PATH: \"../vendor/bundle\"\n",
    )
    .unwrap();
    std::env::set_var("BUNDLE_GEMFILE", &alt);
    let climbing = RubyCrawler::discover_bundle_stores(&root).await;
    // The same project spelled with a `..` (`--cwd app/gemfiles/..`).
    let climbing_dotdot = RubyCrawler::discover_bundle_stores(&root.join("gemfiles/..")).await;
    // A machine-wide BUNDLE_GEMFILE export does not make a directory with
    // no Gemfile a Ruby project.
    let foreign = RubyCrawler::discover_bundle_stores(&non_ruby).await;
    std::env::remove_var("BUNDLE_GEMFILE");
    for (key, value) in keys.into_iter().zip(previous) {
        match value {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
    }
    assert_eq!(climbing.stores, vec![climbing_store.clone()]);
    assert_eq!(climbing.skipped_config_path, None);
    assert_eq!(climbing_dotdot.stores, vec![climbing_store.clone()]);
    assert_eq!(climbing_dotdot.skipped_config_path, None);
    assert!(climbing_copy.is_dir());
    assert_eq!(foreign.bundler_root, None);
    assert!(foreign.stores.is_empty(), "{:?}", foreign.stores);

    for (label, stores, found, unused) in cases {
        assert_eq!(stores, vec![loaded_store.clone()], "{label}");
        // The loaded copy is found first, as the primary store's copy.
        assert_eq!(found.first(), Some(&loaded_copy), "{label}: {found:?}");
        assert_eq!(unused, vec![system_gems.clone()], "{label}");
    }
}

/// A gemrc that sets `gemhome` (or `gempath`) moves the directories the
/// `gem` command works on, and nothing else: Ruby and Bundler never read
/// those keys, so `require` and `bundle exec` still load from `Gem.dir`
/// and `Gem.path`. The project's gems must be looked up there, and the
/// gemrc's directory, which the project loads nothing from, must not be
/// read in their place (#2317). Global mode asks the same question.
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn get_gem_paths_reads_rubys_gem_dirs_not_the_gemrcs() {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("Gemfile"), "source 'https://rubygems.org'\n").unwrap();

    // Where the gemrc sends `gem install`; it holds the gem too.
    let gemrc_home = tmp.path().join("gemrc-home");
    stage_gem(&gemrc_home.join("gems"), "colorize", "1.1.0").await;
    // Ruby's own: the default directory and the user directory.
    let default_dir = tmp.path().join("default");
    let user_dir = tmp.path().join("user");
    let default_copy = stage_gem(&default_dir.join("gems"), "colorize", "1.1.0").await;
    let user_copy = stage_gem(&user_dir.join("gems"), "multi_json", "1.15.0").await;
    let gempath = std::env::join_paths([&user_dir, &default_dir]).unwrap();

    let bin = tempfile::tempdir().unwrap();
    install_fake_gem_with_gemrc(
        bin.path(),
        &gemrc_home,
        &default_dir,
        gempath.to_str().unwrap(),
    );

    let (local, global, found) = with_path(bin.path(), || async {
        let crawler = RubyCrawler;
        let local = crawler
            .get_gem_paths_with_env(&options_at(&project), None, None, None, None)
            .await
            .unwrap();
        let global = crawler
            .get_gem_paths(&CrawlerOptions {
                global: true,
                ..options_at(&project)
            })
            .await
            .unwrap();
        let purls = vec![
            "pkg:gem/colorize@1.1.0".to_string(),
            "pkg:gem/multi_json@1.15.0".to_string(),
        ];
        let mut found = Vec::new();
        for gems_dir in &local {
            let hits = crawler.find_by_purls(gems_dir, &purls).await.unwrap();
            found.extend(hits.into_values().map(|package| package.path));
        }
        found.sort();
        (local, global, found)
    })
    .await;

    let rubys = vec![default_dir.join("gems"), user_dir.join("gems")];
    assert_eq!(
        local, rubys,
        "a project's gems are in Ruby's `Gem.dir` and `Gem.path`"
    );
    for dir in &rubys {
        assert!(
            global.contains(dir),
            "global mode must read {dir:?}: {global:?}"
        );
    }
    assert!(
        !global.contains(&gemrc_home.join("gems")),
        "the gemrc's directory is not one Ruby loads from: {global:?}"
    );
    let mut loaded = vec![default_copy, user_copy];
    loaded.sort();
    assert_eq!(found, loaded, "only the copies Ruby loads are found");
}

/// A `gem` that does not take `--norc` (it exits non-zero, as on an
/// option it does not know) still answers the plain question, and that
/// answer is used: the project's gems are found as they were before the
/// flag was passed (#2317).
#[cfg(unix)]
#[tokio::test]
#[serial]
async fn get_gem_paths_asks_a_gem_without_norc_the_plain_question() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("Gemfile"), "source 'https://rubygems.org'\n").unwrap();
    let home = tmp.path().join("home");
    stage_gem(&home.join("gems"), "colorize", "1.1.0").await;

    let bin = tempfile::tempdir().unwrap();
    let gem = bin.path().join("gem");
    std::fs::write(
        &gem,
        format!(
            "#!/bin/sh\n\
             for arg in \"$@\"; do\n\
             if [ \"$arg\" = --norc ]; then echo 'invalid option: --norc' >&2; exit 1; fi\n\
             done\n\
             if [ \"$1\" = env ] && [ \"$2\" = gemdir ]; then printf '%s\\n' \"{}\"; exit 0; fi\n\
             exit 1\n",
            home.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&gem, std::fs::Permissions::from_mode(0o755)).unwrap();

    let paths = with_path(bin.path(), || async {
        RubyCrawler
            .get_gem_paths_with_env(&options_at(&project), None, None, None, None)
            .await
            .unwrap()
    })
    .await;
    assert_eq!(paths, vec![home.join("gems")]);
}

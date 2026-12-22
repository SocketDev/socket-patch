use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::types::{CrawledPackage, CrawlerOptions};
use crate::patch::path_safety;
use crate::utils::fs::{entry_is_dir, home_dir, is_dir, is_file, list_dir_entries, run_blocking};
use crate::utils::process::{env_key_in, CommandRunner, EnvKey, ProbeRunner};
use crate::utils::relpath::normalize_lexically;
use crate::vendor::lock_inventory::ProjectView;

/// Ruby/RubyGems ecosystem crawler for discovering gems in Bundler vendor
/// directories or global gem installation paths.
pub struct RubyCrawler;

impl RubyCrawler {
    /// Create a new `RubyCrawler`.
    pub fn new() -> Self {
        Self
    }

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    /// Get gem installation paths based on options.
    ///
    /// In local mode, probes the project's Bundler install roots in
    /// bundler's own precedence order — the app config file's
    /// `BUNDLE_PATH:` (`bundle config set --local path`), then the
    /// `BUNDLE_PATH` env var, then the default `vendor/bundle` — each in
    /// both the scoped `<root>/<engine>/<abi>/gems/` and flat
    /// `<root>/gems/` layouts. When the default `vendor/bundle` root holds
    /// a store (a deployment-style install), those stores are the whole
    /// answer; otherwise, if the cwd holds a Bundler manifest or lockfile,
    /// the gem homes `gem env` reports are appended (deduped) — default
    /// gems (json, uri, …) never live in a bundle path, so an
    /// env/config-rooted project still needs them.
    ///
    /// In global mode, queries `gem env gemdir` and `gem env gempath`, plus
    /// well-known fallback paths for rbenv, rvm, Homebrew, and system Ruby.
    pub async fn get_gem_paths(
        &self,
        options: &CrawlerOptions,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        Ok(Self::gem_paths_and_discovery(
            options,
            bundle_env("BUNDLE_GEMFILE").as_deref(),
            bundle_env("BUNDLE_PATH").as_deref(),
            &BundlerEnvPathFlags::ambient(),
            bundle_env("BUNDLE_APP_CONFIG").as_deref(),
            ambient_home().as_deref(),
            ambient_global_config_unless_ignored(&options.cwd).as_deref(),
            bundler_ignores_config(),
        )
        .await
        .0)
    }

    /// [`Self::get_gem_paths`] with the ambient `BUNDLE_PATH` /
    /// `BUNDLE_APP_CONFIG` / home environment and the global bundler config
    /// file ([`bundler_global_config_file`]) passed explicitly, so tests
    /// stay hermetic on machines where bundler is configured. (`gem env`
    /// still shells out; PATH-swapping tests keep covering that seam.)
    pub async fn get_gem_paths_with_env(
        &self,
        options: &CrawlerOptions,
        bundle_path_env: Option<&OsStr>,
        app_config_env: Option<&OsStr>,
        home_env: Option<&OsStr>,
        global_config: Option<&Path>,
    ) -> Result<Vec<PathBuf>, std::io::Error> {
        Ok(Self::gem_paths_and_discovery(
            options,
            None,
            bundle_path_env,
            &BundlerEnvPathFlags::default(),
            app_config_env,
            home_env,
            global_config,
            false,
        )
        .await
        .0)
    }

    /// The gem paths plus the local-mode bundle-store discovery they came
    /// from (`None` in global / `--global-prefix` mode, which never probes
    /// the Bundler roots), so a caller that needs the discovery's advisories
    /// (`skipped_config_path`) does not probe the roots a second time.
    #[allow(clippy::too_many_arguments)]
    async fn gem_paths_and_discovery(
        options: &CrawlerOptions,
        gemfile_env: Option<&OsStr>,
        bundle_path_env: Option<&OsStr>,
        env_flags: &BundlerEnvPathFlags,
        app_config_env: Option<&OsStr>,
        home_env: Option<&OsStr>,
        global_config: Option<&Path>,
        ignore_config: bool,
    ) -> (Vec<PathBuf>, Option<BundleStoreDiscovery>) {
        if options.global || options.global_prefix.is_some() {
            if let Some(ref custom) = options.global_prefix {
                return (vec![custom.clone()], None);
            }
            return (Self::get_global_gem_paths().await, None);
        }

        // Local mode: probe the Bundler install roots first.
        let discovery = Self::discover_bundle_stores_impl(
            &options.cwd,
            gemfile_env,
            bundle_path_env,
            env_flags,
            app_config_env,
            home_env,
            global_config,
            ignore_config,
        )
        .await;
        let mut paths = discovery.stores.clone();
        // Not the project's, and listed all the same: see
        // [`BundleStoreDiscovery::shadowed_env_stores`].
        paths.extend(discovery.shadowed_env_stores.iter().cloned());

        // Historic early-return, kept ONLY for the implicit project-local
        // `vendor/bundle` probe: a deployment-style install is the
        // project's one gem source, so the ambient gem homes don't apply.
        // Stores found via an env/config root do NOT suppress the fallback
        // below: default gems (json, uri, …) never live in a bundle path
        // — they ship with ruby in the DEFAULT/system gem homes — so an
        // env-`BUNDLE_PATH` project still needs the `gem env` homes to see
        // them (the explicit-roots feature briefly suppressed that
        // pre-existing fallback).
        //
        // Otherwise only consult the installed gem homes if this looks like
        // a Ruby project. A non-deployment `bundle install` puts the
        // project's gems in the ambient gem homes, so every home `gem env`
        // reports counts — not just `gemdir`: bundler resolves from all of
        // `Gem.path`, and a gem the project loads routinely lives in a
        // non-`gemdir` home (rvm keeps shared gems in the `@global` gemset;
        // `--user-install` puts them under `~/.gem`/`$XDG_DATA_HOME`).
        if !discovery.default_root_has_stores && Self::has_bundler_manifest(&options.cwd).await {
            let mut seen: HashSet<PathBuf> = paths.iter().cloned().collect();
            for gems_dir in Self::gem_env_gems_dirs(ProbeRunner::project(&options.cwd)).await {
                if seen.insert(gems_dir.clone()) {
                    paths.push(gems_dir);
                }
            }
        }

        (paths, Some(discovery))
    }

    /// Crawl all discovered gem paths and return every package found.
    pub async fn crawl_all(&self, options: &CrawlerOptions) -> Vec<CrawledPackage> {
        self.crawl_all_with_discovery(options).await.0
    }

    /// [`Self::crawl_all`] plus the bundle-store discovery the local-mode
    /// crawl consulted (`None` in global / `--global-prefix` mode), so the
    /// CLI can surface its `skipped_config_path` advisory without probing
    /// the Bundler roots again.
    pub async fn crawl_all_with_discovery(
        &self,
        options: &CrawlerOptions,
    ) -> (Vec<CrawledPackage>, Option<BundleStoreDiscovery>) {
        self.crawl_all_with_env(
            options,
            bundle_env("BUNDLE_GEMFILE").as_deref(),
            bundle_env("BUNDLE_PATH").as_deref(),
            &BundlerEnvPathFlags::ambient(),
            bundle_env("BUNDLE_APP_CONFIG").as_deref(),
            ambient_home().as_deref(),
            ambient_global_config_unless_ignored(&options.cwd).as_deref(),
            bundler_ignores_config(),
        )
        .await
    }

    /// [`Self::crawl_all_with_discovery`] against an explicit Bundler
    /// environment instead of the process env and home folder, so unit
    /// tests can crawl without a developer's `BUNDLE_*` exports or
    /// `~/.bundle/config` changing the result (#1919).
    #[allow(clippy::too_many_arguments)]
    async fn crawl_all_with_env(
        &self,
        options: &CrawlerOptions,
        gemfile_env: Option<&OsStr>,
        bundle_path_env: Option<&OsStr>,
        env_flags: &BundlerEnvPathFlags,
        app_config_env: Option<&OsStr>,
        home_env: Option<&OsStr>,
        global_config: Option<&Path>,
        ignore_config: bool,
    ) -> (Vec<CrawledPackage>, Option<BundleStoreDiscovery>) {
        let mut packages = Vec::new();
        let mut seen = HashSet::new();

        let (gem_paths, discovery) = Self::gem_paths_and_discovery(
            options,
            gemfile_env,
            bundle_path_env,
            env_flags,
            app_config_env,
            home_env,
            global_config,
            ignore_config,
        )
        .await;

        for gem_path in &gem_paths {
            let found = self.scan_gem_dir(gem_path, &mut seen).await;
            packages.extend(found);
        }

        (packages, discovery)
    }

    /// Find specific packages by PURL inside a single gem directory.
    ///
    /// Gem directories follow the `<name>-<version>` pattern. Each PURL
    /// maps to its highest-precedence copy (see `locate_gem_dirs_sync`);
    /// [`Self::find_all_by_purls`] returns every copy.
    pub async fn find_by_purls(
        &self,
        gem_path: &Path,
        purls: &[String],
    ) -> Result<HashMap<String, CrawledPackage>, std::io::Error> {
        Ok(self
            .find_all_by_purls(gem_path, purls)
            .await?
            .into_iter()
            .filter_map(|(purl, copies)| copies.into_iter().next().map(|pkg| (purl, pkg)))
            .collect())
    }

    /// [`Self::find_by_purls`], keeping EVERY installed copy of each PURL in
    /// `gem_path`: the ruby-platform `<name>-<version>/` dir first, then
    /// each `<name>-<version>-<platform>/` sibling. One gem home can hold
    /// both builds of a version (`gem install --platform ruby`, or a
    /// project toggling `force_ruby_platform`), and RubyGems loads the
    /// platform one, so a writer or checker that sees only the first copy
    /// patches or attests the copy nothing loads (#1092).
    pub async fn find_all_by_purls(
        &self,
        gem_path: &Path,
        purls: &[String],
    ) -> Result<HashMap<String, Vec<CrawledPackage>>, std::io::Error> {
        let gem_path = gem_path.to_path_buf();
        let purls = purls.to_vec();
        Ok(crate::utils::fs::run_blocking(move || {
            // `gem_path`'s entry names, listed at most once per call (on the
            // first PURL whose platform dirs are looked for).
            let mut names: Option<Vec<String>> = None;
            let mut result: HashMap<String, Vec<CrawledPackage>> = HashMap::new();
            for purl in &purls {
                let Some((name, version)) = crate::utils::purl::parse_gem_purl(purl) else {
                    continue;
                };
                let (name, version) = (name.as_ref(), version.as_ref());
                // SECURITY: name/version come straight from the (untrusted)
                // manifest PURL and are formatted into a `<name>-<version>`
                // dir name joined onto `gem_path` below. A real gem
                // coordinate is a single path segment, so reject any that
                // could traverse out of the gem root (`..`/`.`, a separator,
                // an absolute path, NUL). `verify_gem_at_path` only checks
                // for `lib/`/`.gemspec` (in the dir, or the home's
                // `specifications/`) and gems patch in place, so fail
                // closed here — same as the deno/go/maven/npm/nuget guards.
                if !path_safety::is_safe_name_version(name, version) {
                    continue;
                }
                // The purl is the base PURL (qualifiers stripped upstream).
                // Resolve it to every installed gem dir, plain or carrying
                // a `-<platform>` suffix.
                let copies: Vec<CrawledPackage> =
                    locate_gem_dirs_sync(&gem_path, name, version, &mut names)
                        .into_iter()
                        .map(|gem_dir| CrawledPackage {
                            name: name.to_string(),
                            version: version.to_string(),
                            namespace: None,
                            purl: purl.clone(),
                            path: gem_dir,
                        })
                        .collect();
                if !copies.is_empty() {
                    result.insert(purl.clone(), copies);
                }
            }
            result
        })
        .await)
    }

    // ------------------------------------------------------------------
    // Private helpers
    // ------------------------------------------------------------------

    /// Whether `cwd` holds a Bundler manifest or lockfile.
    ///
    /// Bundler accepts two spellings of the pair — the usual
    /// `Gemfile`/`Gemfile.lock` and the alternate `gems.rb`/`gems.locked`
    /// (`Bundler::SharedHelpers.default_gemfile`). Both count: gating on
    /// `Gemfile` alone left a `gems.rb` project with a non-deployment
    /// `bundle install` undiscoverable, so `apply` silently found zero gems.
    async fn has_bundler_manifest(cwd: &Path) -> bool {
        for name in ["Gemfile", "Gemfile.lock", "gems.rb", "gems.locked"] {
            if tokio::fs::metadata(cwd.join(name)).await.is_ok() {
                return true;
            }
        }
        false
    }

    /// The gem homes `gem env` reports with no gemrc applied
    /// ([`Self::run_gem_env`]), each mapped to its `gems/` subdirectory:
    /// `gemdir` (Ruby's `Gem.dir`, the active `GEM_HOME`) first, then
    /// every `gempath` (`Gem.path`, `GEM_PATH`) entry. Non-existent homes and duplicates are
    /// dropped, so the result is the deduped set of installed-gem roots in
    /// RubyGems' own precedence order.
    ///
    /// The two `gem env` subprocesses run concurrently (each is one
    /// ruby boot), once per process ([`Self::gem_env_homes`]); their
    /// answers are consumed in the fixed order above. The directory probes
    /// are re-run on every call.
    ///
    /// `runner` says where `gem` runs: the project (`--cwd`) for a
    /// project's gems, so an rbenv / asdf shim follows that project's
    /// `.ruby-version`, and the neutral directory under `--global`, so no
    /// project's files pick the Ruby a global scan covers.
    async fn gem_env_gems_dirs(runner: ProbeRunner) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        let mut seen = HashSet::new();

        let (gemdir, gempath) = Self::gem_env_homes(runner).await;

        if let Some(gemdir) = gemdir {
            let gems_path = PathBuf::from(gemdir).join("gems");
            if is_dir(&gems_path).await && seen.insert(gems_path.clone()) {
                paths.push(gems_path);
            }
        }

        // `gem env gempath` lists several gem homes separated by the OS path
        // separator (`:` on Unix, `;` on Windows). Splitting on a hardcoded
        // `:` shreds Windows drive-letter paths (`C:\Ruby\...;D:\...`) into
        // `["C", "\Ruby\...;D", "\..."]`, so defer to `split_paths`, which
        // honors the platform separator — same as the Go crawler's GOPATH.
        if let Some(gempath) = gempath {
            for gems_path in gem_homes_to_gems_dirs(&gempath) {
                if is_dir(&gems_path).await && seen.insert(gems_path.clone()) {
                    paths.push(gems_path);
                }
            }
        }

        paths
    }

    /// Find installed-gem `gems/` directories under the project's Bundler
    /// install roots.
    ///
    /// Reads the ambient `BUNDLE_PATH`/`BUNDLE_APP_CONFIG`/home
    /// environment; the `_with_env` variant takes them as parameters so
    /// tests stay hermetic. Production flows go through
    /// [`Self::get_gem_paths`] → [`Self::discover_bundle_stores_impl`];
    /// these two are the unit-test seam pinning the store list shape.
    #[cfg(test)]
    async fn get_vendor_bundle_paths(cwd: &Path) -> Vec<PathBuf> {
        Self::discover_bundle_stores(cwd).await.stores
    }

    /// [`Self::discover_bundle_stores_with_env`], flattened to just the
    /// store list (the historical shape most tests pin).
    #[cfg(test)]
    async fn get_vendor_bundle_paths_with_env(
        cwd: &Path,
        bundle_path_env: Option<&OsStr>,
        app_config_env: Option<&OsStr>,
    ) -> Vec<PathBuf> {
        Self::discover_bundle_stores_with_env(cwd, bundle_path_env, app_config_env, None, None)
            .await
            .stores
    }

    /// The bundler install roots, probed in bundler's own precedence order
    /// (local config beats env beats default — `Bundler::Settings`):
    ///
    /// 1. the `BUNDLE_PATH:` entry of the app config file
    ///    (`$BUNDLE_APP_CONFIG/config`, else `<cwd>/.bundle/config`) — what
    ///    `bundle config set --local path <dir>` records. SECURITY: this
    ///    file is typically committed, i.e. attacker-authored input, and
    ///    the root becomes a scan/apply WRITE target — so a value that
    ///    resolves outside the project root is skipped with a warning (see
    ///    [`resolve_config_bundle_path`]). `BUNDLE_PATH__SYSTEM: "true"`
    ///    makes bundler ignore the recorded path, so it is dropped too
    ///    (see [`parse_bundle_config_path`]).
    /// 2. `$BUNDLE_PATH` — bundler's explicit install root (a relative
    ///    value resolves against the project root, matching
    ///    `Bundler.bundle_path`; a leading `~` expands against home).
    ///    Trusted as-is: it is the user's own environment. Not a root
    ///    when root 1 is set and names another directory: the app config
    ///    shadows it (#2531).
    /// 3. `<cwd>/bundle` when it holds `bundler/setup.rb` — the tree
    ///    `bundle install --standalone` writes and the app loads through
    ///    that script. Bundler 2 also recorded it as `BUNDLE_PATH:
    ///    "bundle"` (root 1), but bundler 4 no longer remembers CLI flags
    ///    and writes no config at all, so the marker is the only trace
    ///    (#796). It counts as an explicit root, like the recorded path it
    ///    replaces: the `gem env` fallback stays on for the default gems.
    /// 4. the `BUNDLE_PATH:` entry of the global config file
    ///    ([`bundler_global_config_file`], what `bundle config set --global
    ///    path <dir>` records) — resolved like the env var, and trusted
    ///    like it: it is the user's own machine state, not project input.
    /// 5. `<cwd>/vendor/bundle` — the default deployment/`--path` location.
    ///
    /// The explicit roots can point anywhere (a machine-wide `BUNDLE_PATH`
    /// export must not pull another project's gem store into a non-Ruby
    /// scan), so they only count when `cwd` holds a Bundler manifest — the
    /// same "looks like a Ruby project" gate the `gem env` fallback uses in
    /// [`Self::get_gem_paths`]. The implicit `vendor/bundle` probe stays
    /// ungated, as it always was.
    ///
    /// Each root is probed in BOTH layouts bundler produces (see
    /// [`Self::bundle_root_gems_dirs`]), and roots plus discovered `gems/`
    /// dirs are lexically normalized and deduped so a root reachable two
    /// ways (e.g. `BUNDLE_PATH` naming `vendor/bundle`, or spelling it
    /// `vendor/x/../bundle`) is not scanned — or patched — twice.
    ///
    /// With `ignore_config` (`BUNDLE_IGNORE_CONFIG`, see
    /// [`bundler_ignores_config`]) bundler reads no config file, so the app
    /// config's `BUNDLE_PATH` is neither a root nor a refused root, and it
    /// shadows nothing. (Callers already drop `global_config` then.)
    #[allow(clippy::too_many_arguments)]
    async fn discover_bundle_stores_impl(
        cwd: &Path,
        gemfile_env: Option<&OsStr>,
        bundle_path_env: Option<&OsStr>,
        env_flags: &BundlerEnvPathFlags,
        app_config_env: Option<&OsStr>,
        home_env: Option<&OsStr>,
        global_config: Option<&Path>,
        ignore_config: bool,
    ) -> BundleStoreDiscovery {
        let home = home_env.map(Path::new);
        // Every root below is relative to `Bundler.root`, which a
        // `BUNDLE_GEMFILE` naming a gemfile in another directory moves
        // there (#952): the app config, a relative `BUNDLE_PATH`, the
        // standalone and default stores all follow it. Only for a Ruby
        // project, like every explicit root: a machine-wide
        // `BUNDLE_GEMFILE` export must not pull another project's stores
        // into a non-Ruby scan.
        let has_manifest = Self::has_bundler_manifest(cwd).await;
        let bundler_root = if has_manifest {
            bundler_moved_root(
                cwd,
                BundlerEnv {
                    gemfile: gemfile_env,
                    lockfile: None,
                    app_config: app_config_env,
                    ignore_config,
                    global_config,
                },
                home,
            )
            .await
        } else {
            None
        };
        // The app config's `BUNDLE_PATH` stays contained in the project
        // even when it resolves against a moved root inside it
        // (`gemfiles/` recording `../vendor/bundle`). A root the user's
        // own environment moved outside the project bounds it instead.
        let containment = match &bundler_root {
            Some(root)
                if !std::path::absolute(cwd)
                    .ok()
                    .and_then(|p| normalize_lexically(&p))
                    .is_some_and(|p| root.starts_with(p)) =>
            {
                root.clone()
            }
            _ => cwd.to_path_buf(),
        };
        let cwd = bundler_root.as_deref().unwrap_or(cwd);
        let default_root = cwd.join("vendor").join("bundle");
        let default_root = normalize_lexically(&default_root).unwrap_or(default_root);

        // A truthy `path.system` or a falsy `disable_shared_gems` (#1931)
        // in the tier Bundler reads sends it to the system gem home
        // ([`BundlerPathSettings::uses_system_gems`]), which ignores every
        // bundle path: the env
        // `BUNDLE_PATH` it shadows (or that sits in the same tier) and the
        // default `vendor/bundle`. A leftover store there must not be
        // crawled, nor switch off the `gem env` homes where the loaded
        // copy lives (#915). Gated like the explicit roots: config only
        // counts for a Ruby project. (A recorded local path never coexists
        // with it: [`parse_bundle_config_path`] already drops it.)
        let path_tier = if has_manifest {
            BundlerPathTiers {
                local: read_app_config(cwd, app_config_env, ignore_config).await,
                env: env_flags.tier(bundle_path_env),
                global: read_global_config(global_config, ignore_config).await,
            }
            .deciding()
        } else {
            None
        };
        let uses_system_gems = path_tier
            .as_ref()
            .is_some_and(|(_, tier)| tier.uses_system_gems());

        let mut roots: Vec<PathBuf> = Vec::new();
        let mut skipped_config_path = None;
        let mut skipped_config_root = None;
        // The install root the app config's `path` names, refused or not.
        let mut config_root: Option<PathBuf> = None;
        let mut shadowed_env_root = None;
        if has_manifest {
            if let Some(value) =
                Self::app_config_bundle_path(cwd, app_config_env, ignore_config, home).await
            {
                let contained = match &bundler_root {
                    None => resolve_config_bundle_path(cwd, &value, home),
                    Some(_) => resolve_bundle_path(cwd, Path::new(&value), home)
                        .to_str()
                        .and_then(|moved| resolve_config_bundle_path(&containment, moved, home)),
                };
                match contained {
                    Some(root) => {
                        config_root = Some(root.clone());
                        roots.push(root);
                    }
                    // Refused by the containment guard. Recorded — not
                    // printed: the crawler has no --silent/--json context,
                    // so the CLI surfaces it (see
                    // [`config_path_ignored_warning`]). The resolved root is
                    // kept too, for READ-ONLY verification only (see
                    // [`Self::verification_only_gem_paths`]).
                    None => {
                        skipped_config_root =
                            Some(resolve_bundle_path(cwd, Path::new(&value), home));
                        config_root = skipped_config_root.clone();
                        skipped_config_path = Some(value);
                    }
                }
            }
            // An app config `path` shadows the env `BUNDLE_PATH`: Bundler
            // reads the local tier first, in every release, and the gem
            // home the environment names is then one this project never
            // loads (a Docker image's `ENV BUNDLE_PATH=/gems` under
            // `bundle config set --local path vendor/bundle`). As a store
            // its upstream copy fails `vex` and the hosted stale-install
            // check for good, and agent `apply` writes a home that only
            // other projects load (#2531). It is kept apart instead, as a
            // home the project does not use.
            //
            // Only a `path` shadows it here. A local `path.system` or
            // `disable_shared_gems` alone also does on Bundler 2.1 and
            // later, but not before, and a root dropped by mistake is a
            // copy Bundler loads that nothing patches or judges.
            //
            // An env value naming the config's own root is that root: it
            // is how the user vouches for a config path the containment
            // guard refused ([`config_path_ignored_warning`]).
            if let Some(root) = bundle_path_env
                .filter(|v| !v.is_empty() && !uses_system_gems)
                .map(|v| resolve_bundle_path(cwd, Path::new(v), home))
            {
                match &config_root {
                    Some(config) if !is_same_root(config, &root) => shadowed_env_root = Some(root),
                    _ => roots.push(root),
                }
            }
            let standalone_root = cwd.join("bundle");
            if is_file(&standalone_root.join("bundler").join("setup.rb")).await {
                roots.push(normalize_lexically(&standalone_root).unwrap_or(standalone_root));
            }
            // The global config's path (`bundle config set --global path`)
            // is the user's own machine state, so it is trusted like the
            // env var: no containment guard. Bundler's `Settings#path`
            // takes the FIRST tier that sets `path`, `path.system`, or
            // `disable_shared_gems`, so it applies only when the global
            // tier is the deciding one: any local or env setting shadows
            // it entirely — even an empty env `BUNDLE_PATH`, which adds no
            // root above but still stops Bundler (`explicit_path` is `""`),
            // or an env flag set to `"false"`.
            if path_tier
                .as_ref()
                .is_some_and(|(level, _)| *level == BundlerPathLevel::Global)
            {
                let text = read_global_config(global_config, false).await;
                let value = match text {
                    Some(text) => {
                        bundle_config_dir_reading(
                            parse_bundle_config_path(&text),
                            parse_legacy_bundle_config_path(&text),
                            |value| resolve_bundle_path(cwd, Path::new(value), home),
                        )
                        .await
                    }
                    None => None,
                };
                if let Some(value) = value {
                    roots.push(resolve_bundle_path(cwd, Path::new(&value), home));
                }
            }
            // With no explicit path and no system gems in the deciding tier, Bundler's `Path#base_path` is `<root>/.bundle`
            // whenever `use_system_gems?` is false: `default_install_uses_path`
            // on 2.x, `bundler_5_mode?` (`simulate_version 5`) on 4.x, and
            // the default from Bundler 5 on (#967). Probed without reading
            // those version-dependent flags: the scoped store only exists
            // once Bundler installed there. Like the explicit roots it keeps
            // the `gem env` fallback on, since default gems stay in the
            // system homes.
            if !path_tier
                .as_ref()
                .is_some_and(|(_, tier)| tier.uses_system_gems() || tier.path.is_some())
            {
                let dot_bundle = cwd.join(".bundle");
                roots.push(normalize_lexically(&dot_bundle).unwrap_or(dot_bundle));
            }
        }
        if !uses_system_gems {
            roots.push(default_root.clone());
        }

        let mut stores = Vec::new();
        let mut default_root_has_stores = false;
        let mut seen_roots = HashSet::new();
        let mut seen = HashSet::new();
        for root in roots {
            if !seen_roots.insert(root.clone()) {
                continue;
            }
            let is_default = root == default_root;
            for gems_dir in Self::bundle_root_gems_dirs(&root).await {
                if is_default {
                    default_root_has_stores = true;
                }
                if seen.insert(gems_dir.clone()) {
                    stores.push(gems_dir);
                }
            }
        }
        let mut shadowed_env_stores = Vec::new();
        if let Some(root) = shadowed_env_root {
            for gems_dir in Self::bundle_root_gems_dirs(&root).await {
                if seen.insert(gems_dir.clone()) {
                    shadowed_env_stores.push(gems_dir);
                }
            }
        }
        BundleStoreDiscovery {
            stores,
            shadowed_env_stores,
            default_root_has_stores,
            skipped_config_path,
            skipped_config_root,
            bundler_root,
        }
    }

    /// Local-mode Bundler install-root discovery against the AMBIENT
    /// environment — the same probe [`Self::get_gem_paths`] runs, exposed
    /// for CLI consumers that need what the flat path list drops: the
    /// store/fallback CLASS boundary (`stores`) and the config-skip
    /// advisory (`skipped_config_path`). Cheap: filesystem probes only,
    /// no `gem env` shell-out.
    pub async fn discover_bundle_stores(cwd: &Path) -> BundleStoreDiscovery {
        Self::discover_bundle_stores_impl(
            cwd,
            bundle_env("BUNDLE_GEMFILE").as_deref(),
            bundle_env("BUNDLE_PATH").as_deref(),
            &BundlerEnvPathFlags::ambient(),
            bundle_env("BUNDLE_APP_CONFIG").as_deref(),
            ambient_home().as_deref(),
            ambient_global_config_unless_ignored(cwd).as_deref(),
            bundler_ignores_config(),
        )
        .await
    }

    /// [`Self::discover_bundle_stores_impl`] with the config files read (no
    /// `BUNDLE_IGNORE_CONFIG`): the hermetic unit-test seam.
    #[cfg(test)]
    async fn discover_bundle_stores_with_env(
        cwd: &Path,
        bundle_path_env: Option<&OsStr>,
        app_config_env: Option<&OsStr>,
        home_env: Option<&OsStr>,
        global_config: Option<&Path>,
    ) -> BundleStoreDiscovery {
        Self::discover_bundle_stores_impl(
            cwd,
            None,
            bundle_path_env,
            &BundlerEnvPathFlags::default(),
            app_config_env,
            home_env,
            global_config,
            false,
        )
        .await
    }

    /// [`Self::discover_bundle_stores_with_env`] with an env
    /// `BUNDLE_PATH__SYSTEM` value.
    #[cfg(test)]
    async fn discover_bundle_stores_with_path_system_env(
        cwd: &Path,
        bundle_path_env: Option<&OsStr>,
        path_system_env: Option<&OsStr>,
        global_config: Option<&Path>,
    ) -> BundleStoreDiscovery {
        Self::discover_bundle_stores_with_env_flags(
            cwd,
            bundle_path_env,
            &BundlerEnvPathFlags {
                path_system: path_system_env.map(OsStr::to_os_string),
                disable_shared_gems: None,
            },
            global_config,
        )
        .await
    }

    /// [`Self::discover_bundle_stores_with_env`] with the env tier's
    /// `path.system` and `disable_shared_gems` flags.
    #[cfg(test)]
    async fn discover_bundle_stores_with_env_flags(
        cwd: &Path,
        bundle_path_env: Option<&OsStr>,
        env_flags: &BundlerEnvPathFlags,
        global_config: Option<&Path>,
    ) -> BundleStoreDiscovery {
        Self::discover_bundle_stores_impl(
            cwd,
            None,
            bundle_path_env,
            env_flags,
            None,
            None,
            global_config,
            false,
        )
        .await
    }

    /// Installed-gem stores under a config-sourced `BUNDLE_PATH` the
    /// containment guard refused (it resolves outside the project), for
    /// READ-ONLY consumers: the hosted stale-install probe and `vex`'s
    /// installed-copy lookup.
    ///
    /// The guard exists because crawled roots are apply WRITE targets, and a
    /// committed `.bundle/config` is untrusted input. Bundler still installs
    /// into and loads from that root, though, so a verifier that skipped it
    /// would read "no installed copy" as "nothing to check" and attest a
    /// patch over the unpatched gem bundler actually loads (#709). These
    /// paths are therefore never part of [`Self::get_gem_paths`] (what apply
    /// and rollback write through) — only of verification. Empty in global /
    /// `--global-prefix` mode and whenever no config root was refused.
    pub async fn verification_only_gem_paths(&self, options: &CrawlerOptions) -> Vec<PathBuf> {
        Self::verification_only_gem_paths_impl(
            options,
            bundle_env("BUNDLE_GEMFILE").as_deref(),
            bundle_env("BUNDLE_PATH").as_deref(),
            &BundlerEnvPathFlags::ambient(),
            bundle_env("BUNDLE_APP_CONFIG").as_deref(),
            ambient_home().as_deref(),
            ambient_global_config_unless_ignored(&options.cwd).as_deref(),
            bundler_ignores_config(),
        )
        .await
    }

    /// [`Self::verification_only_gem_paths`] with the environment passed
    /// explicitly (the hermetic test seam, like
    /// [`Self::get_gem_paths_with_env`]).
    #[allow(clippy::too_many_arguments)]
    pub async fn verification_only_gem_paths_with_env(
        &self,
        options: &CrawlerOptions,
        gemfile_env: Option<&OsStr>,
        bundle_path_env: Option<&OsStr>,
        app_config_env: Option<&OsStr>,
        home_env: Option<&OsStr>,
        global_config: Option<&Path>,
        ignore_config: bool,
    ) -> Vec<PathBuf> {
        Self::verification_only_gem_paths_impl(
            options,
            gemfile_env,
            bundle_path_env,
            &BundlerEnvPathFlags::default(),
            app_config_env,
            home_env,
            global_config,
            ignore_config,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn verification_only_gem_paths_impl(
        options: &CrawlerOptions,
        gemfile_env: Option<&OsStr>,
        bundle_path_env: Option<&OsStr>,
        env_flags: &BundlerEnvPathFlags,
        app_config_env: Option<&OsStr>,
        home_env: Option<&OsStr>,
        global_config: Option<&Path>,
        ignore_config: bool,
    ) -> Vec<PathBuf> {
        if options.global || options.global_prefix.is_some() {
            return Vec::new();
        }
        // Under `BUNDLE_IGNORE_CONFIG` bundler never reads the config path,
        // so nothing is refused and there is nothing extra to verify. The
        // env flags only decide which other stores are already crawled.
        let discovery = Self::discover_bundle_stores_impl(
            &options.cwd,
            gemfile_env,
            bundle_path_env,
            env_flags,
            app_config_env,
            home_env,
            global_config,
            ignore_config,
        )
        .await;
        let Some(root) = discovery.skipped_config_root else {
            return Vec::new();
        };
        // The same root reachable as a trusted store (env `BUNDLE_PATH`
        // naming it too) is already probed by the regular discovery.
        Self::bundle_root_gems_dirs(&root)
            .await
            .into_iter()
            .filter(|gems_dir| !discovery.stores.contains(gems_dir))
            .collect()
    }

    /// The gem homes `bundle install` installs into or reuses for this
    /// project, each tagged project-local or shared, for the hosted
    /// stale-install guard: a stale copy only matters where Bundler would
    /// keep it instead of fetching the patched gem.
    ///
    /// Unlike [`Self::get_gem_paths`] (apply's write targets, which keep
    /// the `gem env` homes for default gems), the `gem env` homes count
    /// here only when Bundler uses system gems
    /// ([`Self::bundler_uses_system_gems`]). The refused out-of-tree
    /// config root ([`Self::verification_only_gem_paths`]) is included,
    /// since Bundler installs into it. See [`bundler_gem_homes_from`] for
    /// the project-local rule.
    pub async fn bundler_install_homes(&self, options: &CrawlerOptions) -> Vec<BundlerGemHome> {
        if options.global || options.global_prefix.is_some() {
            let paths = self.get_gem_paths(options).await.unwrap_or_default();
            return bundler_gem_homes_from(&options.cwd, &[], &[], &paths);
        }
        let discovery = Self::discover_bundle_stores(&options.cwd).await;
        let verification = match &discovery.skipped_config_root {
            Some(root) => Self::bundle_root_gems_dirs(root).await,
            None => Vec::new(),
        };
        let system_homes = if Self::bundler_uses_system_gems(&options.cwd, &discovery).await {
            Self::gem_env_gems_dirs(ProbeRunner::project(&options.cwd)).await
        } else {
            Vec::new()
        };
        bundler_gem_homes_from(
            &options.cwd,
            &discovery.stores,
            &verification,
            &system_homes,
        )
    }

    /// The gem homes Bundler never loads this project's gems from: an env
    /// `BUNDLE_PATH` home the app config's `path` shadows
    /// ([`BundleStoreDiscovery::shadowed_env_stores`], #2531), and the
    /// `gem env` homes of a project with a path of its own.
    /// [`Self::get_gem_paths`] keeps them for default gems, but under an
    /// explicit or deployment `path` Bundler fetches every other gem into
    /// that path, so a copy there that is neither a default gem
    /// ([`is_default_gem_copy`]) nor Bundler itself is not one the
    /// project runs: `apply` does not write it (#2313), and the
    /// read-only verifiers (`vex`, `apply --check`) do not judge it
    /// (#1098). Empty in global /
    /// `--global-prefix` mode and whenever Bundler uses system gems. A
    /// home that is also one of the project's Bundler stores is never
    /// listed.
    pub async fn bundler_unused_system_gem_homes(&self, options: &CrawlerOptions) -> Vec<PathBuf> {
        if options.global || options.global_prefix.is_some() {
            return Vec::new();
        }
        let discovery = Self::discover_bundle_stores(&options.cwd).await;
        let mut unused = discovery.shadowed_env_stores.clone();
        if Self::bundler_uses_system_gems(&options.cwd, &discovery).await {
            return unused;
        }
        unused.extend(
            Self::gem_env_gems_dirs(ProbeRunner::project(&options.cwd))
                .await
                .into_iter()
                .filter(|home| {
                    !discovery.stores.contains(home)
                        && !discovery.shadowed_env_stores.contains(home)
                }),
        );
        unused
    }

    /// Whether `bundle install` installs into, and loads from, the system
    /// gem homes for the project at `cwd`: a Ruby project with no
    /// deployment store under the default `vendor/bundle` and no explicit
    /// install `path` ([`bundler_sets_explicit_path`], which also counts
    /// `deployment`). The one answer the stale-install guard
    /// ([`Self::bundler_install_homes`]), `apply` and `vex`
    /// ([`Self::bundler_unused_system_gem_homes`]) use.
    async fn bundler_uses_system_gems(cwd: &Path, discovery: &BundleStoreDiscovery) -> bool {
        if discovery.default_root_has_stores || !Self::has_bundler_manifest(cwd).await {
            return false;
        }
        let ignore_config = bundler_ignores_config();
        !bundler_sets_explicit_path(BundlerPathTiers {
            local: read_app_config(
                discovery.bundler_root.as_deref().unwrap_or(cwd),
                bundle_env("BUNDLE_APP_CONFIG").as_deref(),
                ignore_config,
            )
            .await,
            env: BundlerPathSettings::from_ambient_env(),
            global: read_global_config(
                ambient_bundler_global_config_file(cwd).as_deref(),
                ignore_config,
            )
            .await,
        })
    }

    /// The installed-gem `gems/` dirs under one bundler install root, in
    /// both layouts bundler produces:
    ///
    /// - **scoped** `<root>/<engine>/<version>/gems` — `Bundler.ruby_scope`
    ///   (`#{Gem.ruby_engine}/#{ruby_version}`), written by `--path`/
    ///   local-config installs on every bundler and by env-`BUNDLE_PATH`
    ///   installs on bundler >= 2. The engine is `ruby` under MRI but
    ///   `jruby`/`truffleruby` under the alternative engines (hardcoding
    ///   `ruby` made those deployments discover zero gems), so enumerate
    ///   every engine dir that holds `<version>/gems/` children; non-engine
    ///   clutter is filtered by that shape.
    /// - **flat** `<root>/gems` — plain GEM_HOME semantics, which is what
    ///   bundler 1 writes when `BUNDLE_PATH` comes from the environment (it
    ///   skips the `ruby_scope` segment entirely). Guarded on the sibling
    ///   `specifications/` dir every real gem home carries, so a random
    ///   `gems/` directory is not mistaken for a gem store.
    ///
    /// A flat root's `gems/` entry is its package store, never an engine
    /// dir, so the scoped walk skips it — a gem that itself ships a `gems/`
    /// subdirectory must not surface a ghost `<engine>/<version>/gems` root.
    async fn bundle_root_gems_dirs(root: &Path) -> Vec<PathBuf> {
        let mut paths = Vec::new();

        let flat_gems = root.join("gems");
        let is_flat_gem_home =
            is_dir(&flat_gems).await && is_dir(&root.join("specifications")).await;

        for engine_entry in list_dir_entries(root).await {
            if !entry_is_dir(&engine_entry).await {
                continue;
            }
            if is_flat_gem_home && engine_entry.file_name() == "gems" {
                continue;
            }
            let engine_dir = root.join(engine_entry.file_name());
            for entry in list_dir_entries(&engine_dir).await {
                if !entry_is_dir(&entry).await {
                    continue;
                }
                let gems_dir = engine_dir.join(entry.file_name()).join("gems");
                if is_dir(&gems_dir).await {
                    paths.push(gems_dir);
                }
            }
        }

        if is_flat_gem_home {
            paths.push(flat_gems);
        }
        paths
    }

    /// The `BUNDLE_PATH` recorded in bundler's app config file — the value
    /// `bundle config set --local path <dir>` writes. The file lives at
    /// `$BUNDLE_APP_CONFIG/config`, else `<cwd>/.bundle/config`, resolved by
    /// the shared [`bundler_app_config_dir`] rule.
    async fn app_config_bundle_path(
        cwd: &Path,
        app_config_env: Option<&OsStr>,
        ignore_config: bool,
        home: Option<&Path>,
    ) -> Option<String> {
        if ignore_config {
            return None;
        }
        let config = bundler_app_config_dir(cwd, app_config_env).join("config");
        // The config lives inside the (untrusted) project tree: a planted
        // FIFO would make a plain `read_to_string` open block forever
        // waiting for a writer, wedging scan (crawl_all) and apply/get
        // (find_by_purls path discovery). Read via `read_regular_to_string`
        // — non-blocking open on Unix, rejecting FIFOs/devices/directories
        // (see its docs) — same as the npm/composer/python crawlers.
        let contents = crate::utils::fs::read_regular_to_string(&config)
            .await
            .ok()?;
        bundle_config_dir_reading(
            parse_bundle_config_path(&contents),
            parse_legacy_bundle_config_path(&contents),
            |value| resolve_bundle_path(cwd, Path::new(value), home),
        )
        .await
    }

    /// Get global gem paths by querying `gem env` and checking well-known locations.
    async fn get_global_gem_paths() -> Vec<PathBuf> {
        // gem env gemdir + gem env gempath, asked from outside any project
        let mut paths = Self::gem_env_gems_dirs(ProbeRunner::global()).await;
        let mut seen: HashSet<PathBuf> = paths.iter().cloned().collect();

        // Fallback well-known paths (none without a home directory)
        let fallback_globs: Vec<PathBuf> = home_dir()
            .map(|home| {
                vec![
                    home.join(".gem").join("ruby"),
                    home.join(".rbenv").join("versions"),
                    home.join(".rvm").join("gems"),
                ]
            })
            .unwrap_or_default();

        for base in &fallback_globs {
            for entry in list_dir_entries(base).await {
                if !entry_is_dir(&entry).await {
                    continue;
                }

                let entry_path = base.join(entry.file_name());

                // ~/.gem/ruby/*/gems/
                let gems_dir = entry_path.join("gems");
                if is_dir(&gems_dir).await && seen.insert(gems_dir.clone()) {
                    paths.push(gems_dir);
                    continue;
                }

                // ~/.rbenv/versions/*/lib/ruby/gems/*/gems/
                let lib_ruby_gems = entry_path.join("lib").join("ruby").join("gems");
                for sub_entry in list_dir_entries(&lib_ruby_gems).await {
                    let gems_dir = lib_ruby_gems.join(sub_entry.file_name()).join("gems");
                    if is_dir(&gems_dir).await && seen.insert(gems_dir.clone()) {
                        paths.push(gems_dir);
                    }
                }
            }
        }

        // System paths
        let system_bases = [
            PathBuf::from("/usr/lib/ruby/gems"),
            PathBuf::from("/usr/local/lib/ruby/gems"),
            PathBuf::from("/opt/homebrew/lib/ruby/gems"),
        ];

        for base in &system_bases {
            for entry in list_dir_entries(base).await {
                let gems_dir = base.join(entry.file_name()).join("gems");
                if is_dir(&gems_dir).await && seen.insert(gems_dir.clone()) {
                    paths.push(gems_dir);
                }
            }
        }

        paths
    }

    /// `gem env gemdir` and `gem env gempath`, asked once per process
    /// environment: a scan asks from the project fallback, the global
    /// paths, the hosted stale probe and rollback lookup — two ruby boots
    /// (100-400 ms) each time — and the answers are RubyGems configuration
    /// that nothing in a run changes. The memo is keyed on everything the
    /// subprocess inherits (the environment and the directory `runner`
    /// runs it in), so a caller that swaps `PATH` or `GEM_HOME`, or asks
    /// for another project, still asks afresh. Only a
    /// complete answer is kept: a failed ask (spawn error under fd pressure,
    /// a non-zero exit from a racing shim, empty output) is asked again by
    /// the next caller — and so is an answer the environment changed under,
    /// which the key would misfile.
    async fn gem_env_homes(runner: ProbeRunner) -> GemEnvHomes {
        static MEMO: once_cell::sync::Lazy<GemEnvMemo> =
            once_cell::sync::Lazy::new(Default::default);
        let key = env_key_in(runner.dir());
        let cell = gem_env_cell(&MEMO, key.clone());
        memoize_gem_env_homes(&cell, || async move {
            let homes = tokio::join!(
                Self::run_gem_env("gemdir", runner.clone()),
                Self::run_gem_env("gempath", runner.clone())
            );
            let env_unchanged = env_key_in(runner.dir()) == key;
            (homes, env_unchanged)
        })
        .await
    }

    /// Run `gem env <key> --norc` (on the blocking pool — it waits on a
    /// subprocess) and return the trimmed stdout.
    ///
    /// `--norc` makes the answer Ruby's own `Gem.dir` / `Gem.path`. The
    /// `gem` command applies the gemrc keys `gemhome` and `gempath`
    /// (`~/.gemrc`, the system gemrc, a `GEMRC` file) to its own
    /// directories, and nothing else reads them: `require`, `bundle
    /// install` and `bundle exec` load from the directories the
    /// environment gives. Without the flag a gemrc that sets either key
    /// names a directory the project loads nothing from and hides the
    /// ones it does (#2317). `GEM_HOME` and `GEM_PATH` are the
    /// environment's and count either way.
    ///
    /// A `gem` that gives no answer with the flag (one too old to know
    /// it, or a wrapper that refuses it) is asked again without it, the
    /// question every release before this one asked: its answer is right
    /// wherever no gemrc sets those keys, and no answer at all would
    /// report every gem of a system-gems project as not installed.
    async fn run_gem_env(key: &'static str, runner: ProbeRunner) -> Option<String> {
        run_blocking(move || {
            let ask = |args: &[&str]| {
                parse_gem_env_output(runner.run("gem", args).as_deref().unwrap_or(""))
            };
            ask(&["env", key, "--norc"]).or_else(|| ask(&["env", key]))
        })
        .await
    }

    /// Scan a gem directory and return all valid gem packages found.
    async fn scan_gem_dir(
        &self,
        gem_path: &Path,
        seen: &mut HashSet<String>,
    ) -> Vec<CrawledPackage> {
        let mut results = Vec::new();

        for entry in list_dir_entries(gem_path).await {
            if !entry_is_dir(&entry).await {
                continue;
            }

            let dir_name = entry.file_name();
            let dir_name_str = dir_name.to_string_lossy();

            // Skip hidden directories
            if dir_name_str.starts_with('.') {
                continue;
            }

            let gem_dir = gem_path.join(&*dir_name_str);

            // Parse name-version from directory name
            if let Some((name, version)) = Self::parse_dir_name_version(&dir_name_str) {
                // Verify it looks like an installed gem
                if !self.verify_gem_at_path(&gem_dir).await {
                    continue;
                }

                let purl = crate::utils::purl::build_gem_purl(&name, &version);

                if !seen.insert(purl.clone()) {
                    continue;
                }

                results.push(CrawledPackage {
                    name,
                    version,
                    namespace: None,
                    purl,
                    path: gem_dir,
                });
            }
        }

        results
    }

    /// Verify that a directory looks like an installed gem
    /// ([`verify_gem_at_path_sync`] on the blocking pool).
    async fn verify_gem_at_path(&self, path: &Path) -> bool {
        let path = path.to_path_buf();
        run_blocking(move || verify_gem_at_path_sync(&path)).await
    }

    /// Parse a gem directory name into its base `(name, version)`.
    ///
    /// Gem directories follow `<name>-<version>` (ruby-platform gems) or
    /// `<name>-<version>-<platform>` (platform gems, e.g.
    /// `nokogiri-1.16.5-x86_64-linux`). A RubyGems version is dash-free
    /// (prerelease dashes render as `.pre.`), so every `-` followed by a
    /// digit is a candidate name/version boundary and the version is the
    /// dash-free token after it; anything past that is the platform
    /// suffix, which we drop — the installed platform is resolved later by
    /// hashing the gem's files (the same model as PyPI's `artifact_id`).
    /// The qualified `?platform=` PURL is only ever carried in the
    /// manifest/API.
    ///
    /// Names may themselves contain `-<digit>` runs (`http-2`,
    /// `http-2-next`), so the first candidate boundary is not always
    /// right: `http-2-1.0.1` must parse as `("http-2", "1.0.1")`, not the
    /// ghost `("http", "2")`. Real versions are almost always dotted while
    /// digit runs embedded in names (`-2-`) and trailing platform OS
    /// revisions (`-darwin-21`) are not, so prefer the LAST boundary whose
    /// version token contains a `.`; fall back to the first dash-digit
    /// boundary only when no dotted candidate exists (a bare
    /// single-segment version like `g-1` is legal but vanishingly rare).
    fn parse_dir_name_version(dir_name: &str) -> Option<(String, String)> {
        let candidates: Vec<usize> = dir_name
            .match_indices('-')
            .filter(|(i, _)| dir_name[i + 1..].starts_with(|c: char| c.is_ascii_digit()))
            .map(|(i, _)| i)
            .collect();
        // Version is the leading dash-free token; drop any `-<platform>`.
        let version_token = |i: usize| {
            let rest = &dir_name[i + 1..];
            rest.split('-').next().unwrap_or(rest)
        };
        let idx = *candidates
            .iter()
            .rfind(|&&i| version_token(i).contains('.'))
            .or_else(|| candidates.first())?;
        let name = &dir_name[..idx];
        let version = version_token(idx);
        if name.is_empty() || version.is_empty() {
            return None;
        }
        Some((name.to_string(), version.to_string()))
    }
}

/// Whether `dir_name` is a `<name>-<version>-<platform>` gem dir of exactly
/// `name`/`version`. A RubyGems platform starts with a letter (`x86_64-…`,
/// `arm64-…`, `java`, `universal-java-1.8`), so a digit after the prefix
/// means another gem: `foo-1.0-2.0/` is the gem `foo-1.0` at `2.0`, not a
/// build of `foo` `1.0`.
pub(crate) fn is_platform_dir_of(dir_name: &str, name: &str, version: &str) -> bool {
    dir_name
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('-'))
        .and_then(|rest| rest.strip_prefix(version))
        .and_then(|rest| rest.strip_prefix('-'))
        .and_then(|platform| platform.chars().next())
        .is_some_and(|c| c.is_ascii_alphabetic())
}

/// The platform builds of the gem `purl` among `names` (the entry names of
/// a gem home's `gems/` dir), each named `<name>-<version>-<platform>`, in
/// name order.
fn platform_builds_among(names: &[String], purl: &str) -> Vec<crate::formats::gem::GemBuild> {
    let Some((ecosystem, name, version)) = crate::utils::purl::purl_parts(purl) else {
        return Vec::new();
    };
    if ecosystem != "gem" || !path_safety::is_safe_name_version(&name, &version) {
        return Vec::new();
    }
    let mut builds: Vec<crate::formats::gem::GemBuild> = names
        .iter()
        .filter(|leaf| path_safety::is_safe_single_segment(leaf))
        .filter(|leaf| is_platform_dir_of(leaf, &name, &version))
        .filter_map(|leaf| crate::formats::gem::GemBuild::of_leaf(purl, leaf))
        .collect();
    builds.sort_by(|a, b| a.leaf.cmp(&b.leaf));
    builds.dedup();
    builds
}

impl Default for RubyCrawler {
    fn default() -> Self {
        Self::new()
    }
}

impl RubyCrawler {
    /// The installed gem dir of each of `leaves` in `gem_path`: element `i`
    /// is `<gem_path>/<leaves[i]>` when that is an installed-looking gem dir
    /// (the test [`Self::find_by_purls`] applies), else `None`. A leaf names
    /// ONE build (`<name>-<version>`, or `<name>-<version>-<platform>`), so,
    /// unlike [`Self::find_each_by_purl`], a ruby-platform dir never stands
    /// in for the platform build installed beside it: a caller that knows
    /// which builds a lock names asks for exactly those.
    pub async fn find_builds(&self, gem_path: &Path, leaves: &[String]) -> Vec<Option<PathBuf>> {
        let gem_path = gem_path.to_path_buf();
        let leaves = leaves.to_vec();
        crate::utils::fs::run_blocking(move || {
            leaves
                .iter()
                .map(|leaf| {
                    // One path segment, as a gem dir's name is.
                    if !path_safety::is_safe_single_segment(leaf) {
                        return None;
                    }
                    let dir = gem_path.join(leaf);
                    verify_gem_at_path_sync(&dir).then_some(dir)
                })
                .collect()
        })
        .await
    }

    /// The precompiled platform builds of each gem of `purls` installed in
    /// `gem_path` (`<gem_path>/<name>-<version>-<platform>`, each an
    /// installed-looking gem dir), in name order: element `i` answers
    /// `purls[i]`. The ruby-platform dir (`<name>-<version>`) is never one
    /// of them.
    ///
    /// For a lock that names a gem as its ruby-platform gem alone: Bundler
    /// still installs, and loads, the precompiled gem of the machine's
    /// platform for such an entry, under a name the lock never states, so
    /// only the gem home says which builds those are.
    pub async fn find_platform_builds(
        &self,
        gem_path: &Path,
        purls: &[String],
    ) -> Vec<Vec<crate::formats::gem::GemBuild>> {
        let gem_path = gem_path.to_path_buf();
        let purls = purls.to_vec();
        run_blocking(move || {
            let mut names: Option<Vec<String>> = None;
            purls
                .iter()
                .map(|purl| {
                    let listed = super::listing::names_memoized(&gem_path, &mut names);
                    platform_builds_among(&listed, purl)
                        .into_iter()
                        .filter(|build| verify_gem_at_path_sync(&gem_path.join(&build.leaf)))
                        .collect()
                })
                .collect()
        })
        .await
    }

    /// [`Self::find_by_purls`] for each of `purls` ON ITS OWN — element `i`
    /// is what `find_by_purls(gem_path, &[purls[i]])` returns for that PURL
    /// — as one blocking-pool task that lists `gem_path` at most once for
    /// the platform-suffix fallback (instead of once per PURL whose exact
    /// `<name>-<version>` dir does not verify).
    pub async fn find_each_by_purl(
        &self,
        gem_path: &Path,
        purls: &[String],
    ) -> Vec<Option<CrawledPackage>> {
        let gem_path = gem_path.to_path_buf();
        let purls = purls.to_vec();
        crate::utils::fs::run_blocking(move || {
            // `gem_path`'s entry names (lossy, readdir order), listed on
            // the first PURL that needs the prefix scan — and only kept
            // when the listing is the whole directory (`names_memoized`).
            let mut names: Option<Vec<String>> = None;
            purls
                .iter()
                .map(|purl| {
                    let (name, version) = crate::utils::purl::parse_gem_purl(purl)?;
                    let (name, version) = (name.as_ref(), version.as_ref());
                    if !path_safety::is_safe_name_version(name, version) {
                        return None;
                    }
                    let gem_dir = locate_gem_dirs_sync(&gem_path, name, version, &mut names)
                        .into_iter()
                        .next()?;
                    Some(CrawledPackage {
                        name: name.to_string(),
                        version: version.to_string(),
                        namespace: None,
                        purl: purl.clone(),
                        path: gem_dir,
                    })
                })
                .collect()
        })
        .await
    }
}

/// Every installed gem directory for a base `name`/`version` in
/// `gem_path`, over a lazily listed, reused `gem_path` listing.
///
/// Plain (ruby-platform) gems live in `<name>-<version>/`; platform gems
/// append a `-<platform>` suffix (`<name>-<version>-x86_64-linux/`). A gem
/// home can hold several of them at once, so every verifying one is
/// returned: the plain dir first, then the platform dirs in name order.
fn locate_gem_dirs_sync(
    gem_path: &Path,
    name: &str,
    version: &str,
    names: &mut Option<Vec<String>>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let exact = gem_path.join(format!("{name}-{version}"));
    if verify_gem_at_path_sync(&exact) {
        dirs.push(exact);
    }
    let names = super::listing::names_memoized(gem_path, names);
    let mut siblings: Vec<&String> = names
        .iter()
        .filter(|dir_name| is_platform_dir_of(dir_name, name, version))
        .collect();
    siblings.sort();
    dirs.extend(
        siblings
            .into_iter()
            .map(|dir_name| gem_path.join(dir_name))
            .filter(|dir| verify_gem_at_path_sync(dir)),
    );
    dirs
}

/// Whether `path` looks like an installed gem dir: it holds `lib/` or a
/// `.gemspec`, or its gem home has `specifications/<leaf>.gemspec`.
///
/// A gem need not ship either: `cassandra-web` packs `app.rb`, `app/` and
/// `bin/` at its root, and RubyGems writes its spec only to
/// `<home>/specifications/<leaf>.gemspec`, the file RubyGems and Bundler
/// load the gem by. A spec under `specifications/default/` does not count:
/// a default gem's `gems/<leaf>/` dir holds only its executables, while its
/// code lives in Ruby's own lib dir.
///
/// A dir that really lies in a `.git` directory is never a gem, whatever
/// a committed spec beside a link to it says.
fn verify_gem_at_path_sync(path: &Path) -> bool {
    use crate::utils::fs::is_dir_sync;
    if !is_dir_sync(path)
        || std::fs::canonicalize(path)
            .is_ok_and(|real| crate::utils::containment::in_git_dir(&real))
    {
        return false;
    }
    if is_dir_sync(&path.join("lib")) || home_installed_spec(path) {
        return true;
    }
    super::listing::list_dir_sync(path).iter().any(|entry| {
        entry
            .name
            .to_str()
            .is_some_and(|name| name.ends_with(".gemspec"))
    })
}

/// One Bundler settings tier's `path`, `path.system`,
/// `disable_shared_gems` and `deployment` values, each `None` when the tier
/// doesn't set it (an empty string counts as set).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct BundlerPathSettings {
    path: Option<String>,
    path_system: Option<String>,
    disable_shared_gems: Option<String>,
    deployment: Option<String>,
}

impl BundlerPathSettings {
    fn from_config_text(text: &str) -> Self {
        Self {
            path: bundle_config_setting_including_empty(text, "BUNDLE_PATH"),
            path_system: bundle_config_setting_including_empty(text, "BUNDLE_PATH__SYSTEM"),
            disable_shared_gems: bundle_config_setting_including_empty(
                text,
                "BUNDLE_DISABLE_SHARED_GEMS",
            ),
            deployment: bundle_config_setting_including_empty(text, "BUNDLE_DEPLOYMENT"),
        }
    }

    fn from_env(
        path: Option<&OsStr>,
        path_system: Option<&OsStr>,
        disable_shared_gems: Option<&OsStr>,
        deployment: Option<&OsStr>,
    ) -> Self {
        let text = |v: Option<&OsStr>| v.map(|v| v.to_string_lossy().into_owned());
        Self {
            path: text(path),
            path_system: text(path_system),
            disable_shared_gems: text(disable_shared_gems),
            deployment: text(deployment),
        }
    }

    /// The ambient environment tier (`BUNDLE_PATH`, `BUNDLE_PATH__SYSTEM`,
    /// `BUNDLE_DISABLE_SHARED_GEMS`, `BUNDLE_DEPLOYMENT`).
    fn from_ambient_env() -> Self {
        Self::from_env(
            bundle_env("BUNDLE_PATH").as_deref(),
            bundle_env("BUNDLE_PATH__SYSTEM").as_deref(),
            bundle_env("BUNDLE_DISABLE_SHARED_GEMS").as_deref(),
            bundle_env("BUNDLE_DEPLOYMENT").as_deref(),
        )
    }

    /// Whether this tier decides the install path: `Settings#path` stops at
    /// the first tier that sets `path`, `path.system` or
    /// `disable_shared_gems`, even to an empty or false value.
    fn decides_path(&self) -> bool {
        self.path.is_some() || self.path_system.is_some() || self.disable_shared_gems.is_some()
    }

    /// Whether this tier, when it decides, sends Bundler to the system gem
    /// home: `Path.new(path, system_path || !disable_shared_gems)`, with
    /// both flags through Bundler's `to_bool` ([`bundler_truthy`]). The
    /// system home then ignores every bundle path, explicit or default.
    fn uses_system_gems(&self) -> bool {
        self.path_system.as_deref().is_some_and(bundler_truthy)
            || self
                .disable_shared_gems
                .as_deref()
                .is_some_and(|v| !bundler_truthy(v))
    }
}

/// The env tier's `path.system` and `disable_shared_gems` flags
/// (`BUNDLE_PATH__SYSTEM`, `BUNDLE_DISABLE_SHARED_GEMS`), for the
/// install-root probe, which takes the env `BUNDLE_PATH` separately because
/// it resolves it as a path.
#[derive(Debug, Default, Clone)]
pub(crate) struct BundlerEnvPathFlags {
    path_system: Option<std::ffi::OsString>,
    disable_shared_gems: Option<std::ffi::OsString>,
}

impl BundlerEnvPathFlags {
    fn ambient() -> Self {
        Self {
            path_system: bundle_env("BUNDLE_PATH__SYSTEM"),
            disable_shared_gems: bundle_env("BUNDLE_DISABLE_SHARED_GEMS"),
        }
    }

    /// The env tier these flags and `bundle_path_env` make up. Its
    /// `deployment` is left unset: the probe only reads the deciding tier.
    fn tier(&self, bundle_path_env: Option<&OsStr>) -> BundlerPathSettings {
        BundlerPathSettings::from_env(
            bundle_path_env,
            self.path_system.as_deref(),
            self.disable_shared_gems.as_deref(),
            None,
        )
    }
}

/// Which of Bundler's settings tiers decided the install path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BundlerPathLevel {
    Local,
    Env,
    Global,
}

/// The settings tiers Bundler's `Settings#path` reads, highest first: the
/// app config (`local`) and global config texts (`None` when missing or
/// under `BUNDLE_IGNORE_CONFIG`) and the environment.
pub(crate) struct BundlerPathTiers {
    pub(crate) local: Option<String>,
    pub(crate) env: BundlerPathSettings,
    pub(crate) global: Option<String>,
}

impl BundlerPathTiers {
    /// Every present tier's settings, highest first.
    fn settings(self) -> Vec<(BundlerPathLevel, BundlerPathSettings)> {
        [
            self.local.as_deref().map(|text| {
                (
                    BundlerPathLevel::Local,
                    BundlerPathSettings::from_config_text(text),
                )
            }),
            Some((BundlerPathLevel::Env, self.env)),
            self.global.as_deref().map(|text| {
                (
                    BundlerPathLevel::Global,
                    BundlerPathSettings::from_config_text(text),
                )
            }),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// The tier that decides the install path, the one rule every caller
    /// reads it through: `Settings#path` takes the FIRST tier that
    /// [`BundlerPathSettings::decides_path`] alone; `None` when no tier
    /// does.
    fn deciding(self) -> Option<(BundlerPathLevel, BundlerPathSettings)> {
        Self::deciding_of(self.settings())
    }

    fn deciding_of(
        settings: Vec<(BundlerPathLevel, BundlerPathSettings)>,
    ) -> Option<(BundlerPathLevel, BundlerPathSettings)> {
        settings.into_iter().find(|(_, tier)| tier.decides_path())
    }
}

/// Whether Bundler installs into an explicit `path` instead of the system
/// gems, following `Bundler::Settings#path`: the first tier (local, env,
/// global) that sets `path`, `path.system` or `disable_shared_gems` decides
/// alone, and it uses system gems when `path.system` is truthy or
/// `disable_shared_gems` is falsy ([`bundler_truthy`]). When no tier sets
/// any of them, a truthy `deployment` (the first tier that sets it wins)
/// makes `vendor/bundle` the explicit path (#1109). Bundler never reuses a
/// `gem env` copy of a non-default gem under an explicit path
/// (`use_system_gems?` is false).
///
/// An empty `path` counts as not explicit, so the caller keeps judging the
/// system homes: when unsure, it's safer to warn than to skip a copy
/// Bundler may load. For the same reason the `.bundle` default that
/// `default_install_uses_path` (honored by Bundler 2.x only) and
/// `simulate_version 5` (Bundler 4.x only) select is not modeled here:
/// which one applies depends on the Bundler that runs, which a scan can't
/// read.
pub(crate) fn bundler_sets_explicit_path(tiers: BundlerPathTiers) -> bool {
    let settings = tiers.settings();
    // `path = "vendor/bundle" if self[:deployment]`, after the tier loop.
    let deployment = settings
        .iter()
        .find_map(|(_, tier)| tier.deployment.as_deref())
        .is_some_and(bundler_truthy);
    match BundlerPathTiers::deciding_of(settings) {
        Some((_, tier)) => {
            !tier.uses_system_gems() && tier.path.as_deref().is_some_and(|p| !p.is_empty())
        }
        None => deployment,
    }
}

/// Whether the installed gem dir `copy` (`<home>/gems/<name>-<version>`)
/// is a default gem: its spec sits in `<home>/specifications/default/`.
/// Bundler loads a default gem from the system home even under an explicit
/// `path`, so `apply` still patches it and a verifier still judges it
/// where they drop every other copy in the unused `gem env` homes
/// ([`RubyCrawler::bundler_unused_system_gem_homes`]).
pub fn is_default_gem_copy(copy: &Path) -> bool {
    let (Some(dir_name), Some(home)) = (copy.file_name(), copy.parent().and_then(Path::parent))
    else {
        return false;
    };
    let mut spec = dir_name.to_os_string();
    spec.push(".gemspec");
    home.join("specifications")
        .join("default")
        .join(spec)
        .is_file()
}

/// `copies` (the installed-looking dirs of ONE gem version, as
/// [`RubyCrawler::find_all_by_purls`] returns them) without the leftover
/// dirs nothing loads, for a read-only check of what the project runs.
///
/// A dir `<home>/gems/<leaf>` is a leftover when its gem home has no
/// gemspec for it (`specifications/<leaf>.gemspec`, or the same file under
/// `specifications/default/` for a default gem) while another of `copies`
/// in that home has its own. RubyGems and Bundler find a gem by its
/// gemspec alone. Such a dir is what `rm specifications/<leaf>.gemspec &&
/// bundle install` (the stale-install remedy) leaves of a precompiled
/// build once the project moved to the `ruby` platform build, which is
/// installed beside it. A check that counts it as an installed copy
/// refuses a patched gem over the unpatched files of a dir that is not
/// installed (#2087).
///
/// Everything short of proof keeps a dir:
/// - a home in which no copy of the version has a gemspec does not say
///   what is installed, so a gem never loses its last copy in a home;
/// - only "not found" proves a gemspec absent, never another stat error;
/// - a `bundle install --standalone` tree loads gems by the paths in its
///   `bundler/setup.rb`, not by gemspec, so a dir that file names (or might
///   name: the file cannot be read) is loaded.
pub async fn retain_loaded_gem_builds(copies: Vec<PathBuf>) -> Vec<PathBuf> {
    run_blocking(move || {
        let listed: Vec<Option<bool>> = copies.iter().map(|copy| home_lists_copy(copy)).collect();
        let mut index = 0;
        let mut copies = copies;
        let all = copies.clone();
        copies.retain(|copy| {
            let own = listed[index];
            index += 1;
            let leftover = own == Some(false)
                && all
                    .iter()
                    .zip(&listed)
                    .any(|(other, own)| *own == Some(true) && other.parent() == copy.parent())
                && !standalone_setup_may_load(copy);
            !leftover
        });
        copies
    })
    .await
}

/// Whether the gem home of the gem dir `<home>/gems/<leaf>` has a gemspec
/// for it, under `specifications/` or `specifications/default/`. `None`
/// where that cannot be told: the dir is not in a `gems/` dir, or a probe
/// failed with anything but "not found".
fn home_lists_copy(copy: &Path) -> Option<bool> {
    let gems = copy.parent()?;
    if gems.file_name() != Some(OsStr::new("gems")) {
        return None;
    }
    let specs = gems.parent()?.join("specifications");
    let mut own = copy.file_name()?.to_os_string();
    own.push(".gemspec");
    let mut listed = Some(false);
    for spec in [specs.join(&own), specs.join("default").join(&own)] {
        match std::fs::metadata(&spec) {
            Ok(meta) if meta.is_file() => return Some(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => listed = None,
        }
    }
    listed
}

/// Whether the gem home of the gem dir `<home>/gems/<leaf>` has the
/// installed (non-default) gemspec `specifications/<leaf>.gemspec`.
fn home_installed_spec(copy: &Path) -> bool {
    let (Some(leaf), Some(gems)) = (copy.file_name(), copy.parent()) else {
        return false;
    };
    if gems.file_name() != Some(OsStr::new("gems")) {
        return false;
    }
    let Some(home) = gems.parent() else {
        return false;
    };
    let mut spec = leaf.to_os_string();
    spec.push(".gemspec");
    home.join("specifications").join(spec).is_file()
}

/// Whether a standalone bundle's `bundler/setup.rb` names the gem dir
/// `<home>/gems/<leaf>`, or cannot be read to tell. The file sits in the
/// bundle path: `<home>/bundler/` for a flat home, two levels up for the
/// scoped `<bundle path>/<engine>/<abi>` home. An entry is the dir's path
/// up to a require path, or the dir itself for a gem that loads from its
/// root.
fn standalone_setup_may_load(copy: &Path) -> bool {
    let (Some(leaf), Some(home)) = (
        copy.file_name().and_then(OsStr::to_str),
        copy.parent().and_then(Path::parent),
    ) else {
        return true;
    };
    let needle = format!("/gems/{leaf}");
    let names = |text: &str| {
        text.match_indices(&needle).any(|(at, _)| {
            // The leaf ends here: the next character is not one a longer
            // dir name (`<leaf>-gnu`, `<leaf>.1`) would continue with.
            !text[at + needle.len()..]
                .starts_with(|c: char| c.is_ascii_alphanumeric() || "-._".contains(c))
        })
    };
    let bundle_paths = [Some(home), home.parent().and_then(Path::parent)];
    bundle_paths.into_iter().flatten().any(|bundle| {
        let setup = bundle.join("bundler").join("setup.rb");
        match crate::utils::fs::read_regular_to_string_sync(&setup) {
            Ok(text) => names(&text),
            Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        }
    })
}

/// Whether a `bundle install --standalone` tree may load the gem dir
/// `copy` by a path in its `bundler/setup.rb`, whatever build Bundler
/// would pick ([`retain_loaded_gem_builds`] has the details).
pub async fn standalone_bundle_may_load(copy: &Path) -> bool {
    let copy = copy.to_path_buf();
    run_blocking(move || standalone_setup_may_load(&copy)).await
}

/// One gem home from [`RubyCrawler::bundler_install_homes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlerGemHome {
    /// The home's `gems/` dir.
    pub gems_dir: PathBuf,
    /// The home belongs to this project (under the project root, or the
    /// project's own `.bundle/config` path even when that sits outside the
    /// tree), as opposed to a gem home other projects share.
    pub project_local: bool,
}

/// Tag `stores` (the Bundler install stores), `config_stores` (the refused
/// out-of-tree `.bundle/config` root's stores) and `shared_homes` (the
/// `gem env` homes) with their [`BundlerGemHome::project_local`] flag,
/// deduped in that order.
///
/// Containment is decided on absolute, lexically normalized paths, so the
/// answer doesn't depend on how `--cwd` is spelled: with the default `.`,
/// the discovered stores come back as `vendor/bundle/…`, which no lexical
/// `starts_with(".")` matches.
pub fn bundler_gem_homes_from(
    project_root: &Path,
    stores: &[PathBuf],
    config_stores: &[PathBuf],
    shared_homes: &[PathBuf],
) -> Vec<BundlerGemHome> {
    fn absolute(path: &Path) -> Option<PathBuf> {
        let abs = std::path::absolute(path).ok()?;
        Some(normalize_lexically(&abs).unwrap_or(abs))
    }
    let base = absolute(project_root).filter(|b| !b.as_os_str().is_empty());
    let under_root = |dir: &Path| match (&base, absolute(dir)) {
        (Some(base), Some(dir)) => dir.starts_with(base),
        _ => false,
    };
    let mut seen = HashSet::new();
    let mut homes = Vec::new();
    let tagged = stores
        .iter()
        .map(|d| (d, under_root(d)))
        .chain(config_stores.iter().map(|d| (d, true)))
        .chain(shared_homes.iter().map(|d| (d, under_root(d))));
    for (gems_dir, project_local) in tagged {
        if seen.insert(gems_dir.clone()) {
            homes.push(BundlerGemHome {
                gems_dir: gems_dir.clone(),
                project_local,
            });
        }
    }
    homes
}

/// Result of probing the Bundler install roots.
///
/// Public so CLI consumers (apply's store-class split, scan/apply's
/// config-skip advisory) can see what local-mode discovery decided; the
/// crawler itself stays print-free — surfacing the skip on stderr / the
/// JSON envelope is the CLI's job, where `--silent`/`--json` gating lives.
pub struct BundleStoreDiscovery {
    /// The discovered installed-gem `gems/` stores, in root-precedence
    /// order (local config > env > standalone `bundle/` > default
    /// `vendor/bundle`). Copies found
    /// under these are the PRIMARY class in apply's multi-copy fan-out;
    /// paths outside them are copies in a `gem env` fallback home or in
    /// one of `shadowed_env_stores`.
    pub stores: Vec<PathBuf>,
    /// The `gems/` stores under an env `BUNDLE_PATH` that the app config's
    /// `path` shadows (#2531), less any that is also one of `stores`.
    /// Bundler never loads the project's gems from them, so they are
    /// treated like the `gem env` homes of a project with an explicit
    /// path: [`RubyCrawler::get_gem_paths`] still lists them, for
    /// `rollback` to restore a copy an earlier release patched there, and
    /// [`RubyCrawler::bundler_unused_system_gem_homes`] names them as
    /// homes `apply` does not write and the verifiers do not judge.
    pub shadowed_env_stores: Vec<PathBuf>,
    /// Whether any store sits under the implicit project-local
    /// `vendor/bundle` root — which keeps its historic
    /// [`RubyCrawler::get_gem_paths`] early-return (a deployment install
    /// suppresses the `gem env` fallback; env/config roots must not).
    pub default_root_has_stores: bool,
    /// A config-sourced `BUNDLE_PATH` value the containment guard REFUSED
    /// (it resolved outside the project root — see
    /// [`resolve_config_bundle_path`]). Recorded, never printed: callers
    /// surface it via [`config_path_ignored_warning`] on their own
    /// warning channel.
    pub skipped_config_path: Option<String>,
    /// The install root `skipped_config_path` resolves to (`~`
    /// expanded, relative values joined onto the project root, lexically
    /// normalized). Never a write target: only
    /// [`RubyCrawler::verification_only_gem_paths`] probes it, read-only.
    pub skipped_config_root: Option<PathBuf>,
    /// `Bundler.root` when the configured `BUNDLE_GEMFILE` moves it out of
    /// the project root ([`bundler_moved_root`]); every root above was
    /// probed under it. `None` when Bundler's root is the project root.
    pub bundler_root: Option<PathBuf>,
}

/// The stable warning `(code, detail)` for a config-sourced `BUNDLE_PATH`
/// refused by the containment guard. One builder so scan's run-level
/// `warnings[]`, apply's envelope `warnings[]`, and the gated stderr lines
/// all carry byte-identical text.
pub fn config_path_ignored_warning(value: &str) -> (&'static str, String) {
    (
        "gem_bundle_config_path_ignored",
        // Display inside manual quotes, NOT `{value:?}`: Debug escaping
        // doubles backslashes, so on Windows the detail printed
        // `C:\\Users\\…` for a config that says `C:\Users\…` — breaking
        // both the substring assertions and any human copy-pasting the
        // path. The value is already a single scraped line, so Display
        // cannot smuggle in newlines the quotes would mask.
        format!(
            "bundler app config BUNDLE_PATH \"{value}\" resolves outside the project \
             root; ignoring it as an install root (a committed .bundle/config is \
             untrusted input — set BUNDLE_PATH in the environment to the same \
             path to use an out-of-tree bundle path)"
        ),
    )
}

/// The name v4's `socket-patch setup` registered its Bundler plugin under.
const SOCKET_BUNDLER_PLUGIN: &str = "socket-patch";

/// The stable warning `(code, detail)` for a Bundler plugin registration
/// that v4's `setup` left behind and v5 can no longer remove (#1295).
///
/// v4's `setup --remove` cleared `.bundle/plugin/index` (#210); v5 dropped
/// `setup`, and `.bundle/` is never committed, so every checkout that ran
/// `bundle install` under v4 keeps a registration pointing at the deleted
/// `.socket/bundler-plugin/`. Bundler 2.3–2.5 then abort every
/// `bundle install` with a `LoadError`, and 2.6+ warn on each run. The
/// crawler stays print-free: scan and apply surface it on their own
/// warning channels, as with [`config_path_ignored_warning`].
///
/// `None` unless the app config dir's `plugin/index` registers
/// `socket-patch` at a path that no longer exists. A registration whose
/// directory is still there is a v4 setup that is still wired, which
/// Bundler loads fine.
pub async fn stale_plugin_registration_warning(root: &Path) -> Option<(&'static str, String)> {
    stale_plugin_registration_warning_with_env(root, bundle_env("BUNDLE_APP_CONFIG").as_deref())
        .await
}

pub(crate) async fn stale_plugin_registration_warning_with_env(
    root: &Path,
    app_config_env: Option<&OsStr>,
) -> Option<(&'static str, String)> {
    let index = bundler_app_config_dir(root, app_config_env)
        .join("plugin")
        .join("index");
    let text = crate::utils::fs::read_regular_to_string(&index)
        .await
        .ok()?;
    let registered = registered_plugin_path(&text, SOCKET_BUNDLER_PLUGIN)?;
    let path = Path::new(&registered);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    if crate::utils::fs::file_exists(&path).await {
        return None;
    }
    Some((
        "gem_bundler_plugin_stale",
        format!(
            "Bundler still registers the removed v4 socket-patch plugin at \"{registered}\" \
             (in {}); Bundler 2.3-2.5 fail every `bundle install` with a LoadError and \
             newer versions warn on each run. Run `bundle plugin uninstall socket-patch` \
             in this checkout (or delete its .bundle/plugin directory) to clear it",
            index.display()
        ),
    ))
}

/// The path `name` is registered at under `plugin_paths:` in a Bundler
/// plugin index. Bundler writes the index with its own YAML serializer
/// (`Bundler::YAMLSerializer`): top-level keys at column 0, one
/// `  name: "path"` line per plugin beneath, so a line scan reads it
/// exactly. Quotes are optional, for indexes written by other tools.
fn registered_plugin_path(index: &str, name: &str) -> Option<String> {
    fn unquote(s: &str) -> &str {
        let s = s.trim();
        for q in ['"', '\''] {
            if let Some(inner) = s.strip_prefix(q).and_then(|t| t.strip_suffix(q)) {
                return inner;
            }
        }
        s
    }
    let mut in_section = false;
    for line in index.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        if !line.starts_with([' ', '\t']) {
            in_section = line == "plugin_paths:";
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((key, value)) = line.trim_start().split_once(": ") else {
            continue;
        };
        if unquote(key) == name {
            let value = unquote(value);
            return (!value.is_empty()).then(|| value.to_string());
        }
    }
    None
}

/// The ambient home directory ([`home_dir`]) as an env value — the
/// `~`-expansion base for ambient runs; tests inject theirs through the
/// `_with_env` seams.
#[cfg(not(test))]
fn ambient_home() -> Option<std::ffi::OsString> {
    home_dir().map(PathBuf::into_os_string)
}

/// In the unit tests, only a `HOME` (or `USERPROFILE`) a test holds with
/// an [`EnvGuard`](crate::test_env::EnvGuard): a developer's
/// `~/.bundle/config` (`path.system`, `gemfile`, `app_config`) would
/// otherwise change what every Bundler fixture resolves.
#[cfg(test)]
fn ambient_home() -> Option<std::ffi::OsString> {
    crate::utils::fs::home_from_env(|k| {
        crate::test_env::guarded_var(k).map(std::ffi::OsString::from)
    })
    .map(PathBuf::into_os_string)
}

/// A `BUNDLE_*` variable from the process environment.
#[cfg(not(test))]
fn bundle_env(key: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(key)
}

/// In the unit tests, only the `BUNDLE_*` vars a test holds with an
/// [`EnvGuard`](crate::test_env::EnvGuard). A developer's exported
/// `BUNDLE_GEMFILE` or `BUNDLE_APP_CONFIG` would otherwise move the
/// manifest and config every Bundler fixture resolves (156 `vendor::gem`
/// / `vex::discover::gem` tests failed under `BUNDLE_GEMFILE`, #1919).
#[cfg(test)]
fn bundle_env(key: &str) -> Option<std::ffi::OsString> {
    crate::test_env::guarded_var(key).map(std::ffi::OsString::from)
}

/// Pure parser for `gem env <key>` stdout. Returns the trimmed path
/// string or `None` on empty input. Extracted so the helper logic is
/// unit-testable without shelling out to the gem CLI.
pub fn parse_gem_env_output(stdout: &str) -> Option<String> {
    let s = stdout.trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// `(gemdir, gempath)` as [`parse_gem_env_output`] reads each `gem env` answer.
type GemEnvHomes = (Option<String>, Option<String>);

/// One single-flight cell per inherited environment ([`EnvKey`]).
type GemEnvMemo =
    std::sync::Mutex<HashMap<EnvKey, std::sync::Arc<tokio::sync::OnceCell<GemEnvHomes>>>>;

/// The memo cell for `key`, created empty on first sight.
fn gem_env_cell(
    memo: &GemEnvMemo,
    key: EnvKey,
) -> std::sync::Arc<tokio::sync::OnceCell<GemEnvHomes>> {
    let mut memo = memo.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    std::sync::Arc::clone(memo.entry(key).or_default())
}

/// The first caller runs `ask`; concurrent callers wait for its answer and
/// later ones reuse it — once it is complete (both homes answered) and
/// `ask` vouches it is keepable. Otherwise the asker gets its own answer and
/// the cell stays empty, so the next caller asks again. Split from
/// [`RubyCrawler::gem_env_homes`] so tests can count the asks against a cell
/// of their own.
async fn memoize_gem_env_homes<F, Fut>(
    cell: &tokio::sync::OnceCell<GemEnvHomes>,
    ask: F,
) -> GemEnvHomes
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = (GemEnvHomes, bool)>,
{
    let mut unkept = None;
    let slot = &mut unkept;
    let kept = cell
        .get_or_try_init(|| async move {
            let (homes, keepable) = ask().await;
            if keepable && homes.0.is_some() && homes.1.is_some() {
                Ok(homes)
            } else {
                *slot = Some(homes);
                Err(())
            }
        })
        .await;
    match kept {
        Ok(homes) => homes.clone(),
        Err(()) => unkept.expect("a refused ask leaves its answer"),
    }
}

/// Split a `gem env gempath` value into the `<home>/gems` directories it
/// names. Each entry is one gem home; the installed gems live under its
/// `gems/` subdirectory. Splitting uses [`std::env::split_paths`] so the
/// OS path separator (`:` on Unix, `;` on Windows) is honored — a hardcoded
/// `:` would mangle Windows drive-letter paths. Empty segments are dropped.
fn gem_homes_to_gems_dirs(gempath: &str) -> Vec<PathBuf> {
    std::env::split_paths(gempath)
        .filter(|segment| !segment.as_os_str().is_empty())
        .map(|segment| segment.join("gems"))
        .collect()
}

/// Expand a leading `~` component against the home directory, as bundler's
/// `File.expand_path` does for `BUNDLE_PATH` values. Only the bare-`~`
/// form (`~`, `~/store`) expands; `~user` needs the passwd lookup bundler
/// itself would do and is left untouched (it then resolves like a relative
/// path, the crawler's previous behavior for every `~` form). With no home
/// available the value is likewise left untouched.
fn expand_tilde(value: &Path, home: Option<&Path>) -> PathBuf {
    let mut components = value.components();
    if let (Some(std::path::Component::Normal(first)), Some(home)) = (components.next(), home) {
        if first == OsStr::new("~") {
            return home.join(components.as_path());
        }
    }
    value.to_path_buf()
}

/// The files [`bundler_settings`] reads for `root`: the app config, the
/// global config when there is one, and the `gems.rb` its pair choice
/// probes. The manifest's own `lockfile` call is read through the view.
fn bundler_config_files(root: &Path) -> Vec<PathBuf> {
    let app =
        bundler_app_config_dir(root, bundle_env("BUNDLE_APP_CONFIG").as_deref()).join("config");
    [app, PathBuf::from("gems.rb")]
        .into_iter()
        .chain(ambient_bundler_global_config_file(root))
        .collect()
}

/// [`crate::formats::gem::manifest::classify`] for `root` on disk: the
/// manifest bundler loads, reading the ambient `BUNDLE_GEMFILE` /
/// `BUNDLE_LOCKFILE` / `BUNDLE_APP_CONFIG`, the app config file and the
/// manifest's own `lockfile` call.
pub async fn bundler_loaded_manifest(root: &Path) -> crate::formats::gem::manifest::LoadedManifest {
    bundler_settings(root)
        .await
        .resolve_in(root, &ProjectView::Disk(root))
        .await
}

/// [`bundler_settings_with_env`] with the ambient environment.
async fn bundler_settings(root: &Path) -> BundlerSettings {
    bundler_settings_with_env(
        root,
        BundlerEnv {
            gemfile: bundle_env("BUNDLE_GEMFILE").as_deref(),
            lockfile: bundle_env("BUNDLE_LOCKFILE").as_deref(),
            app_config: bundle_env("BUNDLE_APP_CONFIG").as_deref(),
            ignore_config: bundler_ignores_config(),
            global_config: ambient_bundler_global_config_file(root).as_deref(),
        },
    )
    .await
}

/// The bundler environment [`bundler_loaded_manifest_with_env`] reads.
#[derive(Debug, Clone, Copy, Default)]
pub struct BundlerEnv<'a> {
    /// `BUNDLE_GEMFILE`.
    pub gemfile: Option<&'a OsStr>,
    /// `BUNDLE_LOCKFILE` (bundler 4).
    pub lockfile: Option<&'a OsStr>,
    /// `BUNDLE_APP_CONFIG`.
    pub app_config: Option<&'a OsStr>,
    /// [`bundler_ignores_config`].
    pub ignore_config: bool,
    /// [`bundler_global_config_file`].
    pub global_config: Option<&'a Path>,
}

/// [`bundler_loaded_manifest`] for the project `view` shows. A disk view
/// (or a snapshot of one) reads the ambient environment and the app config
/// like bundler; a memory view has no environment, so only its own
/// `.bundle/config` counts (its `BUNDLE_GEMFILE` and bundler 4's
/// `BUNDLE_LOCKFILE`). Either way the manifest's own `lockfile` call is
/// read through the view.
pub(crate) async fn bundler_loaded_manifest_in(
    view: &ProjectView<'_>,
) -> crate::formats::gem::manifest::LoadedManifest {
    use crate::formats::gem::manifest;
    match view {
        ProjectView::Disk(root) => bundler_loaded_manifest(root).await,
        ProjectView::Snapshot(snap) => {
            // The only files the settings probe reads: the app config, the
            // global config and `gems.rb` (the environment it also reads is
            // fixed for the run, and the directory identity of a configured
            // absolute path is not a file the snapshot fingerprints).
            let root = snap.root_reading(bundler_config_files(snap.root_reading::<&Path>([])));
            bundler_settings(root).await.resolve_in(root, view).await
        }
        ProjectView::Memory(_) => {
            let config = view.read_text(".bundle/config").await.ok();
            let gemfile = config.as_deref().and_then(manifest::config_gemfile);
            // `/` only stands in for the project root, so paths compare
            // lexically.
            let root = Path::new("/");
            BundlerSettings {
                loaded: manifest::classify_lexical(root, gemfile.as_deref()),
                lockfile_env: None,
                lockfile_config: config.as_deref().and_then(manifest::config_lockfile),
                lockfile_global: None,
                gems_rb_present: view.is_file("gems.rb"),
                lexical: true,
            }
            .resolve_in(root, view)
            .await
        }
    }
}

/// What bundler's settings say about a project, short of the manifest's
/// own `lockfile` call: the manifest it loads and the `BUNDLE_LOCKFILE`
/// tiers.
struct BundlerSettings {
    loaded: crate::formats::gem::manifest::LoadedManifest,
    lockfile_env: Option<std::ffi::OsString>,
    lockfile_config: Option<String>,
    lockfile_global: Option<String>,
    gems_rb_present: bool,
    /// The root only stands in for a project not on this disk.
    lexical: bool,
}

impl BundlerSettings {
    /// The manifest bundler loads, with its lock: bundler 4's `lockfile`
    /// call in the loaded manifest (read through `view`) outranks every
    /// `BUNDLE_LOCKFILE` tier, as `Dsl#to_definition` does (#1477).
    async fn resolve_in(
        self,
        root: &Path,
        view: &ProjectView<'_>,
    ) -> crate::formats::gem::manifest::LoadedManifest {
        let gems_rb = self.gems_rb_present;
        let call = match self.loaded.pair(gems_rb) {
            Some((manifest_name, _)) => gemfile_lockfile_call_in(view, manifest_name).await,
            None => None,
        };
        match (call, self.lexical) {
            (Some(call), false) => self.loaded.with_gemfile_lockfile(root, &call, gems_rb),
            (Some(call), true) => self
                .loaded
                .with_gemfile_lockfile_lexical(root, &call, gems_rb),
            (None, false) => self.loaded.with_lockfile(
                root,
                self.lockfile_env.as_deref(),
                self.lockfile_config.as_deref(),
                self.lockfile_global.as_deref(),
                gems_rb,
            ),
            (None, true) => {
                self.loaded
                    .with_lockfile_lexical(root, self.lockfile_config.as_deref(), gems_rb)
            }
        }
    }
}

/// The `lockfile` call bundler evaluates for `manifest` (root-relative):
/// the manifest's own, merged with those of the files it `eval_gemfile`s
/// by a literal path inside the project, followed to a bounded depth.
/// Read through `view` and decoded lossily, so a Gemfile in a legacy
/// encoding is still scanned.
async fn gemfile_lockfile_call_in(
    view: &ProjectView<'_>,
    manifest: &str,
) -> Option<crate::formats::gem::manifest::GemfileLockfile> {
    use crate::formats::gem::manifest::gemfile_lockfile;
    let mut found: Option<crate::formats::gem::manifest::GemfileLockfile> = None;
    visit_gemfiles(view, manifest, |text| {
        if let Some(call) = gemfile_lockfile(text) {
            found = Some(match found.take() {
                None => call,
                Some(prev) => prev.merge(call),
            });
        }
    })
    .await;
    found
}

/// Visit the readable literal includes. Return false when some part of
/// the manifest could not be inspected.
async fn visit_gemfiles(
    view: &ProjectView<'_>,
    manifest: &str,
    mut visit: impl FnMut(&str),
) -> bool {
    use crate::formats::gem::manifest::eval_gemfile_paths;
    use crate::utils::relpath::{is_anchored, resolve_rel};
    const MAX_FILES: usize = 32;
    let mut queue = std::collections::VecDeque::from([manifest.to_string()]);
    let mut seen: HashSet<String> = HashSet::new();
    let mut complete = true;
    while let Some(rel) = queue.pop_front() {
        if !seen.insert(rel.clone()) {
            continue;
        }
        if seen.len() > MAX_FILES {
            return false;
        }
        let Ok(bytes) = view.read_bytes(&rel).await else {
            complete = false;
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        visit(&text);
        let dir = rel.rsplit_once('/').map_or("", |(dir, _)| dir);
        let (paths, literal) = eval_gemfile_paths(&text);
        complete &= literal;
        for path in paths {
            if is_anchored(&path) {
                complete = false;
            } else if let Some(next) = resolve_rel(dir, &path, 0) {
                queue.push_back(next);
            } else {
                complete = false;
            }
        }
    }
    complete
}

/// The ONE lockfile bundler reads for the project `view` shows: the lock of
/// [`LoadedManifest::pair`](crate::formats::gem::manifest::LoadedManifest::pair)
/// — `gems.locked` when the root holds a `gems.rb` file and nothing
/// configures `BUNDLE_GEMFILE`, else `Gemfile.lock` — or `None` when
/// `BUNDLE_GEMFILE` names a manifest outside the two default pairs, or
/// bundler 4's `BUNDLE_LOCKFILE` names a lock other than the pair's own
/// (#749). A `Gemfile` + `gems.rb` twin under default discovery is `None`:
/// bundler 1.x loads the `Gemfile` and >= 2 loads `gems.rb`, and nothing
/// says which runs (#751). Every lock READER asks this (lock
/// inventory, ledger recovery, VEX discovery), so none reads a twin
/// bundler ignores (#736).
pub(crate) async fn bundler_loaded_lock_in(view: &ProjectView<'_>) -> Option<&'static str> {
    bundler_loaded_lock_diagnosed_in(view).await.ok()
}

/// [`bundler_loaded_lock_in`], with the reason when bundler loads no lock
/// socket-patch reads: the detail of the unsupported `BUNDLE_GEMFILE` /
/// `BUNDLE_LOCKFILE`, or of the `Gemfile` + `gems.rb` twin. Lock inventory surfaces it so a lockfile-only scan does not
/// skip the project's gems silently.
pub(crate) async fn bundler_loaded_lock_diagnosed_in(
    view: &ProjectView<'_>,
) -> Result<&'static str, String> {
    use crate::formats::gem::manifest::{self, LoadedManifest};
    let loaded = bundler_loaded_manifest_in(view).await;
    let gems_rb = view.is_file("gems.rb");
    if loaded == LoadedManifest::Default
        && bundler_may_see_file(view, "gems.rb")
        && bundler_may_see_file(view, "Gemfile")
    {
        return Err(manifest::twin_manifest_refusal());
    }
    match loaded.pair(gems_rb) {
        Some((_, lock)) => Ok(lock),
        None => Err(loaded.unsupported_detail().unwrap_or_default()),
    }
}

/// Whether bundler's `File.file?` may find `rel` in `view`: a regular file
/// (through symlinks on disk), or, on a memory view, a symlink, whose
/// target the view doesn't carry. The twin check fails closed on it
/// rather than guess that the link dangles.
fn bundler_may_see_file(view: &ProjectView<'_>, rel: &str) -> bool {
    view.is_file(rel) || matches!(view, ProjectView::Memory(project) if project.is_symlink(rel))
}

/// [`bundler_loaded_manifest`] with the environment passed explicitly (hermetic
/// tests).
pub async fn bundler_loaded_manifest_with_env(
    root: &Path,
    env: BundlerEnv<'_>,
) -> crate::formats::gem::manifest::LoadedManifest {
    bundler_settings_with_env(root, env)
        .await
        .resolve_in(root, &ProjectView::Disk(root))
        .await
}

/// The [`BundlerSettings`] of `root` under `env`.
async fn bundler_settings_with_env(root: &Path, env: BundlerEnv<'_>) -> BundlerSettings {
    use crate::formats::gem::manifest;
    let config = read_app_config(root, env.app_config, env.ignore_config).await;
    let config = config.as_deref();
    let gemfile = config.and_then(manifest::config_gemfile);
    // Bundler's `File.file?`, which the lock readers' `is_file` mirrors: a
    // regular file, through symlinks. A directory or a dangling symlink
    // named `gems.rb` leaves the `Gemfile` pair loaded.
    let gems_rb_present = tokio::fs::metadata(root.join("gems.rb"))
        .await
        .is_ok_and(|m| m.is_file());
    let global = read_global_config(env.global_config, env.ignore_config).await;
    let global = global.as_deref();
    BundlerSettings {
        loaded: manifest::classify(
            root,
            env.gemfile,
            gemfile.as_deref(),
            global.and_then(manifest::config_gemfile).as_deref(),
        ),
        lockfile_env: env.lockfile.map(OsStr::to_os_string),
        lockfile_config: config.and_then(manifest::config_lockfile),
        lockfile_global: global.and_then(manifest::config_lockfile),
        gems_rb_present,
        lexical: false,
    }
}

/// `Bundler.root` when the configured `BUNDLE_GEMFILE` moves it out of
/// `root`, else `None`. Bundler's root is the directory of the gemfile it
/// loads (`SharedHelpers#root`), so a gemfile in another directory (the
/// Appraisal layout, `BUNDLE_GEMFILE=gemfiles/rails_7.gemfile`) makes
/// Bundler read that directory's `.bundle/config` and resolve a relative
/// bundle path against it (#952). Only an existing file moves the root:
/// Bundler refuses a missing gemfile, so nothing installs from there.
///
/// A leading `~` expands against `home`, as in bundler's `expand_path`.
///
/// The env and global config values are the user's own machine state; a
/// value from the app config is project input, so it only moves the root
/// to a directory inside `root`, through symlinks too: the moved root's
/// stores become apply write targets.
pub(crate) async fn bundler_moved_root(
    root: &Path,
    env: BundlerEnv<'_>,
    home: Option<&Path>,
) -> Option<PathBuf> {
    use crate::formats::gem::manifest::{GemfileSetting, LoadedManifest};
    let LoadedManifest::Unsupported { value, by } =
        bundler_loaded_manifest_with_env(root, env).await
    else {
        return None;
    };
    let absolute = |p: &Path| {
        std::path::absolute(p)
            .ok()
            .and_then(|p| normalize_lexically(&p))
    };
    let gemfile = absolute(&root.join(expand_tilde(Path::new(&value), home)))?;
    let is_file = tokio::fs::metadata(&gemfile)
        .await
        .is_ok_and(|m| m.is_file());
    let dir = gemfile.parent().filter(|_| is_file)?;
    let here = absolute(root)?;
    if dir == here || same_file::is_same_file(dir, &here).unwrap_or(false) {
        return None;
    }
    if by == GemfileSetting::AppConfig {
        let canonical = |p: &Path| std::fs::canonicalize(p).ok();
        let contained = match (canonical(dir), canonical(&here)) {
            (Some(real_dir), Some(real_here)) => real_dir.starts_with(real_here),
            _ => false,
        };
        if !dir.starts_with(&here) || !contained {
            return None;
        }
    }
    Some(dir.to_path_buf())
}

/// The Bundler mirror setting that captures one of the patch-registry
/// `sources` (see [`crate::formats::gem::mirror`]), described for the
/// refusal's detail. Reads the app config (honoring `BUNDLE_APP_CONFIG`
/// and `BUNDLE_IGNORE_CONFIG`) and ambient `BUNDLE_MIRROR__...` settings.
pub async fn bundler_source_mirror(
    root: &Path,
    sources: &[&str],
) -> Option<crate::formats::gem::mirror::MirrorCapture> {
    // Keys come from the process env; values go through `bundle_env`, so
    // the unit tests see only mirrors a test holds with an `EnvGuard`.
    let environment: Vec<_> = std::env::vars_os()
        .filter_map(|(key, _)| {
            let key = key.into_string().ok()?;
            if !key.starts_with("BUNDLE_MIRROR__") {
                return None;
            }
            let value = bundle_env(&key)?.into_string().ok()?;
            Some((key, value))
        })
        .collect();
    let mirrors: Vec<_> = environment
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    bundler_source_mirror_with_env(
        root,
        sources,
        &mirrors,
        bundle_env("BUNDLE_APP_CONFIG").as_deref(),
        bundler_ignores_config(),
    )
    .await
}

/// [`bundler_source_mirror`] with the environment passed explicitly
/// (hermetic tests).
pub async fn bundler_source_mirror_with_env(
    root: &Path,
    sources: &[&str],
    mirror_environment: &[(&str, &str)],
    app_config_env: Option<&OsStr>,
    ignore_config: bool,
) -> Option<crate::formats::gem::mirror::MirrorCapture> {
    let config = read_app_config(root, app_config_env, ignore_config).await;
    crate::formats::gem::mirror::capturing_mirror(config.as_deref(), mirror_environment, sources)
}

/// Whether bundler skips its config files: `Bundler::Settings#ignore_config?`
/// is `ENV["BUNDLE_IGNORE_CONFIG"]`, so any value set (even an empty one)
/// switches them off and every setting comes from the environment alone.
pub(crate) fn bundler_ignores_config() -> bool {
    bundle_env("BUNDLE_IGNORE_CONFIG").is_some()
}

/// The app config file's text (`$BUNDLE_APP_CONFIG/config`, else
/// `<root>/.bundle/config`), or `None` when it is missing, unreadable, or
/// `ignore_config` is set — bundler's `load_config` then returns `{}`.
async fn read_app_config(
    root: &Path,
    app_config_env: Option<&OsStr>,
    ignore_config: bool,
) -> Option<String> {
    if ignore_config {
        return None;
    }
    let config = bundler_app_config_dir(root, app_config_env).join("config");
    crate::utils::fs::read_regular_to_string(&config).await.ok()
}

/// The global config file's text (see [`bundler_global_config_file`]), or
/// `None` when there is none, it is missing or unreadable, or
/// `ignore_config` is set (bundler's `load_config` skips every file then).
async fn read_global_config(global_config: Option<&Path>, ignore_config: bool) -> Option<String> {
    if ignore_config {
        return None;
    }
    crate::utils::fs::read_regular_to_string(global_config?)
        .await
        .ok()
}

/// Bundler's global (per-user) config file, following
/// `Bundler::Settings#global_config_file` exactly: `$BUNDLE_CONFIG`, else
/// `$BUNDLE_USER_CONFIG`, else `$BUNDLE_USER_HOME/config`, else
/// `~/.bundle/config` (each env value only when non-empty). This is the
/// file `bundle config set --global …` writes, and bundler consults it
/// BELOW the local app config and the environment (`Bundler::Settings`
/// priority: local → env → global → default). A relative value is read
/// against the project root, where bundler runs.
///
/// Unlike the app config file it is the user's own machine state, not
/// project input, so its values are trusted like the environment.
pub(crate) fn bundler_global_config_file(
    root: &Path,
    bundle_config_env: Option<&OsStr>,
    user_config_env: Option<&OsStr>,
    user_home_env: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    let non_empty = |v: Option<&OsStr>| v.filter(|v| !v.is_empty()).map(PathBuf::from);
    let file = non_empty(bundle_config_env)
        .or_else(|| non_empty(user_config_env))
        .or_else(|| non_empty(user_home_env).map(|h| h.join("config")))
        .or_else(|| non_empty(home).map(|h| h.join(".bundle").join("config")))?;
    Some(if file.is_absolute() {
        file
    } else {
        root.join(file)
    })
}

/// [`ambient_bundler_global_config_file`], or `None` under
/// `BUNDLE_IGNORE_CONFIG` — for the install-root probe, which takes no
/// `ignore_config` flag of its own. Env flags that shadow it are applied
/// by the tier resolver ([`BundlerPathTiers::deciding`]).
fn ambient_global_config_unless_ignored(root: &Path) -> Option<PathBuf> {
    if bundler_ignores_config() {
        None
    } else {
        ambient_bundler_global_config_file(root)
    }
}

/// Bundler's boolean coercion for a setting value (`Settings#to_bool`):
/// `false`, `f`, `no`, `n`, `0` (any case) and the empty string are
/// false, everything else is true.
pub(crate) fn bundler_truthy(value: &str) -> bool {
    !matches!(
        value.to_ascii_lowercase().as_str(),
        "false" | "f" | "no" | "n" | "0" | ""
    )
}

/// [`bundler_global_config_file`] for the ambient environment.
pub(crate) fn ambient_bundler_global_config_file(root: &Path) -> Option<PathBuf> {
    bundler_global_config_file(
        root,
        bundle_env("BUNDLE_CONFIG").as_deref(),
        bundle_env("BUNDLE_USER_CONFIG").as_deref(),
        bundle_env("BUNDLE_USER_HOME").as_deref(),
        ambient_home().as_deref(),
    )
}

/// Bundler's app-config dir for `root`, following `Bundler.app_config_path`
/// exactly: `$BUNDLE_APP_CONFIG` when set (a relative value resolves against
/// the project root, NOT the process cwd), else `<root>/.bundle` — e.g. the
/// official ruby Docker images export `BUNDLE_APP_CONFIG=/usr/local/bundle`.
/// A set-but-empty value is truthy in Ruby and selects `<root>/config`.
pub(crate) fn bundler_app_config_dir(root: &Path, env_value: Option<&OsStr>) -> PathBuf {
    match env_value {
        Some(v) => {
            let p = PathBuf::from(v);
            if p.is_absolute() {
                p
            } else {
                root.join(p)
            }
        }
        None => root.join(".bundle"),
    }
}

/// Why an installed prebuild could neither be selected nor ruled out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundlerPlatformUncertainty {
    Manifest,
    Include,
    DynamicName,
    Declaration,
}

/// The per-gem settings observed without executing any Ruby.
#[derive(Default)]
pub struct BundlerRubyPlatforms {
    choices: HashMap<String, Option<bool>>,
    unattributed: Option<BundlerPlatformUncertainty>,
    /// The gems with a forcing declaration Bundler can leave out of a
    /// run (a group, a `platforms` or an `install_if` option).
    excludable: HashSet<String>,
}

impl BundlerRubyPlatforms {
    fn record(&mut self, name: String, choice: Option<bool>) {
        // A second declaration, including in an eval_gemfile, can only
        // settle the same choice when both declarations agree.
        self.choices
            .entry(name)
            .and_modify(|existing| {
                if *existing != choice {
                    *existing = None;
                }
            })
            .or_insert(choice);
    }

    pub fn uncertainty(&self, name: &str) -> Option<BundlerPlatformUncertainty> {
        self.unattributed.or_else(|| {
            (self.choices.get(name) == Some(&None))
                .then_some(BundlerPlatformUncertainty::Declaration)
        })
    }

    /// `None` means the installed prebuild might be loaded. A scan can
    /// neither replace it safely nor assume the project runs the ruby gem.
    pub fn forces_ruby(&self, name: &str) -> Option<bool> {
        if self.unattributed.is_some() {
            None
        } else {
            self.choices.get(name).copied().unwrap_or(Some(false))
        }
    }

    /// Whether the ruby platform is forced for the gem in every run:
    /// [`Self::forces_ruby`], by a declaration no group, `platforms` or
    /// `install_if` option can leave out. Where one can, the gem may
    /// still load as another gem's dependency, and then nothing forces
    /// it. For a check that must not vouch for a prebuild.
    pub fn always_forces_ruby(&self, name: &str) -> bool {
        self.forces_ruby(name) == Some(true) && !self.excludable.contains(name)
    }
}

/// Whether Bundler may load an implicit platform build of a gem listed
/// only as its ruby version. A global force setting or a specific locked
/// platform rules it out. Keep indeterminate choices separate so callers
/// can report them without overwriting a different project's install.
pub async fn bundler_ruby_platforms(root: &Path) -> Option<BundlerRubyPlatforms> {
    if bundler_forces_ruby_platform_with_env(
        root,
        bundle_env("BUNDLE_FORCE_RUBY_PLATFORM").as_deref(),
        bundle_env("BUNDLE_APP_CONFIG").as_deref(),
        bundler_ignores_config(),
        ambient_bundler_global_config_file(root).as_deref(),
    )
    .await
    {
        return None;
    }
    let view = ProjectView::Disk(root);
    let Some(lock) = bundler_loaded_lock_in(&view).await else {
        // Combining declarations from both candidates can treat an
        // option on the inactive manifest as a definite setting.
        return Some(BundlerRubyPlatforms {
            unattributed: Some(BundlerPlatformUncertainty::Manifest),
            ..Default::default()
        });
    };
    // Bundler's LazySpecification materializes the exact locked spec
    // when the most specific locked platform is non-generic. Even a
    // foreign specific platform outranks a generic ruby entry.
    if let Ok(text) = view.read_text(lock).await {
        if crate::formats::gem::locked_platforms(&text)
            .iter()
            .any(|p| *p != "ruby")
        {
            return None;
        }
    }
    Some(declared_ruby_platforms(&view, lock).await)
}

/// The `force_ruby_platform` choices the manifest of the lock `lock`
/// declares, with the manifests it loads through `eval_gemfile`.
async fn declared_ruby_platforms(view: &ProjectView<'_>, lock: &str) -> BundlerRubyPlatforms {
    let manifest = crate::formats::gem::bundler_manifest_for(lock);
    let mut forced = BundlerRubyPlatforms::default();
    let complete = visit_gemfiles(view, manifest, |text| {
        let local = forced_ruby_declarations(text);
        for (name, choice) in local.choices {
            forced.record(name, choice);
        }
        forced.unattributed = forced.unattributed.or(local.unattributed);
        forced.excludable.extend(local.excludable);
    })
    .await;
    if !complete {
        forced.unattributed = Some(BundlerPlatformUncertainty::Include);
    }
    forced
}

/// The gems of a project that Bundler loads as their ruby gem, for a
/// check that must not vouch for a copy it did not read
/// ([`gems_loaded_as_ruby_gem`]).
pub struct RubyGemLoads {
    /// The lock Bundler loads, relative to the project root. `None` when
    /// there is none socket-patch reads; `ruby` is then all `false`.
    pub lock: Option<&'static str>,
    /// Element `i` answers the `i`th gem asked about.
    pub ruby: Vec<bool>,
}

/// Whether Bundler is certain to load the ruby gem (`<name>-<version>`),
/// and no precompiled build, of each gem of `purls` for the project at
/// `root`. Both must hold:
///
/// - the lock Bundler loads names the gem as its ruby gem alone
///   (`nokogiri (1.18.10)`, with no `nokogiri (1.18.10-<platform>)`
///   beside it). A lock Bundler would refuse (a merge conflict) names
///   nothing;
/// - the ruby platform is forced: by Bundler's `force_ruby_platform`
///   setting (written the way a current Bundler reads it: `KEY: value`,
///   with a space after the colon), or by one unconditional
///   `force_ruby_platform: true` on the gem in the active manifest that
///   no group, `platforms` or
///   `install_if` option can leave out of a run
///   ([`BundlerRubyPlatforms::always_forces_ruby`]).
///
/// Everything else is `false`. With only `PLATFORMS ruby` and nothing
/// forced, Bundler loads the machine's precompiled build where one is
/// installed, and an unclear declaration settles nothing. A specific
/// platform under `PLATFORMS` is not counted either: a current Bundler
/// then takes the exact build the lock names, but Bundler 2.1 and earlier
/// pick the best installed build, and so does JRuby under a `java`
/// platform, and the lock does not say which Bundler runs. This is
/// stricter than [`bundler_ruby_platforms`], which a scan asks before it
/// replaces a copy and so reads every doubt as "leave the prebuild
/// alone".
pub async fn gems_loaded_as_ruby_gem(root: &Path, purls: &[String]) -> RubyGemLoads {
    gems_loaded_as_ruby_gem_with_env(
        root,
        purls,
        bundle_env("BUNDLE_FORCE_RUBY_PLATFORM").as_deref(),
        bundle_env("BUNDLE_APP_CONFIG").as_deref(),
        bundler_ignores_config(),
        ambient_bundler_global_config_file(root).as_deref(),
    )
    .await
}

/// [`gems_loaded_as_ruby_gem`] with the environment passed explicitly
/// (hermetic tests).
pub async fn gems_loaded_as_ruby_gem_with_env(
    root: &Path,
    purls: &[String],
    setting_env: Option<&OsStr>,
    app_config_env: Option<&OsStr>,
    ignore_config: bool,
    global_config: Option<&Path>,
) -> RubyGemLoads {
    let mut loads = RubyGemLoads {
        lock: None,
        ruby: vec![false; purls.len()],
    };
    let view = ProjectView::Disk(root);
    let Some(lock) = bundler_loaded_lock_in(&view).await else {
        return loads;
    };
    let Ok(text) = view.read_text(lock).await else {
        return loads;
    };
    if crate::formats::gem::locked_versions(&text).is_none() {
        return loads;
    }
    loads.lock = Some(lock);
    let alone: Vec<bool> = crate::formats::gem::locked_gem_builds(&text, purls)
        .iter()
        .map(|builds| matches!(builds.as_slice(), [build] if build.platform.is_none()))
        .collect();
    if !alone.contains(&true) {
        return loads;
    }
    if bundler_certainly_forces_ruby_platform(
        root,
        setting_env,
        app_config_env,
        ignore_config,
        global_config,
    )
    .await
    {
        loads.ruby = alone;
        return loads;
    }
    let declared = declared_ruby_platforms(&view, lock).await;
    for ((purl, alone), ruby) in purls.iter().zip(alone).zip(&mut loads.ruby) {
        *ruby = alone
            && crate::utils::purl::purl_parts(purl)
                .is_some_and(|(_, name, _)| declared.always_forces_ruby(&name));
    }
    loads
}

fn forced_ruby_declarations(text: &str) -> BundlerRubyPlatforms {
    declaration_choices(text, crate::formats::gem::declarations::declarations(text))
}

fn declaration_choices(
    text: &str,
    calls: crate::formats::gem::declarations::Declarations,
) -> BundlerRubyPlatforms {
    let mut forced = BundlerRubyPlatforms {
        unattributed: calls
            .dynamic_may_force_ruby
            .then_some(BundlerPlatformUncertainty::DynamicName),
        ..Default::default()
    };
    for decl in calls.literal {
        let choice = decl.force_ruby_platform(text);
        if choice == Some(true) && decl.excludable(text) {
            forced.excludable.insert(decl.name.clone());
        }
        forced.record(decl.name, choice);
    }
    forced
}

/// Bundler reads the app config, then the environment, then global
/// config. An explicit empty value is false and shadows lower tiers.
async fn bundler_forces_ruby_platform_with_env(
    root: &Path,
    setting_env: Option<&OsStr>,
    app_config_env: Option<&OsStr>,
    ignore_config: bool,
    global_config: Option<&Path>,
) -> bool {
    let app = read_app_config(root, app_config_env, ignore_config).await;
    let global = read_global_config(global_config, ignore_config).await;
    force_ruby_platform_setting(
        app.as_deref(),
        setting_env,
        global.as_deref(),
        bundle_config_setting_including_empty,
    )
}

/// The `force_ruby_platform` setting across Bundler's tiers (the app
/// config text, the environment, the global config text), with `read`
/// taking the key's value from a config text.
fn force_ruby_platform_setting(
    app: Option<&str>,
    setting_env: Option<&OsStr>,
    global: Option<&str>,
    read: fn(&str, &str) -> Option<String>,
) -> bool {
    const KEY: &str = "BUNDLE_FORCE_RUBY_PLATFORM";
    let setting = app
        .and_then(|text| read(text, KEY))
        .or_else(|| setting_env.map(|value| value.to_string_lossy().into_owned()))
        .or_else(|| global.and_then(|text| read(text, KEY)));
    setting.as_deref().is_some_and(bundler_truthy)
}

/// [`bundle_config_setting_including_empty`], for the lines a current
/// Bundler reads as a setting: the key, the colon, then white space or
/// the end of the line. Bundler takes `BUNDLE_FORCE_RUBY_PLATFORM:true`
/// (no space) for no setting at all.
fn spaced_bundle_config_setting(contents: &str, key: &str) -> Option<String> {
    let mut found = None;
    for line in contents.lines() {
        let rest = line.strip_prefix(key).and_then(|r| r.strip_prefix(':'));
        if let Some(rest) = rest.filter(|r| r.is_empty() || r.starts_with(char::is_whitespace)) {
            found = Some(unquote_bundle_config_value(rest).to_string());
        }
    }
    found
}

/// Whether Bundler's `force_ruby_platform` setting is on however the
/// config files are read, for a check that must not vouch for a
/// prebuild. A current Bundler ignores a config line with no space after
/// the colon (`BUNDLE_FORCE_RUBY_PLATFORM:true`) and falls through to the
/// next tier, where a lenient reader stops at it. The setting counts
/// only when both readings say it is on.
async fn bundler_certainly_forces_ruby_platform(
    root: &Path,
    setting_env: Option<&OsStr>,
    app_config_env: Option<&OsStr>,
    ignore_config: bool,
    global_config: Option<&Path>,
) -> bool {
    let app = read_app_config(root, app_config_env, ignore_config).await;
    let global = read_global_config(global_config, ignore_config).await;
    let readers: [fn(&str, &str) -> Option<String>; 2] = [
        spaced_bundle_config_setting,
        bundle_config_setting_including_empty,
    ];
    readers.into_iter().all(|read| {
        force_ruby_platform_setting(app.as_deref(), setting_env, global.as_deref(), read)
    })
}

/// Compatibility query for explicit ruby-platform settings, in the order
/// of `names`. A global force setting counts for all gems. Otherwise each
/// default manifest present must declare the gem unconditionally with
/// `force_ruby_platform: true` and contain no computed gem names.
///
/// This checks the top-level files without selecting a manifest, following
/// includes or interpreting the lock. A `false` answer includes uncertainty.
/// Use [`bundler_ruby_platforms`] before judging or replacing an installed
/// prebuild. It preserves unknown settings and follows the loaded manifest.
pub async fn gems_forced_to_ruby_platform(root: &Path, names: &[String]) -> Vec<bool> {
    gems_forced_to_ruby_platform_with_env(
        root,
        names,
        bundle_env("BUNDLE_FORCE_RUBY_PLATFORM").as_deref(),
        bundle_env("BUNDLE_APP_CONFIG").as_deref(),
        bundler_ignores_config(),
        ambient_bundler_global_config_file(root).as_deref(),
    )
    .await
}

/// [`gems_forced_to_ruby_platform`] with the environment passed explicitly
/// (hermetic tests).
pub async fn gems_forced_to_ruby_platform_with_env(
    root: &Path,
    names: &[String],
    setting_env: Option<&OsStr>,
    app_config_env: Option<&OsStr>,
    ignore_config: bool,
    global_config: Option<&Path>,
) -> Vec<bool> {
    if bundler_forces_ruby_platform_with_env(
        root,
        setting_env,
        app_config_env,
        ignore_config,
        global_config,
    )
    .await
    {
        return vec![true; names.len()];
    }
    let mut manifests = Vec::new();
    for manifest in ["Gemfile", "gems.rb"] {
        let path = root.join(manifest);
        let text = match crate::utils::fs::read_regular_to_string(&path).await {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return vec![false; names.len()],
        };
        let calls = crate::formats::gem::declarations::declarations(&text);
        if calls.dynamic {
            return vec![false; names.len()];
        }
        manifests.push(declaration_choices(&text, calls));
    }
    names
        .iter()
        .map(|name| {
            !manifests.is_empty() && manifests.iter().all(|m| m.forces_ruby(name) == Some(true))
        })
        .collect()
}

/// Bundler's app cache dir for `root` — where `bundle cache` writes and
/// `bundle install` installs from in preference to fetching
/// (`Bundler.app_cache`: `<root>/<cache_path>`, default `vendor/cache`).
/// Reads the ambient `BUNDLE_CACHE_PATH` / `BUNDLE_APP_CONFIG`.
pub async fn bundler_app_cache_dir(root: &Path) -> PathBuf {
    bundler_app_cache_dir_with_env(
        root,
        bundle_env("BUNDLE_CACHE_PATH").as_deref(),
        bundle_env("BUNDLE_APP_CONFIG").as_deref(),
        bundler_ignores_config(),
        ambient_bundler_global_config_file(root).as_deref(),
    )
    .await
}

/// [`bundler_app_cache_dir`] with the environment passed explicitly
/// (hermetic tests). The `cache_path` setting follows `Bundler::Settings`
/// priority like every other key: the app config file's
/// `BUNDLE_CACHE_PATH:` (`bundle config set --local cache_path …`) first,
/// then the `BUNDLE_CACHE_PATH` environment variable, then the global
/// config file's `BUNDLE_CACHE_PATH:` (`bundle config set --global
/// cache_path …`, see [`bundler_global_config_file`]). A relative value is
/// read against the project root; an absolute one stands alone (bundler
/// `Pathname#join`s it onto the root). The result is only ever READ (a
/// committed archive is hashed and named in a warning), so unlike a
/// config-sourced `BUNDLE_PATH` it needs no containment: a value that
/// points outside the project names exactly the file bundler installs from.
/// With `ignore_config` ([`bundler_ignores_config`]) both files are skipped
/// and only the environment and the default count.
pub async fn bundler_app_cache_dir_with_env(
    root: &Path,
    cache_env: Option<&OsStr>,
    app_config_env: Option<&OsStr>,
    ignore_config: bool,
    global_config: Option<&Path>,
) -> PathBuf {
    // Component-wise, so `vendor/gems` uses the native separator.
    let resolve = |value: PathBuf| root.join(normalize_lexically(&value).unwrap_or(value));
    let cache_path = |text: Option<String>| async {
        let text = text?;
        bundle_config_dir_reading(
            bundle_config_setting(&text, "BUNDLE_CACHE_PATH"),
            legacy_bundle_config_setting(&text, "BUNDLE_CACHE_PATH"),
            |value| resolve(PathBuf::from(value)),
        )
        .await
        .map(PathBuf::from)
    };
    let mut configured = cache_path(read_app_config(root, app_config_env, ignore_config).await)
        .await
        .or_else(|| cache_env.filter(|v| !v.is_empty()).map(PathBuf::from));
    if configured.is_none() {
        configured = cache_path(read_global_config(global_config, ignore_config).await).await;
    }
    match configured {
        Some(value) => resolve(value),
        None => root.join("vendor").join("cache"),
    }
}

/// Resolve a trusted (ENV-sourced) `BUNDLE_PATH` value against the project
/// root. Bundler `File.expand_path`s the value: a leading `~` expands to
/// the user's home, and a relative path resolves against the directory of
/// the Gemfile (`Bundler.root`), not the process cwd — the same rule
/// [`bundler_app_config_dir`] follows for
/// `BUNDLE_APP_CONFIG`. `.`/`..` segments are folded lexically so the same
/// physical root spelled two ways dedups to one probe; a value that pops
/// above its own root keeps its unnormalized spelling (it is only ever
/// probed, and the env value is the user's own machine state — no
/// containment applies, unlike [`resolve_config_bundle_path`]).
fn resolve_bundle_path(root: &Path, value: &Path, home: Option<&Path>) -> PathBuf {
    let expanded = expand_tilde(value, home);
    let resolved = if expanded.is_absolute() {
        expanded
    } else {
        root.join(expanded)
    };
    normalize_lexically(&resolved).unwrap_or(resolved)
}

/// Whether two resolved install roots are one directory: equal once made
/// absolute and lexically normalized (under a relative `--cwd` a config
/// value's `..` stays in front of the root, and a `path` of `.` resolves
/// to the empty path), or the same directory on disk behind a link.
fn is_same_root(a: &Path, b: &Path) -> bool {
    use crate::utils::relpath::absolute_lexically;
    absolute_lexically(a) == absolute_lexically(b)
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(a), Ok(b)) if a == b
        )
}

/// Resolve a CONFIG-sourced `BUNDLE_PATH` value (bundler's app config file
/// — typically a committed `.bundle/config`) into an install root, or
/// `None` when the containment policy refuses it.
///
/// SECURITY: unlike the environment variable (the user's own machine
/// state), a repo-committed `.bundle/config` is attacker-authored input —
/// and the resolved root becomes a scan target and, via `apply`, a WRITE
/// target. An absolute value (`/usr/local/…`) or a `..` traversal
/// (`../sibling-checkout`) must not let a malicious clone direct patch
/// writes outside the project. Policy: after `~` expansion and lexical
/// `.`/`..` normalization, the root must stay contained in the project
/// root — the same containment posture as the composer crawler's
/// `install-path` guard. Out-of-tree bundle paths stay reachable via the
/// trusted env `BUNDLE_PATH`.
fn resolve_config_bundle_path(
    project_root: &Path,
    value: &str,
    home: Option<&Path>,
) -> Option<PathBuf> {
    let expanded = expand_tilde(Path::new(value), home);
    // Anything rooted takes the strict prefix check — not just
    // `is_absolute()`: on Windows a root-relative `\evil` or drive-relative
    // `C:evil` is NOT "absolute" yet `Path::join` substitutes it for (part
    // of) the base, so routing it through the relative branch would escape
    // containment.
    let rooted = expanded.has_root()
        || matches!(
            expanded.components().next(),
            Some(std::path::Component::Prefix(_))
        );
    if rooted {
        // Contained iff it normalizes to somewhere under the project root.
        // The comparison base must be absolute too: the CLI's default
        // `--cwd .` is relative, and `starts_with` against a relative (or
        // empty) base would trivially pass. `std::path::absolute` is
        // lexical (no symlink resolution), matching the normalization here;
        // if it cannot produce a base, fail closed.
        let normalized = normalize_lexically(&expanded)?;
        let base = std::path::absolute(project_root).ok()?;
        let base = normalize_lexically(&base)?;
        (!base.as_os_str().is_empty() && normalized.starts_with(&base)).then_some(normalized)
    } else {
        // A relative value is contained by construction unless its `..`
        // segments climb out of the project root — `normalize_lexically`
        // fails closed on exactly that.
        let contained = normalize_lexically(&expanded)?;
        let joined = project_root.join(contained);
        Some(normalize_lexically(&joined).unwrap_or(joined))
    }
}

/// Extract the effective `BUNDLE_PATH:` value from bundler's app config
/// file contents. The file is flat YAML bundler writes itself
/// (`---\nBUNDLE_PATH: "vendor/bundle"\n`), so a line-based scrape is enough
/// — matching the repo convention of line-parsing Cargo.toml rather than
/// pulling in a format crate. Quoted values (bundler double-quotes what it
/// writes) are unwrapped; an empty value counts as unset. Sibling keys like
/// `BUNDLE_PATH__SYSTEM:` must not match the path key — the prefix requires
/// the colon immediately after `BUNDLE_PATH`.
///
/// `BUNDLE_PATH__SYSTEM: "true"` (bundler's `path.system` setting), or a
/// falsy `BUNDLE_DISABLE_SHARED_GEMS` (#1931), makes
/// bundler IGNORE any recorded path and use the system/default gem home, so
/// the whole config entry parses as unset — the caller then falls through
/// to the `gem env` homes, which is exactly where those gems live. The flag
/// goes through Bundler's own coercion ([`bundler_truthy`]), so `"1"` or
/// `"yes"` count too, while `"false"` leaves the recorded path in effect.
fn parse_bundle_config_path(contents: &str) -> Option<String> {
    parse_bundle_config_path_with(contents, unquote_bundle_config_value)
}

/// [`parse_bundle_config_path`] as a Bundler before 2.5.6 reads it (see
/// [`unquote_legacy_bundle_config_value`]).
fn parse_legacy_bundle_config_path(contents: &str) -> Option<String> {
    parse_bundle_config_path_with(contents, unquote_legacy_bundle_config_value)
}

fn parse_bundle_config_path_with(contents: &str, unquote: fn(&str) -> &str) -> Option<String> {
    let mut path: Option<String> = None;
    let mut path_system = false;
    let mut shared_gems = false;
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("BUNDLE_PATH:") {
            let v = unquote(rest);
            if !v.is_empty() {
                path = Some(v.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("BUNDLE_PATH__SYSTEM:") {
            path_system = bundler_truthy(unquote(rest));
        } else if let Some(rest) = line.strip_prefix("BUNDLE_DISABLE_SHARED_GEMS:") {
            shared_gems = !bundler_truthy(unquote(rest));
        }
    }
    // The same system-home rule as [`BundlerPathSettings::uses_system_gems`].
    if path_system || shared_gems {
        None
    } else {
        path
    }
}

/// The effective `<key>:` value of a bundler app config file (flat YAML
/// that bundler writes itself, `---\nBUNDLE_GEMFILE: "Gemfile.next"\n`):
/// the last entry for the exact key wins, quotes are unwrapped, and an
/// empty value counts as unset. The colon must follow the key directly, so
/// `BUNDLE_PATH__SYSTEM:` never matches `BUNDLE_PATH`.
pub(crate) fn bundle_config_setting(contents: &str, key: &str) -> Option<String> {
    bundle_config_setting_including_empty(contents, key).filter(|value| !value.is_empty())
}

/// Like [`bundle_config_setting`], but retains an explicitly empty string:
/// Bundler's setting tiers stop at a present value even when it names no
/// path. Callers that decide whether a lower tier applies need presence,
/// not just a non-empty value.
pub(crate) fn bundle_config_setting_including_empty(contents: &str, key: &str) -> Option<String> {
    bundle_config_setting_with(contents, key, unquote_bundle_config_value)
}

/// [`bundle_config_setting`] as a Bundler before 2.5.6 reads it (see
/// [`unquote_legacy_bundle_config_value`]).
fn legacy_bundle_config_setting(contents: &str, key: &str) -> Option<String> {
    bundle_config_setting_with(contents, key, unquote_legacy_bundle_config_value)
        .filter(|value| !value.is_empty())
}

fn bundle_config_setting_with(
    contents: &str,
    key: &str,
    unquote: fn(&str) -> &str,
) -> Option<String> {
    let mut found = None;
    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix(key).and_then(|r| r.strip_prefix(':')) {
            found = Some(unquote(rest).to_string());
        }
    }
    found
}

/// Unwrap one bundler app-config scalar the way Bundler's config loader
/// does (`Gem::YAMLSerializer`, RubyGems 3.5.6+, which Bundler 2.4+ uses
/// when present; Bundler's own copy from 2.5.6): trim, strip one matching
/// pair of double or single quotes (bundler double-quotes what it writes),
/// then `strip_comment` — cut the value at its first `#` and trim, unless
/// it starts with `#` (#951). The quote pair must close the line, so
/// `"vendor/bundle" # note` keeps its quotes, as it does for Bundler.
pub(crate) fn unquote_bundle_config_value(rest: &str) -> &str {
    let v = rest.trim();
    strip_bundle_config_comment(unquote_matching_pair(v).unwrap_or(v))
}

/// [`unquote_bundle_config_value`] for the loader Bundler used before
/// `strip_comment` (Bundler < 2.4, or 2.4–2.5.5 on RubyGems < 3.5.6): the
/// `# comment` stays part of the value.
fn unquote_legacy_bundle_config_value(rest: &str) -> &str {
    let v = rest.trim();
    unquote_matching_pair(v).unwrap_or(v)
}

fn unquote_matching_pair(v: &str) -> Option<&str> {
    v.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
}

/// Bundler's `YAMLSerializer#strip_comment`.
fn strip_bundle_config_comment(v: &str) -> &str {
    match v.split_once('#') {
        Some((value, _)) if !v.starts_with('#') => value.trim(),
        _ => v,
    }
}

/// A directory setting whose value carries a `# comment` reads differently
/// in the two Bundler config-loader eras (see
/// [`unquote_legacy_bundle_config_value`]), and the installed Bundler's era
/// is not known here. Bundler creates the directory it uses, so take the
/// current reading unless only the legacy reading's directory exists.
/// Values without a comment read the same in both eras.
///
/// Only two directory readings are weighed against each other. When the
/// current reading is unset — e.g. a commented `path.system: true` that
/// only the current loader honours — the legacy path's directory is no
/// evidence of the era (it may be a leftover install, the #915 shape), so
/// the current reading stands.
async fn bundle_config_dir_reading(
    current: Option<String>,
    legacy: Option<String>,
    resolve: impl Fn(&str) -> PathBuf,
) -> Option<String> {
    let (Some(value), Some(legacy)) = (current.as_deref(), legacy) else {
        return current;
    };
    if value == legacy {
        return current;
    }
    let is_dir = |path: PathBuf| async move {
        tokio::fs::metadata(path)
            .await
            .is_ok_and(|meta| meta.is_dir())
    };
    if !is_dir(resolve(value)).await && is_dir(resolve(&legacy)).await {
        Some(legacy)
    } else {
        current
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1919: the unit tests see a `BUNDLE_*` var or `HOME` only while a
    /// test holds it with an `EnvGuard`, never the developer's own.
    #[test]
    #[serial_test::serial]
    fn bundler_env_sees_only_guarded_variables() {
        let home = tempfile::tempdir().unwrap();
        // Set outside any guard, the way a developer's shell export
        // reaches the test process.
        // A key no code reads, so a `gem` child spawned meanwhile by a
        // non-serial test can't be affected.
        const PROBE: &str = "BUNDLE_SOCKET_PATCH_SEAM_PROBE";
        std::env::set_var(PROBE, "/elsewhere/Gemfile");
        let unguarded = bundle_env(PROBE);
        std::env::remove_var(PROBE);
        assert_eq!(unguarded, None);
        assert_eq!(ambient_home(), None);
        {
            let _g = crate::test_env::EnvGuard::many([
                (
                    "BUNDLE_GEMFILE",
                    Some(std::ffi::OsStr::new("/held/Gemfile")),
                ),
                ("HOME", Some(home.path().as_os_str())),
            ]);
            assert_eq!(
                bundle_env("BUNDLE_GEMFILE").as_deref(),
                Some(std::ffi::OsStr::new("/held/Gemfile"))
            );
            assert_eq!(
                ambient_home().map(PathBuf::from).as_deref(),
                Some(home.path())
            );
        }
        assert_eq!(bundle_env("BUNDLE_GEMFILE"), None);
    }

    /// #952: only an existing gemfile in another directory moves
    /// `Bundler.root`; one in the project root, a missing file, or an app
    /// config value (project input) naming a directory outside the
    /// project leaves discovery at the project root.
    #[tokio::test]
    async fn moved_root_follows_an_existing_gemfile_in_another_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("app");
        let outside = tmp.path().join("elsewhere");
        for dir in [root.join("gemfiles"), outside.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        for file in [
            root.join("Gemfile"),
            root.join("Gemfile.next"),
            root.join("gemfiles/alt.gemfile"),
            outside.join("Gemfile"),
        ] {
            std::fs::write(file, "gem \"foo\"\n").unwrap();
        }
        // `~` is the temp dir, so `~/app/...` names the project's files.
        let home = tmp.path().to_path_buf();
        let moved = |gemfile: Option<&'static str>| {
            let root = root.clone();
            let home = home.clone();
            async move {
                bundler_moved_root(
                    &root,
                    BundlerEnv {
                        gemfile: gemfile.map(OsStr::new),
                        ..BundlerEnv::default()
                    },
                    Some(&home),
                )
                .await
            }
        };
        let gemfiles = std::path::absolute(root.join("gemfiles")).unwrap();
        assert_eq!(
            moved(Some("gemfiles/alt.gemfile")).await,
            Some(gemfiles.clone())
        );
        assert_eq!(
            moved(Some("./gemfiles/../gemfiles/alt.gemfile")).await,
            Some(gemfiles.clone())
        );
        assert_eq!(moved(None).await, None);
        assert_eq!(moved(Some("Gemfile")).await, None);
        assert_eq!(moved(Some("Gemfile.next")).await, None);
        assert_eq!(moved(Some("gemfiles/missing.gemfile")).await, None);
        assert_eq!(moved(Some("gemfiles")).await, None, "a directory");
        assert_eq!(
            moved(Some("~/app/gemfiles/alt.gemfile")).await,
            Some(gemfiles.clone())
        );
        // The user's own environment may point anywhere.
        assert_eq!(
            moved(Some("../elsewhere/Gemfile")).await,
            Some(std::path::absolute(&outside).unwrap())
        );

        // A committed app config may move the root inside the project
        // only: the moved root's stores become apply write targets.
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join("linked")).unwrap();
        for (value, expected) in [
            ("gemfiles/alt.gemfile", Some(gemfiles.clone())),
            ("../elsewhere/Gemfile", None),
            // A committed symlink must not carry the root out either.
            #[cfg(unix)]
            ("linked/Gemfile", None),
        ] {
            std::fs::write(
                root.join(".bundle/config"),
                format!("---\nBUNDLE_GEMFILE: \"{value}\"\n"),
            )
            .unwrap();
            assert_eq!(moved(None).await, expected, "{value}");
        }
    }

    #[tokio::test]
    async fn loaded_manifest_reads_the_app_config_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".bundle")).unwrap();
        std::fs::write(
            dir.path().join(".bundle/config"),
            "---\nBUNDLE_GEMFILE: \"Gemfile.next\"\n",
        )
        .unwrap();
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert!(matches!(
            m,
            crate::formats::gem::manifest::LoadedManifest::Unsupported {
                by: crate::formats::gem::manifest::GemfileSetting::AppConfig,
                ..
            }
        ));
        // BUNDLE_APP_CONFIG moves the config file away from `.bundle`.
        let m = bundler_loaded_manifest_with_env(
            dir.path(),
            BundlerEnv {
                app_config: Some(std::ffi::OsStr::new("elsewhere")),
                ..BundlerEnv::default()
            },
        )
        .await;
        assert_eq!(m, crate::formats::gem::manifest::LoadedManifest::Default);
        // BUNDLE_IGNORE_CONFIG: bundler reads no config file at all.
        let m = bundler_loaded_manifest_with_env(
            dir.path(),
            BundlerEnv {
                ignore_config: true,
                ..BundlerEnv::default()
            },
        )
        .await;
        assert_eq!(m, crate::formats::gem::manifest::LoadedManifest::Default);
    }

    /// #507: a committed `bundle config set --local gemfile Gemfile.next`
    /// beats an exported `BUNDLE_GEMFILE=Gemfile`, as in bundler, so the run
    /// refuses instead of wiring the `Gemfile` bundler ignores.
    #[tokio::test]
    async fn loaded_manifest_app_config_beats_the_environment() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".bundle")).unwrap();
        std::fs::write(
            dir.path().join(".bundle/config"),
            "---\nBUNDLE_GEMFILE: \"Gemfile.next\"\n",
        )
        .unwrap();
        let m = bundler_loaded_manifest_with_env(
            dir.path(),
            BundlerEnv {
                gemfile: Some(std::ffi::OsStr::new("Gemfile")),
                ..BundlerEnv::default()
            },
        )
        .await;
        assert_eq!(
            m,
            crate::formats::gem::manifest::LoadedManifest::Unsupported {
                value: "Gemfile.next".into(),
                by: crate::formats::gem::manifest::GemfileSetting::AppConfig,
            }
        );
    }

    /// #749: bundler only counts a `gems.rb` that `File.file?` accepts (a
    /// regular file, through symlinks). A directory or a dangling symlink
    /// named `gems.rb` leaves the `Gemfile` pair loaded, so
    /// `BUNDLE_LOCKFILE: gems.locked` names a lock other than its own and
    /// must stay unsupported rather than bind `Gemfile.lock`.
    #[tokio::test]
    async fn a_non_regular_gems_rb_does_not_make_gems_locked_the_pairs_lock() {
        use crate::formats::gem::manifest::LoadedManifest;
        let config = "---\nBUNDLE_LOCKFILE: \"gems.locked\"\n";
        let project = |make_gems_rb: &dyn Fn(&Path)| {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join(".bundle")).unwrap();
            std::fs::write(dir.path().join(".bundle/config"), config).unwrap();
            std::fs::write(dir.path().join("Gemfile"), "gem \"rack\"\n").unwrap();
            make_gems_rb(&dir.path().join("gems.rb"));
            dir
        };
        let dir = project(&|p| std::fs::create_dir(p).unwrap());
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert!(
            matches!(m, LoadedManifest::UnsupportedLockfile { .. }),
            "directory gems.rb: {m:?}"
        );
        #[cfg(unix)]
        {
            let dir = project(&|p| std::os::unix::fs::symlink("missing.rb", p).unwrap());
            let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
            assert!(
                matches!(m, LoadedManifest::UnsupportedLockfile { .. }),
                "dangling gems.rb: {m:?}"
            );
            // A symlink to a regular gems.rb is one bundler loads.
            let dir = project(&|p| {
                std::fs::write(p.with_file_name("real.rb"), "gem \"rack\"\n").unwrap();
                std::os::unix::fs::symlink("real.rb", p).unwrap();
            });
            let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
            assert_eq!(m, LoadedManifest::Default);
        }
    }

    /// #749: bundler 4's configured lockfile (`BUNDLE_LOCKFILE`, the
    /// environment first, then the app config) naming anything but the
    /// loaded pair's own lock is unsupported; naming that lock is a no-op.
    #[tokio::test]
    async fn loaded_manifest_reads_the_lockfile_setting() {
        use crate::formats::gem::manifest::{GemfileSetting, LoadedManifest};
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".bundle")).unwrap();
        let config = |value: &str| {
            std::fs::write(
                dir.path().join(".bundle/config"),
                format!("---\nBUNDLE_LOCKFILE: \"{value}\"\n"),
            )
            .unwrap()
        };
        config("custom.lock");
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert_eq!(
            m,
            LoadedManifest::UnsupportedLockfile {
                value: "custom.lock".into(),
                by: GemfileSetting::AppConfig
            }
        );
        assert_eq!(m.pair(false), None);
        // The environment wins over the app config, as in `Bundler::CLI`.
        let m = bundler_loaded_manifest_with_env(
            dir.path(),
            BundlerEnv {
                lockfile: Some(std::ffi::OsStr::new("Gemfile.lock")),
                ..BundlerEnv::default()
            },
        )
        .await;
        assert_eq!(m, LoadedManifest::Default);
        let m = bundler_loaded_manifest_with_env(
            dir.path(),
            BundlerEnv {
                lockfile: Some(std::ffi::OsStr::new("other.lock")),
                ..BundlerEnv::default()
            },
        )
        .await;
        assert!(matches!(
            m,
            LoadedManifest::UnsupportedLockfile {
                by: GemfileSetting::Env,
                ..
            }
        ));
        // BUNDLE_IGNORE_CONFIG drops the app config value.
        let m = bundler_loaded_manifest_with_env(
            dir.path(),
            BundlerEnv {
                ignore_config: true,
                ..BundlerEnv::default()
            },
        )
        .await;
        assert_eq!(m, LoadedManifest::Default);
        // The default lock of the pair bundler loads is a no-op; with a
        // gems.rb, that lock is gems.locked, not Gemfile.lock.
        config("Gemfile.lock");
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert_eq!(m, LoadedManifest::Default);
        std::fs::write(dir.path().join("gems.rb"), "").unwrap();
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert!(matches!(m, LoadedManifest::UnsupportedLockfile { .. }));
        config("./gems.locked");
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert_eq!(m, LoadedManifest::Default);
    }

    /// #1477: bundler 4's `lockfile` call in the loaded manifest outranks
    /// `BUNDLE_LOCKFILE` from the environment and the app config, in either
    /// direction; it is read from `gems.rb` when that is the manifest.
    #[tokio::test]
    async fn loaded_manifest_reads_the_gemfile_lockfile_call() {
        use crate::formats::gem::manifest::{GemfileSetting, LoadedManifest};
        let dir = tempfile::tempdir().unwrap();
        let gemfile = |text: &str| std::fs::write(dir.path().join("Gemfile"), text).unwrap();
        gemfile("lockfile \"custom.lock\"\ngem \"rack\"\n");
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert_eq!(
            m,
            LoadedManifest::UnsupportedLockfile {
                value: "custom.lock".into(),
                by: GemfileSetting::GemfileCall
            }
        );
        // The environment naming the default lock does not override it.
        let m = bundler_loaded_manifest_with_env(
            dir.path(),
            BundlerEnv {
                lockfile: Some(std::ffi::OsStr::new("Gemfile.lock")),
                ..BundlerEnv::default()
            },
        )
        .await;
        assert!(matches!(
            m,
            LoadedManifest::UnsupportedLockfile {
                by: GemfileSetting::GemfileCall,
                ..
            }
        ));
        // A call naming the default lock wins over a custom config value.
        gemfile("lockfile \"Gemfile.lock\"\ngem \"rack\"\n");
        std::fs::create_dir(dir.path().join(".bundle")).unwrap();
        std::fs::write(
            dir.path().join(".bundle/config"),
            "---\nBUNDLE_LOCKFILE: \"custom.lock\"\n",
        )
        .unwrap();
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert_eq!(m, LoadedManifest::Default);
        // `lockfile false`: bundler reads no lock at all.
        gemfile("lockfile false\n");
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert!(
            matches!(m, LoadedManifest::UnsupportedLockfile { .. }),
            "{m:?}"
        );
        // The call lives in the manifest bundler loads: gems.rb over Gemfile.
        std::fs::remove_file(dir.path().join(".bundle/config")).unwrap();
        gemfile("gem \"rack\"\n");
        std::fs::write(dir.path().join("gems.rb"), "lockfile \"x.lock\"\n").unwrap();
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert!(
            matches!(m, LoadedManifest::UnsupportedLockfile { .. }),
            "{m:?}"
        );
        std::fs::write(dir.path().join("gems.rb"), "gem \"rack\"\n").unwrap();
        gemfile("lockfile \"x.lock\"\n");
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert_eq!(m, LoadedManifest::Default);
        std::fs::remove_file(dir.path().join("gems.rb")).unwrap();
        // A call in an `eval_gemfile`d file runs in the same builder,
        // relative to the evaluating file's directory.
        std::fs::create_dir(dir.path().join("gemfiles")).unwrap();
        gemfile("eval_gemfile \"gemfiles/common.rb\"\ngem \"rack\"\n");
        std::fs::write(
            dir.path().join("gemfiles/common.rb"),
            "eval_gemfile \"lock.rb\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("gemfiles/lock.rb"),
            "lockfile \"custom.lock\"\n",
        )
        .unwrap();
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert!(
            matches!(
                m,
                LoadedManifest::UnsupportedLockfile {
                    by: GemfileSetting::GemfileCall,
                    ..
                }
            ),
            "{m:?}"
        );
        // A Gemfile in a legacy encoding is still read.
        let mut latin1 = b"# encoding: iso-8859-1\n# caf\xe9\n".to_vec();
        latin1.extend_from_slice(b"lockfile \"custom.lock\"\n");
        std::fs::write(dir.path().join("Gemfile"), latin1).unwrap();
        let m = bundler_loaded_manifest_with_env(dir.path(), BundlerEnv::default()).await;
        assert!(
            matches!(m, LoadedManifest::UnsupportedLockfile { .. }),
            "{m:?}"
        );
    }

    /// #483: bundler's cache dir is the `cache_path` setting — the app
    /// config value first, then `BUNDLE_CACHE_PATH`, else `vendor/cache`.
    #[tokio::test]
    async fn app_cache_dir_follows_bundler_settings_priority() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let default = root.join("vendor").join("cache");
        assert_eq!(
            bundler_app_cache_dir_with_env(root, None, None, false, None).await,
            default
        );
        // The environment alone moves it.
        let env = std::ffi::OsStr::new("vendor/env-gems");
        assert_eq!(
            bundler_app_cache_dir_with_env(root, Some(env), None, false, None).await,
            root.join("vendor").join("env-gems")
        );
        // An empty value is unset.
        assert_eq!(
            bundler_app_cache_dir_with_env(root, Some(std::ffi::OsStr::new("")), None, false, None)
                .await,
            default
        );
        // `bundle config set --local cache_path vendor/gems` outranks it.
        std::fs::create_dir(root.join(".bundle")).unwrap();
        std::fs::write(
            root.join(".bundle/config"),
            "---\nBUNDLE_PATH: \"vendor/bundle\"\nBUNDLE_CACHE_PATH: \"vendor/gems\"\n",
        )
        .unwrap();
        let configured = root.join("vendor").join("gems");
        assert_eq!(
            bundler_app_cache_dir_with_env(root, None, None, false, None).await,
            configured
        );
        assert_eq!(
            bundler_app_cache_dir_with_env(root, Some(env), None, false, None).await,
            configured
        );
        // BUNDLE_APP_CONFIG moves the config file: the env value applies.
        assert_eq!(
            bundler_app_cache_dir_with_env(
                root,
                Some(env),
                Some(std::ffi::OsStr::new("elsewhere")),
                false,
                None,
            )
            .await,
            root.join("vendor").join("env-gems")
        );
        // BUNDLE_IGNORE_CONFIG skips the file: the env value, else the default.
        assert_eq!(
            bundler_app_cache_dir_with_env(root, Some(env), None, true, None).await,
            root.join("vendor").join("env-gems")
        );
        assert_eq!(
            bundler_app_cache_dir_with_env(root, None, None, true, None).await,
            default
        );
        // An absolute value stands alone.
        let abs = root.join("shared-cache");
        std::fs::write(
            root.join(".bundle/config"),
            format!("---\nBUNDLE_CACHE_PATH: \"{}\"\n", abs.display()),
        )
        .unwrap();
        assert_eq!(
            bundler_app_cache_dir_with_env(root, None, None, false, None).await,
            abs
        );
    }

    /// The app-config path/ignore controls apply equally to all mirror forms.
    #[tokio::test]
    async fn source_mirror_reads_the_app_config_and_the_environment() {
        let dir = tempfile::tempdir().unwrap();
        let src = ["https://patch.test/gem/tok/uuid/"];
        assert_eq!(
            bundler_source_mirror_with_env(dir.path(), &src, &[], None, false).await,
            None
        );
        std::fs::create_dir(dir.path().join(".bundle")).unwrap();
        for key in [
            "BUNDLE_MIRROR__ALL",
            "BUNDLE_MIRROR__PATCH__TEST",
            "BUNDLE_MIRROR__HTTPS://PATCH__TEST/GEM/TOK/UUID/",
        ] {
            std::fs::write(
                dir.path().join(".bundle/config"),
                format!("---\n{key}: \"https://m.example/\"\n"),
            )
            .unwrap();
            let local = bundler_source_mirror_with_env(dir.path(), &src, &[], None, false)
                .await
                .unwrap();
            assert!(local.setting.contains("project's Bundler config"));
            assert_eq!(
                bundler_source_mirror_with_env(dir.path(), &src, &[], None, true).await,
                None
            );
            let env = [(key, "https://env.example/")];
            let capture = bundler_source_mirror_with_env(dir.path(), &src, &env, None, true)
                .await
                .unwrap();
            assert!(capture.setting.contains("environment"));
            assert_eq!(
                bundler_source_mirror_with_env(
                    dir.path(),
                    &src,
                    &[],
                    Some(OsStr::new("elsewhere")),
                    false
                )
                .await,
                None
            );
        }
        std::fs::create_dir(dir.path().join("elsewhere")).unwrap();
        std::fs::write(
            dir.path().join("elsewhere/config"),
            "BUNDLE_MIRROR__PATCH__TEST: \"https://m.example/\"\n",
        )
        .unwrap();
        assert!(bundler_source_mirror_with_env(
            dir.path(),
            &src,
            &[],
            Some(OsStr::new("elsewhere")),
            false
        )
        .await
        .is_some());
    }

    /// Ruby treats an empty BUNDLE_APP_CONFIG as set: config lives directly
    /// in the project root, and the usual .bundle/config must not shadow it.
    #[tokio::test]
    async fn empty_app_config_selects_root_config_and_respects_ignore() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let src = ["https://patch.test/gem/tok/uuid/"];
        std::fs::create_dir(root.join(".bundle")).unwrap();
        let capture = "BUNDLE_MIRROR__ALL: \"https://mirror.example/\"\n";
        let scoped = "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: \"https://mirror.example/\"\n";
        for root_captures in [true, false] {
            let (root_config, usual_config) = if root_captures {
                (capture, scoped)
            } else {
                (scoped, capture)
            };
            std::fs::write(root.join("config"), root_config).unwrap();
            std::fs::write(root.join(".bundle/config"), usual_config).unwrap();
            assert_eq!(
                bundler_source_mirror_with_env(root, &src, &[], Some(OsStr::new("")), false)
                    .await
                    .is_some(),
                root_captures
            );
            assert_eq!(
                bundler_source_mirror_with_env(root, &src, &[], None, false)
                    .await
                    .is_some(),
                !root_captures
            );
            assert!(
                bundler_source_mirror_with_env(root, &src, &[], Some(OsStr::new("")), true)
                    .await
                    .is_none()
            );
            assert!(bundler_source_mirror_with_env(
                root,
                &src,
                &[("BUNDLE_MIRROR__ALL", "https://env.example/")],
                Some(OsStr::new("")),
                true
            )
            .await
            .is_some());
        }
        // Existing manifest/cache consumers share the same config location.
        std::fs::write(
            root.join("config"),
            "BUNDLE_GEMFILE: \"Gemfile.next\"\nBUNDLE_CACHE_PATH: \"root-cache\"\n",
        )
        .unwrap();
        assert!(matches!(
            bundler_loaded_manifest_with_env(
                root,
                BundlerEnv {
                    app_config: Some(OsStr::new("")),
                    ..BundlerEnv::default()
                }
            )
            .await,
            crate::formats::gem::manifest::LoadedManifest::Unsupported { .. }
        ));
        assert_eq!(
            bundler_app_cache_dir_with_env(root, None, Some(OsStr::new("")), false, None).await,
            root.join("root-cache")
        );
        assert_eq!(bundler_app_config_dir(root, Some(OsStr::new(""))), root);
        assert_eq!(bundler_app_config_dir(root, None), root.join(".bundle"));
    }

    #[test]
    fn bundle_config_setting_matches_the_exact_key() {
        let text = "---\nBUNDLE_PATH__SYSTEM: \"true\"\nBUNDLE_PATH: 'vendor/bundle'\n\
                    BUNDLE_CACHE_PATH: \"\"\n";
        assert_eq!(
            bundle_config_setting(text, "BUNDLE_PATH"),
            Some("vendor/bundle".into())
        );
        assert_eq!(bundle_config_setting(text, "BUNDLE_CACHE_PATH"), None);
        assert_eq!(bundle_config_setting(text, "BUNDLE_GEMFILE"), None);
    }

    #[test]
    fn test_parse_gem_dir_name() {
        assert_eq!(
            RubyCrawler::parse_dir_name_version("rails-7.1.0"),
            Some(("rails".to_string(), "7.1.0".to_string()))
        );
        assert_eq!(
            RubyCrawler::parse_dir_name_version("nokogiri-1.16.5"),
            Some(("nokogiri".to_string(), "1.16.5".to_string()))
        );
        assert_eq!(
            RubyCrawler::parse_dir_name_version("activerecord-7.1.3.2"),
            Some(("activerecord".to_string(), "7.1.3.2".to_string()))
        );
        assert_eq!(
            RubyCrawler::parse_dir_name_version("net-http-0.4.1"),
            Some(("net-http".to_string(), "0.4.1".to_string()))
        );
        assert!(RubyCrawler::parse_dir_name_version("no-version-here").is_none());
        assert!(RubyCrawler::parse_dir_name_version("noversion").is_none());
    }

    #[test]
    fn test_parse_gem_dir_name_platform_gems() {
        // Platform gems append `-<platform>` to the base name-version; the
        // platform must be stripped so the base PURL matches the manifest.
        assert_eq!(
            RubyCrawler::parse_dir_name_version("nokogiri-1.16.5-x86_64-linux"),
            Some(("nokogiri".to_string(), "1.16.5".to_string()))
        );
        assert_eq!(
            RubyCrawler::parse_dir_name_version("nokogiri-1.16.5-arm64-darwin"),
            Some(("nokogiri".to_string(), "1.16.5".to_string()))
        );
        assert_eq!(
            RubyCrawler::parse_dir_name_version("sassc-2.4.0-java"),
            Some(("sassc".to_string(), "2.4.0".to_string()))
        );
        // Platform with a trailing OS version number must not leak into
        // the gem version (regression: a "last dash-digit" parser would
        // split on `-21`).
        assert_eq!(
            RubyCrawler::parse_dir_name_version("nokogiri-1.16.5-universal-darwin-21"),
            Some(("nokogiri".to_string(), "1.16.5".to_string()))
        );
        // A name with an embedded version-like number resolves at the
        // first dash-digit boundary.
        assert_eq!(
            RubyCrawler::parse_dir_name_version("libv8-node-18.16.0.0-x86_64-linux"),
            Some(("libv8-node".to_string(), "18.16.0.0".to_string()))
        );
    }

    #[tokio::test]
    async fn test_find_by_purls_gem() {
        let dir = tempfile::tempdir().unwrap();
        let rails_dir = dir.path().join("rails-7.1.0");
        tokio::fs::create_dir_all(rails_dir.join("lib"))
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        let purls = vec![
            "pkg:gem/rails@7.1.0".to_string(),
            "pkg:gem/nokogiri@1.16.5".to_string(),
        ];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();

        assert_eq!(result.len(), 1);
        assert!(result.contains_key("pkg:gem/rails@7.1.0"));
        assert!(!result.contains_key("pkg:gem/nokogiri@1.16.5"));
    }

    #[tokio::test]
    async fn test_crawl_all_gems() {
        let dir = tempfile::tempdir().unwrap();

        // Create fake gem directories with lib/
        let rails_dir = dir.path().join("rails-7.1.0");
        tokio::fs::create_dir_all(rails_dir.join("lib"))
            .await
            .unwrap();

        let nokogiri_dir = dir.path().join("nokogiri-1.16.5");
        tokio::fs::create_dir_all(nokogiri_dir.join("lib"))
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 2);

        let purls: HashSet<_> = packages.iter().map(|p| p.purl.as_str()).collect();
        assert!(purls.contains("pkg:gem/rails@7.1.0"));
        assert!(purls.contains("pkg:gem/nokogiri@1.16.5"));
    }

    #[tokio::test]
    async fn test_get_gem_paths_with_vendor_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let vendor_gems = dir
            .path()
            .join("vendor")
            .join("bundle")
            .join("ruby")
            .join("3.2.0")
            .join("gems");
        tokio::fs::create_dir_all(&vendor_gems).await.unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths(dir.path()).await;
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0], vendor_gems);
    }

    /// Bundler's deployment scope is `<engine>/<version>` — `jruby` and
    /// `truffleruby` deployments live beside `ruby` under `vendor/bundle`
    /// and must be discovered too (hardcoding `ruby` found zero gems
    /// there). Non-engine clutter — files, and dirs whose children hold no
    /// `gems/` — must not produce paths.
    #[tokio::test]
    async fn test_get_vendor_bundle_paths_alternative_engines() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("vendor").join("bundle");
        let ruby_gems = bundle.join("ruby").join("3.2.0").join("gems");
        let jruby_gems = bundle.join("jruby").join("3.1.4.0").join("gems");
        let truffle_gems = bundle.join("truffleruby").join("3.2.2").join("gems");
        for gems in [&ruby_gems, &jruby_gems, &truffle_gems] {
            tokio::fs::create_dir_all(gems).await.unwrap();
        }
        tokio::fs::write(bundle.join("install.log"), b"x")
            .await
            .unwrap();
        tokio::fs::create_dir_all(bundle.join("cache").join("3.2.0"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths(dir.path()).await;
        assert_eq!(paths.len(), 3, "one gems dir per engine; got {paths:?}");
        let found: HashSet<PathBuf> = paths.into_iter().collect();
        assert_eq!(found, HashSet::from([ruby_gems, jruby_gems, truffle_gems]));
    }

    // ── bundler-1 flat BUNDLE_PATH layout ─────

    /// Bundler 1 with `BUNDLE_PATH` set via the ENVIRONMENT installs
    /// GEM_HOME-style into the flat `<BUNDLE_PATH>/gems/` — no
    /// `<engine>/<abi>` scope segment, sibling `specifications/` dir
    /// present (bundler >= 2 appends the scope even for env installs),
    /// e.g. activestorage@6.0.3 under bundler 1.17.3 at
    /// `vendor/bundle/gems/activestorage-6.0.3`. Enumerating only the
    /// scoped layout would scan such projects as `notInstalled`.
    #[tokio::test]
    async fn get_vendor_bundle_paths_flat_bundler1_layout() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("vendor").join("bundle");
        let gems = bundle.join("gems");
        tokio::fs::create_dir_all(gems.join("activestorage-6.0.3").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(bundle.join("specifications"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths(dir.path()).await;
        assert_eq!(paths, vec![gems]);
    }

    /// A bare `gems/` directory WITHOUT the `specifications/` sibling a
    /// real gem home always carries is not a bundler install root — a
    /// project that just happens to hold `vendor/bundle/gems` clutter
    /// must not have it crawled as a gem store.
    #[tokio::test]
    async fn get_vendor_bundle_paths_ignores_bare_gems_dir() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("vendor").join("bundle");
        tokio::fs::create_dir_all(bundle.join("gems").join("foo-1.0.0").join("lib"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths(dir.path()).await;
        assert!(
            paths.is_empty(),
            "gems/ without specifications/ must not count: {paths:?}"
        );
    }

    /// Scoped and flat layouts can coexist under one root (a bundler-2
    /// `--path` install beside a bundler-1 env install). Both must be
    /// discovered exactly once, and the flat store's own `gems/` entry
    /// must not be misread as an `<engine>` dir — a gem that itself
    /// ships a `gems/` subdirectory would otherwise surface a ghost
    /// `<engine=gems>/<version=<gem dir>>/gems` root.
    #[tokio::test]
    async fn get_vendor_bundle_paths_scoped_and_flat_coexist() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("vendor").join("bundle");
        let scoped = bundle.join("ruby").join("3.1.0").join("gems");
        let flat = bundle.join("gems");
        tokio::fs::create_dir_all(&scoped).await.unwrap();
        tokio::fs::create_dir_all(bundle.join("specifications"))
            .await
            .unwrap();
        // A gem inside the flat store that itself ships a gems/ subdir.
        tokio::fs::create_dir_all(flat.join("weird-1.0.0").join("gems"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths(dir.path()).await;
        let found: HashSet<PathBuf> = paths.iter().cloned().collect();
        assert_eq!(found, HashSet::from([scoped, flat]));
        assert_eq!(paths.len(), 2, "no duplicates: {paths:?}");
    }

    /// The full local-mode pipeline heals on a project shaped exactly
    /// like the live repro: Gemfile + flat `vendor/bundle` store. The
    /// installed gem must crawl out with its PURL and real on-disk path.
    /// Crawls against an empty Bundler environment: an ambient
    /// `BUNDLE_PATH__SYSTEM`, `BUNDLE_GEMFILE`, `BUNDLE_APP_CONFIG` or a
    /// `~/.bundle/config` on the dev machine used to move the install
    /// root away from `vendor/bundle` and fail this test (#1919).
    #[tokio::test]
    async fn crawl_all_finds_flat_bundler1_project() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(
            dir.path().join("Gemfile"),
            b"source \"https://rubygems.org\"\n",
        )
        .await
        .unwrap();
        let bundle = dir.path().join("vendor").join("bundle");
        let gem_dir = bundle.join("gems").join("activestorage-6.0.3");
        tokio::fs::create_dir_all(gem_dir.join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(bundle.join("specifications"))
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };
        let (packages, _) = crawler
            .crawl_all_with_env(
                &options,
                None,
                None,
                &BundlerEnvPathFlags::default(),
                None,
                None,
                None,
                false,
            )
            .await;
        let found = packages
            .iter()
            .find(|p| p.purl == "pkg:gem/activestorage@6.0.3");
        assert_eq!(
            found.map(|p| p.path.clone()),
            Some(gem_dir),
            "flat-layout gem must be crawled with its real path; got {packages:?}"
        );
    }

    // ── explicit BUNDLE_PATH roots (env var / .bundle/config) ──────

    /// An explicit env `BUNDLE_PATH` names the install root directly.
    /// Bundler 1 lays it out flat; bundler >= 2 appends the ruby scope.
    /// Both layouts under the env root must be discovered when the cwd
    /// holds a Bundler manifest.
    #[tokio::test]
    async fn bundle_path_env_discovers_both_layouts() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        let root = dir.path().join("custom-bundle");
        let flat = root.join("gems");
        let scoped = root.join("ruby").join("3.2.0").join("gems");
        tokio::fs::create_dir_all(flat.join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join("specifications"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(&scoped).await.unwrap();

        let paths =
            RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), Some(root.as_os_str()), None)
                .await;
        let found: HashSet<PathBuf> = paths.iter().cloned().collect();
        assert_eq!(found, HashSet::from([scoped, flat]));
        assert_eq!(paths.len(), 2, "no duplicates: {paths:?}");
    }

    /// A relative env `BUNDLE_PATH` resolves against the project root
    /// (`Bundler.bundle_path` resolves against `Bundler.root`, the
    /// Gemfile's dir — never the process cwd).
    #[tokio::test]
    async fn bundle_path_env_relative_resolves_against_project_root() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        let root = dir.path().join("bundle_here");
        let flat = root.join("gems");
        tokio::fs::create_dir_all(flat.join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join("specifications"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(
            dir.path(),
            Some(OsStr::new("bundle_here")),
            None,
        )
        .await;
        assert_eq!(paths, vec![flat]);
    }

    /// Without a Bundler manifest in cwd the env var is ignored — a
    /// machine-wide `BUNDLE_PATH` export must not pull another project's
    /// gem store into a non-Ruby scan (same gate as the `gem env`
    /// fallback in `get_gem_paths`).
    #[tokio::test]
    async fn bundle_path_env_ignored_without_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("custom-bundle");
        tokio::fs::create_dir_all(root.join("gems").join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join("specifications"))
            .await
            .unwrap();

        let paths =
            RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), Some(root.as_os_str()), None)
                .await;
        assert!(
            paths.is_empty(),
            "BUNDLE_PATH must be gated on a Bundler manifest: {paths:?}"
        );
    }

    /// `BUNDLE_PATH` pointing at the default `vendor/bundle` reaches the
    /// same root twice — the store must come back exactly once.
    #[tokio::test]
    async fn bundle_path_env_duplicate_root_dedups() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        let bundle = dir.path().join("vendor").join("bundle");
        let flat = bundle.join("gems");
        tokio::fs::create_dir_all(flat.join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(bundle.join("specifications"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(
            dir.path(),
            Some(bundle.as_os_str()),
            None,
        )
        .await;
        assert_eq!(paths, vec![flat]);
    }

    /// `bundle config set --local path <dir>` records `BUNDLE_PATH:` in
    /// `.bundle/config`; the crawler honors it like the env var — here a
    /// non-`vendor/bundle` dir that only the config file names.
    #[tokio::test]
    async fn app_config_bundle_path_discovered() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        tokio::fs::create_dir_all(dir.path().join(".bundle"))
            .await
            .unwrap();
        tokio::fs::write(
            dir.path().join(".bundle").join("config"),
            "---\nBUNDLE_PATH: \"vendor/mygems\"\n",
        )
        .await
        .unwrap();
        let root = dir.path().join("vendor").join("mygems");
        let flat = root.join("gems");
        tokio::fs::create_dir_all(flat.join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join("specifications"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), None, None).await;
        assert_eq!(paths, vec![flat]);
    }

    /// A FIFO planted as `.bundle/config` must not wedge discovery. The
    /// app-config read used a plain `tokio::fs::read_to_string`, whose
    /// `open(2)` on a FIFO waits for a writer that never comes — so one
    /// special file in the project tree wedged `scan` (crawl_all) and
    /// `apply`/`get` (find_by_purls path discovery) indefinitely, with no
    /// error and no timeout. Same class as the `open_regular_file` guards
    /// in the npm (package.json), composer (installed.json), and python
    /// (METADATA) crawlers.
    #[cfg(unix)]
    #[tokio::test]
    async fn app_config_fifo_does_not_wedge_discovery() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        let dot_bundle = dir.path().join(".bundle");
        tokio::fs::create_dir_all(&dot_bundle).await.unwrap();
        let fifo = dot_bundle.join("config");
        // mkfifo(2) directly, not the /usr/bin/mkfifo binary: spawning a
        // child flakes under heavy parallel load (fork/exec starvation)
        // and the syscall needs no process at all.
        let c_path = {
            use std::os::unix::ffi::OsStrExt;
            std::ffi::CString::new(fifo.as_os_str().as_bytes()).expect("fifo path has no NUL")
        };
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o644) };
        assert_eq!(
            rc,
            0,
            "mkfifo(2) failed: {}",
            std::io::Error::last_os_error()
        );
        // A real store beside the FIFO proves discovery still works
        // around the unreadable config.
        let bundle = dir.path().join("vendor").join("bundle");
        let flat = bundle.join("gems");
        tokio::fs::create_dir_all(flat.join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(bundle.join("specifications"))
            .await
            .unwrap();

        // On timeout the open is wedged in a `spawn_blocking` thread that
        // the runtime waits for on shutdown; connect a writer to release
        // it so the test can FAIL instead of hanging the whole suite.
        let deadline = std::time::Duration::from_secs(5);
        let Ok(paths) = tokio::time::timeout(
            deadline,
            RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), None, None),
        )
        .await
        else {
            let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
            panic!("bundle-path discovery must complete promptly with a FIFO .bundle/config");
        };
        assert_eq!(paths, vec![flat]);
    }

    /// `$BUNDLE_APP_CONFIG` relocates the app config dir (the official
    /// ruby Docker images export it) — the `BUNDLE_PATH:` entry must be
    /// honored from there, and the default `.bundle/config` (absent
    /// here) must not be required.
    #[tokio::test]
    async fn app_config_env_relocates_config() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        let app_config = dir.path().join("elsewhere-config");
        tokio::fs::create_dir_all(&app_config).await.unwrap();
        let root = dir.path().join("store");
        tokio::fs::write(
            app_config.join("config"),
            format!("---\nBUNDLE_PATH: \"{}\"\n", root.display()),
        )
        .await
        .unwrap();
        let flat = root.join("gems");
        tokio::fs::create_dir_all(flat.join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join("specifications"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(
            dir.path(),
            None,
            Some(app_config.as_os_str()),
        )
        .await;
        assert_eq!(paths, vec![flat]);
    }

    /// Roots must be probed in bundler's own precedence order — local
    /// `.bundle/config` `BUNDLE_PATH:` first, then the `BUNDLE_PATH`
    /// environment variable, then the implicit `vendor/bundle` default —
    /// so the stores come back highest-precedence first and first-wins
    /// consumers pick the copy bundler actually loads.
    #[tokio::test]
    async fn bundle_roots_probe_in_bundler_precedence_order() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();

        // Flat store under each of the three roots.
        let mut flats = Vec::new();
        for root in ["configstore", "envstore"] {
            let root = dir.path().join("vendor").join(root);
            let flat = root.join("gems");
            tokio::fs::create_dir_all(flat.join("foo-1.0.0").join("lib"))
                .await
                .unwrap();
            tokio::fs::create_dir_all(root.join("specifications"))
                .await
                .unwrap();
            flats.push(flat);
        }
        let default_root = dir.path().join("vendor").join("bundle");
        let default_flat = default_root.join("gems");
        tokio::fs::create_dir_all(default_flat.join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(default_root.join("specifications"))
            .await
            .unwrap();

        tokio::fs::create_dir_all(dir.path().join(".bundle"))
            .await
            .unwrap();
        tokio::fs::write(
            dir.path().join(".bundle").join("config"),
            "---\nBUNDLE_PATH: \"vendor/configstore\"\n",
        )
        .await
        .unwrap();

        let env_root = dir.path().join("vendor").join("envstore");
        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(
            dir.path(),
            Some(env_root.as_os_str()),
            None,
        )
        .await;
        assert_eq!(
            paths,
            vec![flats[0].clone(), default_flat.clone()],
            "the config store comes first and the default last, and the env root the config shadows is no store; got {paths:?}"
        );

        // With no path in the app config the env root is Bundler's, and
        // comes before the default.
        tokio::fs::write(dir.path().join(".bundle").join("config"), "---\n")
            .await
            .unwrap();
        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(
            dir.path(),
            Some(env_root.as_os_str()),
            None,
        )
        .await;
        assert_eq!(paths, vec![flats[1].clone(), default_flat]);
    }

    /// A project dir with a Gemfile and an app config of `config`, and a
    /// gem home outside it (what a Docker image's `ENV BUNDLE_PATH=/gems`
    /// names) holding `rack-3.1.8`. Returns the project, the outside root
    /// and its `gems/` store.
    fn project_beside_env_gem_home(dir: &Path, config: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = dir.join("proj");
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        std::fs::write(root.join("Gemfile"), "gem \"rack\"\n").unwrap();
        std::fs::write(root.join(".bundle").join("config"), config).unwrap();
        let env_root = dir.join("gems");
        let env_store = env_root.join("ruby").join("3.3.0").join("gems");
        std::fs::create_dir_all(env_store.join("rack-3.1.8").join("lib")).unwrap();
        (root, env_root, env_store)
    }

    /// #2531: the app config's `path` outranks the environment's
    /// `BUNDLE_PATH` (`Settings#path` stops at the first tier that sets
    /// one), so Bundler never reads the environment's gem home for this
    /// project. It is no store of the project: not judged, not written.
    #[tokio::test]
    async fn app_config_path_shadows_the_env_bundle_path() {
        let dir = tempfile::tempdir().unwrap();
        let (root, env_root, env_store) =
            project_beside_env_gem_home(dir.path(), "---\nBUNDLE_PATH: \"vendor/bundle\"\n");
        let local_store = root
            .join("vendor")
            .join("bundle")
            .join("ruby")
            .join("3.3.0")
            .join("gems");
        std::fs::create_dir_all(local_store.join("rack-3.1.8").join("lib")).unwrap();

        let discovery = RubyCrawler::discover_bundle_stores_with_env(
            &root,
            Some(env_root.as_os_str()),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(discovery.stores, vec![local_store.clone()]);
        assert_eq!(discovery.shadowed_env_stores, vec![env_store.clone()]);

        // The lookup still lists the shadowed home, last, so `rollback`
        // can restore a copy an earlier release patched there.
        let options = CrawlerOptions {
            cwd: root.clone(),
            global: false,
            global_prefix: None,
        };
        let paths = RubyCrawler::gem_paths_and_discovery(
            &options,
            None,
            Some(env_root.as_os_str()),
            &BundlerEnvPathFlags::default(),
            None,
            None,
            None,
            false,
        )
        .await
        .0;
        assert_eq!(paths[..2], [local_store.clone(), env_store.clone()]);

        // `BUNDLE_IGNORE_CONFIG` takes the app config out of Bundler's
        // tiers, so the environment decides again.
        let ignoring = RubyCrawler::discover_bundle_stores_impl(
            &root,
            None,
            Some(env_root.as_os_str()),
            &BundlerEnvPathFlags::default(),
            None,
            None,
            None,
            true,
        )
        .await;
        assert_eq!(ignoring.stores, vec![env_store, local_store]);
        assert!(ignoring.shadowed_env_stores.is_empty());
    }

    /// #2531: only an app-config `path` that names a root shadows the env
    /// `BUNDLE_PATH`. A config with a `path.system` or
    /// `disable_shared_gems` that keeps Bundler off the system gems leaves
    /// the env root a store: Bundler 2.0 and older read the environment's
    /// path past such a config, and a store dropped by mistake is a loaded
    /// copy nothing patches or judges. An empty `path` names no root, and
    /// the discovery reads it as unset, as it did before.
    #[tokio::test]
    async fn app_config_without_a_path_leaves_the_env_bundle_path_a_store() {
        for config in [
            "---\nBUNDLE_JOBS: \"4\"\n",
            "---\nBUNDLE_PATH: \"\"\n",
            "---\nBUNDLE_PATH__SYSTEM: \"false\"\n",
            "---\nBUNDLE_DISABLE_SHARED_GEMS: \"true\"\n",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (root, env_root, env_store) = project_beside_env_gem_home(dir.path(), config);
            let discovery = RubyCrawler::discover_bundle_stores_with_env(
                &root,
                Some(env_root.as_os_str()),
                None,
                None,
                None,
            )
            .await;
            assert_eq!(discovery.stores, vec![env_store], "{config:?}");
            assert!(discovery.shadowed_env_stores.is_empty(), "{config:?}");
        }
    }

    /// An env `BUNDLE_PATH` that names the app config's own root is that
    /// root, however each is spelled: under a relative `--cwd` the
    /// config's `..` stays in front of it, and either may go through a
    /// link.
    #[test]
    #[serial_test::serial]
    fn same_root_is_told_across_spellings() {
        let cwd = std::env::current_dir().unwrap();
        let parent = cwd.parent().unwrap();
        // A config `path` of `.` under `--cwd .` resolves to the empty
        // path.
        assert!(is_same_root(Path::new(""), &cwd));
        assert!(!is_same_root(Path::new(""), parent));
        assert!(is_same_root(
            Path::new("../shared-gems"),
            &parent.join("shared-gems")
        ));
        assert!(!is_same_root(
            Path::new("../shared-gems"),
            &parent.join("other-gems")
        ));

        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let real = dir.path().join("real");
            std::fs::create_dir(&real).unwrap();
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(is_same_root(&real, &link));
        }
    }

    /// #2531: an app-config `path` the containment guard refuses (it
    /// resolves outside the project) still shadows the env `BUNDLE_PATH`:
    /// Bundler installs into the config's path. The refused root stays a
    /// read-only one for the verifiers, and the env home is neither.
    #[tokio::test]
    async fn refused_app_config_path_still_shadows_the_env_bundle_path() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        let outside_store = outside.join("ruby").join("3.3.0").join("gems");
        std::fs::create_dir_all(outside_store.join("rack-3.1.8").join("lib")).unwrap();
        let (root, env_root, env_store) = project_beside_env_gem_home(
            dir.path(),
            &format!("---\nBUNDLE_PATH: \"{}\"\n", outside.display()),
        );

        let discovery = RubyCrawler::discover_bundle_stores_with_env(
            &root,
            Some(env_root.as_os_str()),
            None,
            None,
            None,
        )
        .await;
        assert!(discovery.stores.is_empty(), "{:?}", discovery.stores);
        assert_eq!(discovery.shadowed_env_stores, vec![env_store]);
        assert_eq!(discovery.skipped_config_root, Some(outside.clone()));

        // An env `BUNDLE_PATH` naming the refused root is the user vouching
        // for it (the remedy the refusal's warning names): a store again.
        let vouched = RubyCrawler::discover_bundle_stores_with_env(
            &root,
            Some(outside.as_os_str()),
            None,
            None,
            None,
        )
        .await;
        assert_eq!(vouched.stores, vec![outside_store.clone()]);
        assert!(vouched.shadowed_env_stores.is_empty());

        let crawler = RubyCrawler::new();
        let options = CrawlerOptions {
            cwd: root.clone(),
            global: false,
            global_prefix: None,
        };
        let verified = crawler
            .verification_only_gem_paths_with_env(
                &options,
                None,
                Some(env_root.as_os_str()),
                None,
                None,
                None,
                false,
            )
            .await;
        assert_eq!(verified, vec![outside_store]);
    }

    // ── `bundle install --standalone` root (#796) ─────

    /// Lay down what `bundle install --standalone` leaves in `<cwd>/bundle`:
    /// the scoped `ruby/<abi>/gems/<leaf>` store plus the
    /// `bundler/setup.rb` load-path script the app requires. Returns the
    /// `gems/` store dir.
    async fn stage_standalone_bundle(cwd: &Path, leaf: &str) -> PathBuf {
        let root = cwd.join("bundle");
        let gems = root.join("ruby").join("3.3.0").join("gems");
        tokio::fs::create_dir_all(gems.join(leaf).join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join("bundler"))
            .await
            .unwrap();
        tokio::fs::write(
            root.join("bundler").join("setup.rb"),
            "require 'rbconfig'\n$:.unshift File.expand_path(\"#{__dir__}/../#{RUBY_ENGINE}/#{Gem.ruby_api_version}/gems/rack-3.2.7/lib\")\n",
        )
        .await
        .unwrap();
        gems
    }

    /// Bundler 4 no longer remembers CLI flags, so `bundle install
    /// --standalone` writes NO `.bundle/config` — the `./bundle` tree is
    /// marked only by its `bundler/setup.rb`. Discovery must still find
    /// it: it is the tree the app loads (#796).
    #[tokio::test]
    async fn standalone_bundle_root_discovered_without_config() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"rack\"\n")
            .await
            .unwrap();
        let gems = stage_standalone_bundle(dir.path(), "rack-3.2.7").await;

        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(dir.path(), None, None, None, None).await;
        assert_eq!(
            discovery.stores,
            vec![gems],
            "standalone store must be discovered"
        );
        // Same class as bundler 2's recorded `BUNDLE_PATH: "bundle"`: an
        // explicit project root, which keeps the `gem env` fallback (the
        // default gems live there), not the implicit vendor/bundle one.
        assert!(!discovery.default_root_has_stores);
    }

    /// Without the `bundler/setup.rb` marker a `bundle/` dir is just a
    /// project directory (a script folder, a frontend bundle output) and
    /// must not be crawled — or patched — as a gem store.
    #[tokio::test]
    async fn bundle_dir_without_standalone_marker_is_not_a_store() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"rack\"\n")
            .await
            .unwrap();
        let gems = stage_standalone_bundle(dir.path(), "rack-3.2.7").await;
        tokio::fs::remove_file(dir.path().join("bundle").join("bundler").join("setup.rb"))
            .await
            .unwrap();
        assert!(gems.is_dir());

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), None, None).await;
        assert!(paths.is_empty(), "no marker, no store; got {paths:?}");
    }

    /// The standalone probe sits behind the same "looks like a Ruby
    /// project" gate as the other explicit roots.
    #[tokio::test]
    async fn standalone_bundle_root_ignored_without_manifest() {
        let dir = tempfile::tempdir().unwrap();
        stage_standalone_bundle(dir.path(), "rack-3.2.7").await;

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), None, None).await;
        assert!(
            paths.is_empty(),
            "no Bundler manifest, no store; got {paths:?}"
        );
    }

    /// Bundler 2 records `BUNDLE_PATH: "bundle"` for a standalone install,
    /// so the config root and the standalone probe name the same tree: it
    /// must be scanned (and patched) once.
    #[tokio::test]
    async fn standalone_bundle_root_dedups_with_bundler2_config_path() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"rack\"\n")
            .await
            .unwrap();
        let gems = stage_standalone_bundle(dir.path(), "rack-3.2.7").await;
        tokio::fs::create_dir_all(dir.path().join(".bundle"))
            .await
            .unwrap();
        tokio::fs::write(
            dir.path().join(".bundle").join("config"),
            "---\nBUNDLE_PATH: \"bundle\"\n",
        )
        .await
        .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), None, None).await;
        assert_eq!(paths, vec![gems]);
    }

    /// The standalone tree ranks after the explicit config/env roots and
    /// before the implicit `vendor/bundle` default.
    #[tokio::test]
    async fn standalone_bundle_root_probes_between_env_and_default() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"rack\"\n")
            .await
            .unwrap();
        let standalone = stage_standalone_bundle(dir.path(), "rack-3.2.7").await;
        let env_root = dir.path().join("envstore");
        let env_gems = env_root.join("ruby").join("3.3.0").join("gems");
        tokio::fs::create_dir_all(env_gems.join("rack-3.2.7").join("lib"))
            .await
            .unwrap();
        let default_gems = dir
            .path()
            .join("vendor")
            .join("bundle")
            .join("ruby")
            .join("3.3.0")
            .join("gems");
        tokio::fs::create_dir_all(default_gems.join("rack-3.2.7").join("lib"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(
            dir.path(),
            Some(env_root.as_os_str()),
            None,
        )
        .await;
        assert_eq!(paths, vec![env_gems, standalone, default_gems]);
    }

    // ── config-sourced root containment (untrusted .bundle/config) ─

    /// SECURITY: an ABSOLUTE `BUNDLE_PATH` in the (typically committed,
    /// attacker-authored) app config file that points outside the project
    /// must be skipped — it would otherwise become a scan/apply WRITE
    /// target anywhere on the machine. The store it names must NOT be
    /// discovered even though it is real and valid.
    #[tokio::test]
    async fn config_bundle_path_absolute_outside_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        tokio::fs::create_dir_all(dir.path().join(".bundle"))
            .await
            .unwrap();
        tokio::fs::write(
            dir.path().join(".bundle").join("config"),
            format!("---\nBUNDLE_PATH: \"{}\"\n", outside.path().display()),
        )
        .await
        .unwrap();
        // A real store at the outside root — must stay undiscovered.
        tokio::fs::create_dir_all(outside.path().join("gems").join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(outside.path().join("specifications"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), None, None).await;
        assert!(
            paths.is_empty(),
            "absolute out-of-project config BUNDLE_PATH must be skipped: {paths:?}"
        );
    }

    /// SECURITY: a `..` traversal in the config value (`../sibling`) must
    /// be skipped — a malicious clone must not direct patch writes into a
    /// sibling checkout.
    #[tokio::test]
    async fn config_bundle_path_parent_traversal_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project");
        let sibling = dir.path().join("sibling");
        tokio::fs::create_dir_all(&project).await.unwrap();
        tokio::fs::write(project.join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        tokio::fs::create_dir_all(project.join(".bundle"))
            .await
            .unwrap();
        tokio::fs::write(
            project.join(".bundle").join("config"),
            "---\nBUNDLE_PATH: \"../sibling\"\n",
        )
        .await
        .unwrap();
        tokio::fs::create_dir_all(sibling.join("gems").join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(sibling.join("specifications"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(&project, None, None).await;
        assert!(
            paths.is_empty(),
            "`..`-traversing config BUNDLE_PATH must be skipped: {paths:?}"
        );
    }

    /// A contained relative config value is accepted — including one that
    /// detours through `.`/`..` segments but normalizes back inside the
    /// project (bundler resolves it the same way).
    #[tokio::test]
    async fn config_bundle_path_contained_relative_accepted() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        tokio::fs::create_dir_all(dir.path().join(".bundle"))
            .await
            .unwrap();
        tokio::fs::write(
            dir.path().join(".bundle").join("config"),
            "---\nBUNDLE_PATH: \"vendor/./extra/../mygems\"\n",
        )
        .await
        .unwrap();
        let root = dir.path().join("vendor").join("mygems");
        let flat = root.join("gems");
        tokio::fs::create_dir_all(flat.join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join("specifications"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), None, None).await;
        assert_eq!(
            paths,
            vec![flat],
            "contained (normalized) relative config BUNDLE_PATH must be accepted"
        );
    }

    /// The containment refusal is RECORDED on the discovery result (for
    /// the CLI's warning channels), keyed by the verbatim config value —
    /// and stays `None` for a contained value or a `path.system` drop
    /// (bundler itself ignores the path there; nothing was refused).
    /// The detail must carry the config value VERBATIM. `{value:?}` (Debug)
    /// escaped backslashes, so on Windows the warning printed `C:\\Users\\…`
    /// for a config that says `C:\Users\…` — invisible on Unix (temp paths
    /// carry no backslashes), red on the windows-latest CI leg, and wrong
    /// for any human copy-pasting the path out of the warning. A
    /// backslash-bearing value pins it on every platform.
    #[test]
    fn config_path_ignored_warning_names_the_value_verbatim() {
        let value = r"C:\Users\dev\bundle store";
        let (code, detail) = config_path_ignored_warning(value);
        assert_eq!(code, "gem_bundle_config_path_ignored");
        assert!(
            detail.contains(value),
            "detail must contain the unescaped value: {detail}"
        );
        assert!(
            !detail.contains(r"C:\\Users"),
            "Debug escaping must not double backslashes: {detail}"
        );
    }

    /// A `.bundle/plugin/index` as Bundler 4.0.18 writes it after
    /// `bundle install` with v4's managed `plugin "socket-patch", path:`
    /// block, with `dir` standing for the registered plugin directory.
    fn v4_plugin_index(dir: &str) -> String {
        format!(
            "---\ncommands:\nhooks:\n  before-install-all:\n  - \"socket-patch\"\n\
             load_paths:\n  socket-patch:\n  - \"{dir}/lib\"\nplugin_paths:\n  \
             socket-patch: \"{dir}\"\nsources:\n"
        )
    }

    #[test]
    fn registered_plugin_path_reads_bundlers_index() {
        let index = v4_plugin_index("/app/.socket/bundler-plugin");
        assert_eq!(
            registered_plugin_path(&index, "socket-patch").as_deref(),
            Some("/app/.socket/bundler-plugin")
        );
        assert_eq!(registered_plugin_path(&index, "other"), None);
        // CRLF, unquoted values and a different plugin before ours.
        let crlf = "---\r\nplugin_paths:\r\n  other: /x\r\n  socket-patch: /y\r\n";
        assert_eq!(
            registered_plugin_path(crlf, "socket-patch").as_deref(),
            Some("/y")
        );
        // `bundle plugin uninstall socket-patch` leaves the keys empty.
        let cleared = "---\ncommands:\nhooks:\nload_paths:\nplugin_paths:\nsources:\n";
        assert_eq!(registered_plugin_path(cleared, "socket-patch"), None);
        // The name under another section is not a registration.
        let elsewhere = "---\nload_paths:\n  socket-patch: \"/z\"\nplugin_paths:\n";
        assert_eq!(registered_plugin_path(elsewhere, "socket-patch"), None);
    }

    /// #1295: v5 has no `setup --remove`, so a checkout that ran
    /// `bundle install` under v4 keeps the registration after the
    /// migration commit deletes `.socket/bundler-plugin/`. That stale
    /// registration (and only that) must produce the warning.
    #[tokio::test]
    async fn stale_plugin_registration_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let plugin_dir = root.join(".socket").join("bundler-plugin");
        let index_dir = root.join(".bundle").join("plugin");
        std::fs::create_dir_all(&index_dir).unwrap();
        let dir = plugin_dir.display().to_string();
        std::fs::write(index_dir.join("index"), v4_plugin_index(&dir)).unwrap();

        // Still wired (v4 setup in place): Bundler loads it fine.
        std::fs::create_dir_all(&plugin_dir).unwrap();
        assert_eq!(
            stale_plugin_registration_warning_with_env(root, None).await,
            None
        );

        // The migration commit removed the plugin dir: stale.
        std::fs::remove_dir_all(&plugin_dir).unwrap();
        let (code, detail) = stale_plugin_registration_warning_with_env(root, None)
            .await
            .expect("a registration at a missing path must warn");
        assert_eq!(code, "gem_bundler_plugin_stale");
        assert!(detail.contains(&dir), "detail names the path: {detail}");
        assert!(
            detail.contains("bundle plugin uninstall socket-patch"),
            "detail carries the remedy: {detail}"
        );

        // After `bundle plugin uninstall socket-patch`: nothing to report.
        std::fs::write(
            index_dir.join("index"),
            "---\ncommands:\nhooks:\nload_paths:\nplugin_paths:\nsources:\n",
        )
        .unwrap();
        assert_eq!(
            stale_plugin_registration_warning_with_env(root, None).await,
            None
        );
    }

    /// The index lives under the app config dir, so a `BUNDLE_APP_CONFIG`
    /// that moves it is followed, and the default `.bundle/` is not read.
    #[tokio::test]
    async fn stale_plugin_registration_follows_bundle_app_config() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let missing = root.join(".socket").join("bundler-plugin");
        let index_dir = root.join("cfg").join("plugin");
        std::fs::create_dir_all(&index_dir).unwrap();
        std::fs::write(
            index_dir.join("index"),
            v4_plugin_index(&missing.display().to_string()),
        )
        .unwrap();
        assert_eq!(
            stale_plugin_registration_warning_with_env(root, None).await,
            None,
            "no index under the default .bundle/"
        );
        assert!(
            stale_plugin_registration_warning_with_env(root, Some(OsStr::new("cfg")))
                .await
                .is_some(),
            "a relative BUNDLE_APP_CONFIG resolves against the root"
        );
    }

    /// #577: the global config file follows `Settings#global_config_file`:
    /// `$BUNDLE_CONFIG`, else `$BUNDLE_USER_CONFIG`, else
    /// `$BUNDLE_USER_HOME/config`, else `~/.bundle/config`; empty values
    /// are unset and a relative value is read against the project root.
    #[test]
    fn global_config_file_follows_bundler_lookup() {
        let root = Path::new("/proj");
        let os = |s: &'static str| Some(std::ffi::OsStr::new(s));
        let abs = |s: &str| std::path::absolute(s).unwrap();
        let home = abs("/home/u");
        let home_os = Some(home.as_os_str());
        assert_eq!(
            bundler_global_config_file(root, None, None, None, home_os),
            Some(home.join(".bundle").join("config"))
        );
        let user_home = abs("/bh");
        assert_eq!(
            bundler_global_config_file(root, None, None, Some(user_home.as_os_str()), home_os),
            Some(user_home.join("config"))
        );
        let user_config = abs("/cfg/bundle");
        assert_eq!(
            bundler_global_config_file(
                root,
                None,
                Some(user_config.as_os_str()),
                Some(user_home.as_os_str()),
                home_os
            ),
            Some(user_config.clone())
        );
        let legacy = abs("/legacy/config");
        assert_eq!(
            bundler_global_config_file(
                root,
                Some(legacy.as_os_str()),
                Some(user_config.as_os_str()),
                None,
                home_os
            ),
            Some(legacy)
        );
        // Empty values are unset, and nothing set means no global file.
        assert_eq!(
            bundler_global_config_file(root, os(""), os(""), os(""), home_os),
            Some(home.join(".bundle").join("config"))
        );
        assert_eq!(
            bundler_global_config_file(root, None, None, None, os("")),
            None
        );
        // A relative value is read against the project root.
        assert_eq!(
            bundler_global_config_file(root, None, os("cfg/bundle"), None, None),
            Some(root.join("cfg/bundle"))
        );
    }

    /// #577: `bundle config set --global cache_path` moves the cache dir,
    /// below the local config and the environment.
    #[tokio::test]
    async fn app_cache_dir_reads_the_global_config_below_local_and_env() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        std::fs::create_dir_all(&root).unwrap();
        let global = dir.path().join("global-config");
        std::fs::write(&global, "---\nBUNDLE_CACHE_PATH: \"vendor/gems\"\n").unwrap();
        let g = Some(global.as_path());
        assert_eq!(
            bundler_app_cache_dir_with_env(&root, None, None, false, g).await,
            root.join("vendor").join("gems")
        );
        // The environment outranks it.
        let env = std::ffi::OsStr::new("vendor/env-gems");
        assert_eq!(
            bundler_app_cache_dir_with_env(&root, Some(env), None, false, g).await,
            root.join("vendor").join("env-gems")
        );
        // So does the local app config.
        std::fs::create_dir(root.join(".bundle")).unwrap();
        std::fs::write(
            root.join(".bundle/config"),
            "---\nBUNDLE_CACHE_PATH: \"vendor/local\"\n",
        )
        .unwrap();
        assert_eq!(
            bundler_app_cache_dir_with_env(&root, None, None, false, g).await,
            root.join("vendor").join("local")
        );
        // BUNDLE_IGNORE_CONFIG skips the global file too.
        std::fs::remove_file(root.join(".bundle/config")).unwrap();
        assert_eq!(
            bundler_app_cache_dir_with_env(&root, None, None, true, g).await,
            root.join("vendor").join("cache")
        );
        // A missing global file is no setting.
        let missing = dir.path().join("missing");
        assert_eq!(
            bundler_app_cache_dir_with_env(&root, None, None, false, Some(&missing)).await,
            root.join("vendor").join("cache")
        );
    }

    /// #896: a project reached through a symlinked directory, with
    /// `bundle config set --local gemfile "$PWD/Gemfile"` written through the
    /// link (or the physical path with `--cwd` through the link): bundler
    /// loads the project's own Gemfile, so the app config is followed, not
    /// refused as another manifest.
    #[cfg(unix)]
    #[tokio::test]
    async fn loaded_manifest_follows_a_symlinked_spelling_of_the_project() {
        use crate::formats::gem::manifest::{GemfileSetting, LoadedManifest};
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real/app");
        std::fs::create_dir_all(real.join(".bundle")).unwrap();
        std::fs::write(real.join("Gemfile"), "").unwrap();
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link")).unwrap();
        let link = dir.path().join("link/app");
        for (root, spelled) in [(&real, &link), (&link, &real)] {
            std::fs::write(
                real.join(".bundle/config"),
                format!(
                    "---\nBUNDLE_GEMFILE: \"{}\"\n",
                    spelled.join("Gemfile").display()
                ),
            )
            .unwrap();
            assert_eq!(
                bundler_loaded_manifest_with_env(root, BundlerEnv::default()).await,
                LoadedManifest::Configured {
                    manifest: "Gemfile",
                    by: GemfileSetting::AppConfig
                },
                "{root:?}"
            );
        }
    }

    /// #577: a global `gemfile` setting is the third tier: below the local
    /// config and the environment, and refused like a local one when it
    /// names a manifest socket-patch does not wire.
    #[tokio::test]
    async fn loaded_manifest_reads_the_global_config_below_local_and_env() {
        use crate::formats::gem::manifest::{GemfileSetting, LoadedManifest};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        std::fs::create_dir_all(&root).unwrap();
        let global = dir.path().join("global-config");
        std::fs::write(&global, "---\nBUNDLE_GEMFILE: \"Gemfile.next\"\n").unwrap();
        let g = Some(global.as_path());
        let m = bundler_loaded_manifest_with_env(
            &root,
            BundlerEnv {
                global_config: g,
                ..BundlerEnv::default()
            },
        )
        .await;
        assert_eq!(
            m,
            LoadedManifest::Unsupported {
                value: "Gemfile.next".into(),
                by: GemfileSetting::GlobalConfig
            }
        );
        let detail = m.unsupported_detail().unwrap();
        assert!(
            detail.contains("bundle config unset --global gemfile"),
            "{detail}"
        );
        // The environment outranks it.
        assert_eq!(
            bundler_loaded_manifest_with_env(
                &root,
                BundlerEnv {
                    gemfile: Some(std::ffi::OsStr::new("Gemfile")),
                    global_config: g,
                    ..BundlerEnv::default()
                }
            )
            .await,
            LoadedManifest::Configured {
                manifest: "Gemfile",
                by: GemfileSetting::Env
            }
        );
        // So does the local app config.
        std::fs::create_dir(root.join(".bundle")).unwrap();
        std::fs::write(
            root.join(".bundle/config"),
            "---\nBUNDLE_GEMFILE: \"gems.rb\"\n",
        )
        .unwrap();
        assert_eq!(
            bundler_loaded_manifest_with_env(
                &root,
                BundlerEnv {
                    global_config: g,
                    ..BundlerEnv::default()
                }
            )
            .await,
            LoadedManifest::Configured {
                manifest: "gems.rb",
                by: GemfileSetting::AppConfig
            }
        );
        // `bundle config set --global lockfile` is read from the same file,
        // below the local app config (#749 on top of #577).
        std::fs::write(
            &global,
            "---\nBUNDLE_GEMFILE: \"Gemfile.next\"\nBUNDLE_LOCKFILE: \"custom.lock\"\n",
        )
        .unwrap();
        assert_eq!(
            bundler_loaded_manifest_with_env(
                &root,
                BundlerEnv {
                    global_config: g,
                    ..BundlerEnv::default()
                }
            )
            .await,
            LoadedManifest::UnsupportedLockfile {
                value: "custom.lock".into(),
                by: GemfileSetting::GlobalConfig
            }
        );
        // BUNDLE_IGNORE_CONFIG skips both files.
        assert_eq!(
            bundler_loaded_manifest_with_env(
                &root,
                BundlerEnv {
                    ignore_config: true,
                    global_config: g,
                    ..BundlerEnv::default()
                }
            )
            .await,
            LoadedManifest::Default
        );
    }

    #[tokio::test]
    async fn empty_gemfile_settings_shadow_global_without_erasing_the_environment() {
        use crate::formats::gem::manifest::{GemfileSetting, LoadedManifest};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        let global = dir.path().join("global-config");
        std::fs::write(&global, "---\nBUNDLE_GEMFILE: \"Gemfile.next\"\n").unwrap();
        let g = Some(global.as_path());

        // An exported empty value shadows the global file and leaves
        // Bundler's default Gemfile/gems.rb discovery active.
        assert_eq!(
            bundler_loaded_manifest_with_env(
                &root,
                BundlerEnv {
                    gemfile: Some(OsStr::new("")),
                    global_config: g,
                    ..BundlerEnv::default()
                }
            )
            .await,
            LoadedManifest::Default
        );
        // The same value written by `bundle config set --local gemfile ''`
        // is present even though it names no file.
        std::fs::write(root.join(".bundle/config"), "---\nBUNDLE_GEMFILE: \"\"\n").unwrap();
        assert_eq!(
            bundler_loaded_manifest_with_env(
                &root,
                BundlerEnv {
                    global_config: g,
                    ..BundlerEnv::default()
                }
            )
            .await,
            LoadedManifest::Default
        );
        // Bundler does not re-export an empty local setting, so an existing
        // non-empty environment value still chooses the manifest.
        assert_eq!(
            bundler_loaded_manifest_with_env(
                &root,
                BundlerEnv {
                    gemfile: Some(OsStr::new("Gemfile")),
                    global_config: g,
                    ..BundlerEnv::default()
                }
            )
            .await,
            LoadedManifest::Configured {
                manifest: "Gemfile",
                by: GemfileSetting::Env
            }
        );
    }

    /// #577: `bundle config set --global path vendor/gems` is where bundler
    /// installs, so agent-mode discovery must probe it (relative to the
    /// project root, like bundler). A local or env `path` / `path.system`
    /// shadows the global tier entirely (`Settings#path` stops at the first
    /// tier that sets either).
    #[tokio::test]
    async fn discovery_probes_the_global_config_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        let store = root
            .join("vendor")
            .join("gems")
            .join("ruby")
            .join("3.3.0")
            .join("gems");
        std::fs::create_dir_all(store.join("colorize-0.8.1")).unwrap();
        std::fs::write(root.join("Gemfile"), "gem \"colorize\"\n").unwrap();
        let global = dir.path().join("global-config");
        std::fs::write(&global, "---\nBUNDLE_PATH: \"vendor/gems\"\n").unwrap();
        let g = Some(global.as_path());

        let stores = RubyCrawler::discover_bundle_stores_with_env(&root, None, None, None, g)
            .await
            .stores;
        assert_eq!(stores, vec![store.clone()]);

        // No global file: the store is invisible (the #577 bug).
        let stores = RubyCrawler::discover_bundle_stores_with_env(&root, None, None, None, None)
            .await
            .stores;
        assert!(stores.is_empty(), "{stores:?}");

        // A global `path.system` means the system gem home: nothing added.
        let system = dir.path().join("global-system");
        std::fs::write(
            &system,
            "---\nBUNDLE_PATH: \"vendor/gems\"\nBUNDLE_PATH__SYSTEM: \"true\"\n",
        )
        .unwrap();
        let stores =
            RubyCrawler::discover_bundle_stores_with_env(&root, None, None, None, Some(&system))
                .await
                .stores;
        assert!(stores.is_empty(), "{stores:?}");

        // The env var shadows the global tier.
        let env_root = dir.path().join("env-bundle");
        let stores = RubyCrawler::discover_bundle_stores_with_env(
            &root,
            Some(env_root.as_os_str()),
            None,
            None,
            g,
        )
        .await
        .stores;
        assert!(stores.is_empty(), "{stores:?}");
        // Even empty: Bundler stops at the env tier (`explicit_path` `""`).
        let stores = RubyCrawler::discover_bundle_stores_with_env(
            &root,
            Some(OsStr::new("")),
            None,
            None,
            g,
        )
        .await
        .stores;
        assert!(stores.is_empty(), "{stores:?}");

        // Each local path setting stops Bundler at the local tier. Empty
        // strings and false flags still count as present, just as the
        // environment's empty path does above.
        std::fs::create_dir(root.join(".bundle")).unwrap();
        for setting in [
            "BUNDLE_PATH: \"\"",
            "BUNDLE_PATH__SYSTEM: \"true\"",
            "BUNDLE_PATH__SYSTEM: \"false\"",
            "BUNDLE_PATH__SYSTEM: \"\"",
            "BUNDLE_DISABLE_SHARED_GEMS: \"true\"",
            "BUNDLE_DISABLE_SHARED_GEMS: \"false\"",
            "BUNDLE_DISABLE_SHARED_GEMS: \"\"",
        ] {
            std::fs::write(root.join(".bundle/config"), format!("---\n{setting}\n")).unwrap();
            let stores = RubyCrawler::discover_bundle_stores_with_env(&root, None, None, None, g)
                .await
                .stores;
            assert!(stores.is_empty(), "{setting}: {stores:?}");
        }

        // A non-Ruby directory never reads it (the explicit-roots gate).
        let non_ruby = dir.path().join("not-ruby");
        std::fs::create_dir_all(&non_ruby).unwrap();
        let stores = RubyCrawler::discover_bundle_stores_with_env(&non_ruby, None, None, None, g)
            .await
            .stores;
        assert!(stores.is_empty(), "{stores:?}");
    }

    /// An env `BUNDLE_PATH__SYSTEM` or `BUNDLE_DISABLE_SHARED_GEMS` — any
    /// value, even `"false"` or empty — shadows a global `path`: Bundler's
    /// `Settings#path` stops at the env tier (checked against Bundler
    /// 4.0.17: `explicit_path` is `nil` for each value).
    #[tokio::test]
    async fn env_path_flags_shadow_the_global_config_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        let store = root
            .join("vendor")
            .join("gems")
            .join("ruby")
            .join("3.3.0")
            .join("gems");
        std::fs::create_dir_all(store.join("colorize-0.8.1")).unwrap();
        std::fs::write(root.join("Gemfile"), "gem \"colorize\"\n").unwrap();
        let global = dir.path().join("global-config");
        std::fs::write(&global, "---\nBUNDLE_PATH: \"vendor/gems\"\n").unwrap();
        let g = Some(global.as_path());
        let flags =
            |path_system: Option<&str>, disable_shared_gems: Option<&str>| BundlerEnvPathFlags {
                path_system: path_system.map(Into::into),
                disable_shared_gems: disable_shared_gems.map(Into::into),
            };

        for value in ["true", "false", ""] {
            for env in [flags(Some(value), None), flags(None, Some(value))] {
                let stores =
                    RubyCrawler::discover_bundle_stores_with_env_flags(&root, None, &env, g)
                        .await
                        .stores;
                assert!(stores.is_empty(), "{env:?}: {stores:?}");
            }
        }
        // Unset: the global file still applies.
        let stores = RubyCrawler::discover_bundle_stores_with_env_flags(
            &root,
            None,
            &BundlerEnvPathFlags::default(),
            g,
        )
        .await
        .stores;
        assert_eq!(stores, vec![store]);
    }

    /// #1931, env variant: `BUNDLE_DISABLE_SHARED_GEMS=false` in the
    /// environment sends Bundler to the system gems, so a leftover
    /// `vendor/bundle` is dropped, as for an env `BUNDLE_PATH__SYSTEM=true`.
    /// A truthy env flag keeps it.
    #[tokio::test]
    async fn env_falsy_disable_shared_gems_drops_leftover_vendor_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let store = stage_leftover_vendor_bundle(dir.path()).await;
        let flags = |value: &str| BundlerEnvPathFlags {
            path_system: None,
            disable_shared_gems: Some(value.into()),
        };
        for value in ["false", "no", "0", ""] {
            let discovery = RubyCrawler::discover_bundle_stores_with_env_flags(
                dir.path(),
                None,
                &flags(value),
                None,
            )
            .await;
            assert!(
                discovery.stores.is_empty(),
                "{value}: {:?}",
                discovery.stores
            );
            assert!(!discovery.default_root_has_stores, "{value}");
        }
        let discovery = RubyCrawler::discover_bundle_stores_with_env_flags(
            dir.path(),
            None,
            &flags("true"),
            None,
        )
        .await;
        assert_eq!(discovery.stores, vec![store]);
        assert!(discovery.default_root_has_stores);
    }

    #[tokio::test]
    async fn discovery_records_skipped_config_path() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        tokio::fs::create_dir_all(dir.path().join(".bundle"))
            .await
            .unwrap();
        let value = outside.path().display().to_string();
        tokio::fs::write(
            dir.path().join(".bundle").join("config"),
            format!("---\nBUNDLE_PATH: \"{value}\"\n"),
        )
        .await
        .unwrap();

        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(dir.path(), None, None, None, None).await;
        assert_eq!(
            discovery.skipped_config_path.as_deref(),
            Some(value.as_str()),
            "the refused config value must be recorded verbatim"
        );
        // The warning builder names the value and carries the stable code.
        let (code, detail) = config_path_ignored_warning(&value);
        assert_eq!(code, "gem_bundle_config_path_ignored");
        assert!(detail.contains(&value) && detail.contains("BUNDLE_PATH"));

        // Contained value → no skip recorded.
        tokio::fs::write(
            dir.path().join(".bundle").join("config"),
            "---\nBUNDLE_PATH: \"vendor/mygems\"\n",
        )
        .await
        .unwrap();
        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(dir.path(), None, None, None, None).await;
        assert_eq!(discovery.skipped_config_path, None);

        // path.system=true → bundler ignores the path; not a refusal.
        tokio::fs::write(
            dir.path().join(".bundle").join("config"),
            format!("---\nBUNDLE_PATH: \"{value}\"\nBUNDLE_PATH__SYSTEM: \"true\"\n"),
        )
        .await
        .unwrap();
        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(dir.path(), None, None, None, None).await;
        assert_eq!(discovery.skipped_config_path, None);
    }

    /// #709: a refused out-of-tree config root stays out of the write-path
    /// discovery (`get_gem_paths`) but is exposed, read-only, to verifiers —
    /// bundler installs into and loads from it, so a verifier that skipped
    /// it would mistake "never looked" for "not installed".
    #[tokio::test]
    async fn refused_config_root_is_verification_only() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"colorize\"\n")
            .await
            .unwrap();
        tokio::fs::create_dir_all(dir.path().join(".bundle"))
            .await
            .unwrap();
        let gems = outside.path().join("ruby").join("3.3.0").join("gems");
        tokio::fs::create_dir_all(gems.join("colorize-0.8.1").join("lib"))
            .await
            .unwrap();
        let value = outside.path().display().to_string();
        tokio::fs::write(
            dir.path().join(".bundle").join("config"),
            format!("---\nBUNDLE_PATH: \"{value}\"\n"),
        )
        .await
        .unwrap();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };
        let crawler = RubyCrawler::new();

        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(dir.path(), None, None, None, None).await;
        assert!(
            !discovery
                .stores
                .iter()
                .any(|s| s.starts_with(outside.path())),
            "the refused root must never become a write-path store: {:?}",
            discovery.stores
        );
        let verify = crawler
            .verification_only_gem_paths_with_env(&options, None, None, None, None, None, false)
            .await;
        let gems = normalize_lexically(&gems).unwrap();
        assert_eq!(verify, vec![gems.clone()]);
        let found = crawler
            .find_by_purls(&verify[0], &["pkg:gem/colorize@0.8.1".to_string()])
            .await
            .unwrap();
        assert!(found.contains_key("pkg:gem/colorize@0.8.1"));

        // `~` spelling resolves against the injected home.
        tokio::fs::write(
            dir.path().join(".bundle").join("config"),
            "---\nBUNDLE_PATH: \"~/\"\n",
        )
        .await
        .unwrap();
        let verify = crawler
            .verification_only_gem_paths_with_env(
                &options,
                None,
                None,
                None,
                Some(outside.path().as_os_str()),
                None,
                false,
            )
            .await;
        assert_eq!(verify, vec![gems.clone()]);

        // BUNDLE_IGNORE_CONFIG: bundler never reads the config path, so a
        // leftover install there is not what it loads — nothing to verify.
        let verify = crawler
            .verification_only_gem_paths_with_env(
                &options,
                None,
                None,
                None,
                Some(outside.path().as_os_str()),
                None,
                true,
            )
            .await;
        assert!(verify.is_empty(), "{verify:?}");

        // The same root supplied through the trusted env is a regular store,
        // so it is not reported a second time.
        let verify = crawler
            .verification_only_gem_paths_with_env(
                &options,
                None,
                Some(outside.path().as_os_str()),
                None,
                Some(outside.path().as_os_str()),
                None,
                false,
            )
            .await;
        assert!(verify.is_empty(), "{verify:?}");

        // Global mode never probes the project's bundler roots.
        let global = CrawlerOptions {
            global: true,
            ..options
        };
        assert!(crawler
            .verification_only_gem_paths_with_env(&global, None, None, None, None, None, false)
            .await
            .is_empty());
    }

    /// Unit contract for the config-root containment policy itself.
    /// Real (absolute) tempdir paths keep the assertions valid on Windows,
    /// where a `/`-rooted literal is NOT absolute.
    #[test]
    fn resolve_config_bundle_path_containment_contract() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let outside = tempfile::tempdir().unwrap();

        // Contained relative values resolve against the project root.
        assert_eq!(
            resolve_config_bundle_path(root, "vendor/bundle", None),
            Some(root.join("vendor").join("bundle"))
        );
        assert_eq!(
            resolve_config_bundle_path(root, "vendor/x/../y", None),
            Some(root.join("vendor").join("y"))
        );
        // Escaping relative values are refused.
        assert_eq!(resolve_config_bundle_path(root, "../sibling", None), None);
        assert_eq!(
            resolve_config_bundle_path(root, "vendor/../../sibling", None),
            None
        );
        // Absolute values must land under the project root.
        let inside = root.join("vendor").join("bundle");
        assert_eq!(
            resolve_config_bundle_path(root, inside.to_str().unwrap(), None),
            Some(inside)
        );
        assert_eq!(
            resolve_config_bundle_path(root, outside.path().to_str().unwrap(), None),
            None
        );
        // `..` smuggled into an absolute value cannot sneak past the
        // prefix check — it is normalized BEFORE comparing.
        let sneaky = root.join("vendor").join("..").join("..");
        assert_eq!(
            resolve_config_bundle_path(root, sneaky.to_str().unwrap(), None),
            None
        );
        // A root-relative value (`/evil`) is refused on every platform: a
        // unix absolute path outside the project, and on Windows a rooted
        // path `Path::join` would substitute into the base — either way it
        // must take the strict branch and fail the prefix check.
        assert_eq!(resolve_config_bundle_path(root, "/evil", None), None);
        // Windows drive-relative (`C:evil`) likewise must not reach the
        // join-based relative branch.
        #[cfg(windows)]
        assert_eq!(resolve_config_bundle_path(root, "C:evil", None), None);
        // `~` expands against home first; home outside the project →
        // refused, home inside → accepted.
        assert_eq!(
            resolve_config_bundle_path(root, "~/store", Some(outside.path())),
            None
        );
        let home_in = root.join("home");
        assert_eq!(
            resolve_config_bundle_path(root, "~/store", Some(&home_in)),
            Some(home_in.join("store"))
        );
    }

    // ── env BUNDLE_PATH `~` expansion + normalization ──────────────

    /// A leading `~/` in the env `BUNDLE_PATH` expands against HOME
    /// (bundler `File.expand_path`s the value), not as a literal
    /// `<cwd>/~/...` relative path.
    #[tokio::test]
    async fn bundle_path_env_tilde_expands_against_home() {
        let dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        let root = home.path().join("bundle-store");
        let flat = root.join("gems");
        tokio::fs::create_dir_all(flat.join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join("specifications"))
            .await
            .unwrap();

        let discovery = RubyCrawler::discover_bundle_stores_with_env(
            dir.path(),
            Some(OsStr::new("~/bundle-store")),
            None,
            Some(home.path().as_os_str()),
            None,
        )
        .await;
        assert_eq!(
            discovery.stores,
            vec![flat],
            "~/ must expand against the provided home"
        );
        assert!(
            !discovery.default_root_has_stores,
            "env root must not count as the default vendor/bundle root"
        );
    }

    /// The ENV value stays trusted — an out-of-project absolute root is
    /// honored (unlike the config file, it is the user's own machine
    /// state) — and `..` segments are normalized so the same physical
    /// root spelled two ways dedups against the default probe.
    #[tokio::test]
    async fn bundle_path_env_outside_project_trusted_and_dotdot_dedups() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        tokio::fs::create_dir_all(outside.path().join("gems").join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(outside.path().join("specifications"))
            .await
            .unwrap();
        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(
            dir.path(),
            Some(outside.path().as_os_str()),
            None,
        )
        .await;
        assert_eq!(
            paths,
            vec![outside.path().join("gems")],
            "env BUNDLE_PATH outside the project stays honored (trusted)"
        );

        // `vendor/x/../bundle` names the default root — must dedup to one
        // probe (one store, once).
        let bundle = dir.path().join("vendor").join("bundle");
        let flat = bundle.join("gems");
        tokio::fs::create_dir_all(flat.join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(bundle.join("specifications"))
            .await
            .unwrap();
        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(
            dir.path(),
            Some(OsStr::new("vendor/x/../bundle")),
            None,
        )
        .await;
        assert_eq!(
            paths.iter().filter(|p| **p == flat).count(),
            1,
            "normalized env root must dedup against the default probe: {paths:?}"
        );
    }

    // ── BUNDLE_PATH__SYSTEM drops the config-sourced root ──────────

    /// `BUNDLE_PATH__SYSTEM: "true"` makes bundler ignore the recorded
    /// path entirely — the config-sourced root must be dropped so the
    /// project falls through to the system gem homes (the `gem env`
    /// fallback in `get_gem_paths`).
    #[tokio::test]
    async fn config_bundle_path_system_true_drops_config_root() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n")
            .await
            .unwrap();
        tokio::fs::create_dir_all(dir.path().join(".bundle"))
            .await
            .unwrap();
        tokio::fs::write(
            dir.path().join(".bundle").join("config"),
            "---\nBUNDLE_PATH: \"vendor/mygems\"\nBUNDLE_PATH__SYSTEM: \"true\"\n",
        )
        .await
        .unwrap();
        let root = dir.path().join("vendor").join("mygems");
        tokio::fs::create_dir_all(root.join("gems").join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(root.join("specifications"))
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), None, None).await;
        assert!(
            paths.is_empty(),
            "path.system=true must drop the config-sourced root: {paths:?}"
        );
    }

    /// #1001: Bundler installs into an explicit `path` only when the first
    /// tier (local, env, global) that sets `path`, `path.system` or
    /// `disable_shared_gems` sets a non-empty path without turning system
    /// gems back on. A higher tier's `path.system: true` beats a lower
    /// tier's path (Bugbot on #1002).
    #[test]
    fn bundler_sets_explicit_path_follows_settings_tiers() {
        let env = |path: Option<&str>, system: Option<&str>, disable: Option<&str>| {
            BundlerPathSettings::from_env(
                path.map(OsStr::new),
                system.map(OsStr::new),
                disable.map(OsStr::new),
                None,
            )
        };
        let tiers = |local: Option<&str>, env: BundlerPathSettings, global: Option<&str>| {
            bundler_sets_explicit_path(BundlerPathTiers {
                local: local.map(str::to_string),
                env,
                global: global.map(str::to_string),
            })
        };
        let none = || env(None, None, None);
        let local_path = "---\nBUNDLE_PATH: \"vendor/bundle\"\n";
        let local_system = "---\nBUNDLE_PATH__SYSTEM: \"true\"\n";

        assert!(!tiers(None, none(), None), "no setting: system gems");
        assert!(tiers(Some(local_path), none(), None), "local path");
        assert!(
            tiers(None, env(Some("vendor/bundle"), None, None), None),
            "env path"
        );
        assert!(
            tiers(None, none(), Some("---\nBUNDLE_PATH: \"/opt/bundle\"\n")),
            "global path"
        );
        assert!(
            !tiers(
                Some("---\nBUNDLE_PATH: \"vendor/bundle\"\nBUNDLE_PATH__SYSTEM: \"true\"\n"),
                none(),
                None
            ),
            "path.system in the same tier"
        );
        assert!(
            !tiers(
                Some(local_system),
                env(Some("vendor/bundle"), None, None),
                None
            ),
            "a local path.system beats an env path"
        );
        assert!(
            !tiers(None, env(Some("vendor/bundle"), Some("true"), None), None),
            "env path.system beside the env path"
        );
        assert!(
            !tiers(None, env(Some("vendor/bundle"), Some("1"), None), None),
            "path.system goes through Bundler's to_bool"
        );
        assert!(
            tiers(None, env(Some("vendor/bundle"), Some("no"), None), None),
            "a falsy path.system keeps the explicit path"
        );
        assert!(
            !tiers(None, env(Some("vendor/bundle"), None, Some("no")), None),
            "a falsy disable_shared_gems turns system gems back on"
        );
        assert!(
            !tiers(None, env(None, None, Some("false")), Some(local_path)),
            "env disable_shared_gems=false decides before the global path"
        );
        assert!(
            tiers(Some(local_path), env(None, Some("true"), None), None),
            "a local path beats an env path.system"
        );
        assert!(
            !tiers(None, env(Some(""), None, None), Some(local_path)),
            "an empty env path stops at the env tier and isn't explicit"
        );
        assert!(
            !tiers(
                Some("---\nBUNDLE_PATH__SYSTEM: \"false\"\n"),
                env(Some("vendor/bundle"), None, None),
                None
            ),
            "a local path.system=false stops at the local tier with no path"
        );
    }

    /// #1098: a `gem env` copy whose spec sits in
    /// `specifications/default/` is a default gem, which Bundler loads from
    /// the system home under any path; a regular spec is not.
    #[test]
    fn is_default_gem_copy_reads_the_default_specifications_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let json = home.join("gems").join("json-2.7.2");
        let rack = home.join("gems").join("rack-3.1.8");
        std::fs::create_dir_all(&json).unwrap();
        std::fs::create_dir_all(&rack).unwrap();
        std::fs::create_dir_all(home.join("specifications").join("default")).unwrap();
        std::fs::write(
            home.join("specifications")
                .join("default")
                .join("json-2.7.2.gemspec"),
            "",
        )
        .unwrap();
        std::fs::write(home.join("specifications").join("rack-3.1.8.gemspec"), "").unwrap();
        assert!(is_default_gem_copy(&json));
        assert!(!is_default_gem_copy(&rack));
        assert!(!is_default_gem_copy(Path::new("json-2.7.2")));
    }

    /// #1109: with no tier setting `path`, `path.system` or
    /// `disable_shared_gems`, a truthy `deployment` makes `vendor/bundle`
    /// the explicit path (`Settings#path`, Bundler 2.5 and 4.0 alike). The
    /// first tier that sets `deployment` decides, through `to_bool`, and
    /// any tier that decides the path outranks it. The version-dependent
    /// `.bundle` flags are left to the system-gems answer.
    #[test]
    fn bundler_sets_explicit_path_counts_deployment() {
        let env = |deployment: Option<&str>, system: Option<&str>| {
            BundlerPathSettings::from_env(
                None,
                system.map(OsStr::new),
                None,
                deployment.map(OsStr::new),
            )
        };
        let tiers = |local: Option<&str>, env: BundlerPathSettings, global: Option<&str>| {
            bundler_sets_explicit_path(BundlerPathTiers {
                local: local.map(str::to_string),
                env,
                global: global.map(str::to_string),
            })
        };
        let local_deploy = "---\nBUNDLE_DEPLOYMENT: \"true\"\n";

        assert!(tiers(Some(local_deploy), env(None, None), None), "local");
        assert!(tiers(None, env(Some("true"), None), None), "env");
        assert!(tiers(None, env(None, None), Some(local_deploy)), "global");
        assert!(tiers(None, env(Some("1"), None), None), "to_bool");
        assert!(!tiers(None, env(Some("false"), None), None), "falsy");
        assert!(
            !tiers(
                Some("---\nBUNDLE_DEPLOYMENT: \"false\"\n"),
                env(Some("true"), None),
                None
            ),
            "a local falsy deployment shadows the env one"
        );
        assert!(
            !tiers(Some(local_deploy), env(None, Some("true")), None),
            "an env path.system decides the path before deployment is read"
        );
        assert!(
            !tiers(
                Some("---\nBUNDLE_DISABLE_SHARED_GEMS: \"false\"\n"),
                env(Some("true"), None),
                None
            ),
            "a falsy disable_shared_gems decides before deployment is read"
        );
        for flag in [
            "BUNDLE_SIMULATE_VERSION: \"5\"",
            "BUNDLE_DEFAULT_INSTALL_USES_PATH: \"true\"",
        ] {
            assert!(
                !tiers(Some(&format!("---\n{flag}\n")), env(None, None), None),
                "{flag} depends on the Bundler version: keep the system homes"
            );
        }
    }

    /// #729: project-local tagging compares absolute, normalized paths, so a
    /// relative `--cwd` (the default `.`) still tags the project's own
    /// `vendor/bundle` store local. Stores outside the root and `gem env`
    /// homes are shared, refused config stores are local, and a home
    /// reachable two ways is listed once.
    #[test]
    fn bundler_gem_homes_from_tags_project_local_by_absolute_path() {
        let cwd = std::env::current_dir().unwrap();
        let local_store = Path::new("vendor")
            .join("bundle")
            .join("ruby")
            .join("3.3.0")
            .join("gems");
        let outside = std::env::temp_dir().join("sp-shared-home").join("gems");
        let config_store = std::env::temp_dir().join("sp-config-root").join("gems");
        for project_root in [Path::new("."), Path::new(""), cwd.as_path()] {
            let homes = bundler_gem_homes_from(
                project_root,
                &[local_store.clone(), outside.clone()],
                &[config_store.clone()],
                &[
                    outside.clone(),
                    cwd.join("vendor").join("rubies").join("gems"),
                ],
            );
            let tag = |dir: &Path| {
                homes
                    .iter()
                    .find(|h| h.gems_dir == dir)
                    .map(|h| h.project_local)
            };
            assert_eq!(homes.len(), 4, "root {project_root:?}: {homes:?}");
            // An empty root has no base to contain anything.
            let expect_local = !project_root.as_os_str().is_empty();
            assert_eq!(
                tag(&local_store),
                Some(expect_local),
                "root {project_root:?}"
            );
            assert_eq!(tag(&outside), Some(false), "root {project_root:?}");
            assert_eq!(tag(&config_store), Some(true), "root {project_root:?}");
        }
    }

    /// Stage a project that used to install into `vendor/bundle` (the
    /// store is still on disk, gitignored) and returns that store.
    async fn stage_leftover_vendor_bundle(root: &Path) -> PathBuf {
        tokio::fs::write(root.join("Gemfile"), b"gem \"colorize\"\n")
            .await
            .unwrap();
        let store = root
            .join("vendor")
            .join("bundle")
            .join("ruby")
            .join("3.3.0")
            .join("gems");
        tokio::fs::create_dir_all(store.join("colorize-0.8.1").join("lib"))
            .await
            .unwrap();
        store
    }

    /// #915: `bundle config set --local path.system true` sends Bundler
    /// back to the system gem home, so a leftover `vendor/bundle` is as
    /// unused as a recorded path. It must not be crawled, and must not
    /// switch off the `gem env` homes where the loaded copy lives.
    /// Bundler's `to_bool` treats every value but `false`/`f`/`no`/`n`/
    /// `0`/empty as true (checked against Bundler 4.0.18).
    #[tokio::test]
    async fn local_path_system_drops_leftover_vendor_bundle() {
        for value in ["true", "1", "yes"] {
            let dir = tempfile::tempdir().unwrap();
            stage_leftover_vendor_bundle(dir.path()).await;
            tokio::fs::create_dir_all(dir.path().join(".bundle"))
                .await
                .unwrap();
            tokio::fs::write(
                dir.path().join(".bundle").join("config"),
                format!("---\nBUNDLE_PATH__SYSTEM: \"{value}\"\n"),
            )
            .await
            .unwrap();

            let discovery =
                RubyCrawler::discover_bundle_stores_with_env(dir.path(), None, None, None, None)
                    .await;
            assert!(
                discovery.stores.is_empty(),
                "{value}: {:?}",
                discovery.stores
            );
            assert!(!discovery.default_root_has_stores, "{value}");

            // The local tier also shadows an env `BUNDLE_PATH`, even one
            // naming the leftover `vendor/bundle` itself.
            let vendor_bundle = dir.path().join("vendor").join("bundle");
            let discovery = RubyCrawler::discover_bundle_stores_with_env(
                dir.path(),
                Some(vendor_bundle.as_os_str()),
                None,
                None,
                None,
            )
            .await;
            assert!(
                discovery.stores.is_empty(),
                "{value}: {:?}",
                discovery.stores
            );
            assert!(!discovery.default_root_has_stores, "{value}");
        }
    }

    /// #915, env variant: `BUNDLE_PATH__SYSTEM=true` in the environment.
    #[tokio::test]
    async fn env_path_system_drops_leftover_vendor_bundle() {
        let dir = tempfile::tempdir().unwrap();
        stage_leftover_vendor_bundle(dir.path()).await;

        let discovery = RubyCrawler::discover_bundle_stores_with_path_system_env(
            dir.path(),
            None,
            Some(OsStr::new("true")),
            None,
        )
        .await;
        assert!(discovery.stores.is_empty(), "{:?}", discovery.stores);
        assert!(!discovery.default_root_has_stores);

        // Same tier as an env `BUNDLE_PATH`: Bundler goes to the system
        // gem home (4.0.18 refuses the combination outright), so the env
        // root must not bring the leftover store back.
        let vendor_bundle = dir.path().join("vendor").join("bundle");
        let discovery = RubyCrawler::discover_bundle_stores_with_path_system_env(
            dir.path(),
            Some(vendor_bundle.as_os_str()),
            Some(OsStr::new("true")),
            None,
        )
        .await;
        assert!(discovery.stores.is_empty(), "{:?}", discovery.stores);
        assert!(!discovery.default_root_has_stores);
    }

    /// #915, global variant: `bundle config set --global path.system true`.
    #[tokio::test]
    async fn global_path_system_drops_leftover_vendor_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        tokio::fs::create_dir_all(&root).await.unwrap();
        stage_leftover_vendor_bundle(&root).await;
        let global = dir.path().join("global-config");
        tokio::fs::write(&global, "---\nBUNDLE_PATH__SYSTEM: \"true\"\n")
            .await
            .unwrap();

        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(&root, None, None, None, Some(&global))
                .await;
        assert!(discovery.stores.is_empty(), "{:?}", discovery.stores);
        assert!(!discovery.default_root_has_stores);
    }

    /// #1931: a falsy `disable_shared_gems` in the deciding tier sends
    /// Bundler to the system gems exactly like a truthy `path.system`
    /// (`system_scope = !disable_shared_gems`), so a leftover
    /// `vendor/bundle` is unused: it must not be crawled, and must not
    /// switch off the `gem env` homes. Local and global tiers.
    #[tokio::test]
    async fn falsy_disable_shared_gems_drops_leftover_vendor_bundle() {
        for value in ["false", "no", "0", ""] {
            let setting = format!("---\nBUNDLE_DISABLE_SHARED_GEMS: \"{value}\"\n");

            let dir = tempfile::tempdir().unwrap();
            stage_leftover_vendor_bundle(dir.path()).await;
            tokio::fs::create_dir_all(dir.path().join(".bundle"))
                .await
                .unwrap();
            tokio::fs::write(dir.path().join(".bundle").join("config"), &setting)
                .await
                .unwrap();
            let discovery =
                RubyCrawler::discover_bundle_stores_with_env(dir.path(), None, None, None, None)
                    .await;
            assert!(
                discovery.stores.is_empty(),
                "local {value}: {:?}",
                discovery.stores
            );
            assert!(!discovery.default_root_has_stores, "local {value}");

            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("proj");
            tokio::fs::create_dir_all(&root).await.unwrap();
            stage_leftover_vendor_bundle(&root).await;
            let global = dir.path().join("global-config");
            tokio::fs::write(&global, &setting).await.unwrap();
            let discovery = RubyCrawler::discover_bundle_stores_with_env(
                &root,
                None,
                None,
                None,
                Some(&global),
            )
            .await;
            assert!(
                discovery.stores.is_empty(),
                "global {value}: {:?}",
                discovery.stores
            );
            assert!(!discovery.default_root_has_stores, "global {value}");
        }
    }

    /// #1931: a path recorded in the same tier as a falsy
    /// `disable_shared_gems` is ignored too (`Path#path` takes the system
    /// home whenever `system_path` is set), local and global.
    #[tokio::test]
    async fn falsy_disable_shared_gems_drops_same_tier_path() {
        let setting = "---\nBUNDLE_PATH: \"vendor/x\"\nBUNDLE_DISABLE_SHARED_GEMS: \"false\"\n";
        let stage = |root: PathBuf| async move {
            let store = root.join("vendor/x/ruby/3.3.0/gems");
            tokio::fs::create_dir_all(store.join("colorize-0.8.1"))
                .await
                .unwrap();
            tokio::fs::write(root.join("Gemfile"), b"gem \"colorize\"\n")
                .await
                .unwrap();
        };

        let dir = tempfile::tempdir().unwrap();
        stage(dir.path().to_path_buf()).await;
        tokio::fs::create_dir_all(dir.path().join(".bundle"))
            .await
            .unwrap();
        tokio::fs::write(dir.path().join(".bundle/config"), setting)
            .await
            .unwrap();
        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(dir.path(), None, None, None, None).await;
        assert!(discovery.stores.is_empty(), "local: {:?}", discovery.stores);
        assert_eq!(discovery.skipped_config_path, None);

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        stage(root.clone()).await;
        let global = dir.path().join("global-config");
        tokio::fs::write(&global, setting).await.unwrap();
        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(&root, None, None, None, Some(&global))
                .await;
        assert!(
            discovery.stores.is_empty(),
            "global: {:?}",
            discovery.stores
        );
    }

    /// #1931 controls: a truthy `disable_shared_gems` keeps Bundler off the
    /// system gems, so the leftover store stays; a falsy flag in a tier a
    /// higher tier shadows does not count.
    #[tokio::test]
    async fn truthy_or_shadowed_disable_shared_gems_keeps_vendor_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        tokio::fs::create_dir_all(root.join(".bundle"))
            .await
            .unwrap();
        let store = stage_leftover_vendor_bundle(&root).await;
        tokio::fs::write(
            root.join(".bundle").join("config"),
            "---\nBUNDLE_DISABLE_SHARED_GEMS: \"true\"\n",
        )
        .await
        .unwrap();
        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(&root, None, None, None, None).await;
        assert_eq!(discovery.stores, vec![store.clone()]);
        assert!(discovery.default_root_has_stores);

        // A local `path.system: false` decides, so the global falsy flag
        // is never read.
        tokio::fs::write(
            root.join(".bundle").join("config"),
            "---\nBUNDLE_PATH__SYSTEM: \"false\"\n",
        )
        .await
        .unwrap();
        let global = dir.path().join("global-config");
        tokio::fs::write(&global, "---\nBUNDLE_DISABLE_SHARED_GEMS: \"false\"\n")
            .await
            .unwrap();
        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(&root, None, None, None, Some(&global))
                .await;
        assert_eq!(discovery.stores, vec![store]);
    }

    /// #915 controls: only the tier Bundler actually reads decides. A
    /// higher tier that sets a path (or a falsy flag) shadows a lower
    /// `path.system`, and a project with no config keeps the historic
    /// leftover-`vendor/bundle` heuristic.
    #[tokio::test]
    async fn shadowed_path_system_keeps_vendor_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        tokio::fs::create_dir_all(&root).await.unwrap();
        let store = stage_leftover_vendor_bundle(&root).await;
        let global = dir.path().join("global-config");
        tokio::fs::write(&global, "---\nBUNDLE_PATH__SYSTEM: \"true\"\n")
            .await
            .unwrap();
        let vendor_bundle = root.join("vendor").join("bundle");

        // No config at all: unchanged.
        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(&root, None, None, None, None).await;
        assert_eq!(discovery.stores, vec![store.clone()]);
        assert!(discovery.default_root_has_stores);

        // Env `BUNDLE_PATH` sits above the global tier.
        let discovery = RubyCrawler::discover_bundle_stores_with_env(
            &root,
            Some(vendor_bundle.as_os_str()),
            None,
            None,
            Some(&global),
        )
        .await;
        assert_eq!(discovery.stores, vec![store.clone()]);

        // A falsy env flag stops Bundler at the env tier too.
        let discovery = RubyCrawler::discover_bundle_stores_with_path_system_env(
            &root,
            None,
            Some(OsStr::new("false")),
            None,
        )
        .await;
        assert_eq!(discovery.stores, vec![store.clone()]);

        // A local path sits above the env flag.
        tokio::fs::create_dir_all(root.join(".bundle"))
            .await
            .unwrap();
        tokio::fs::write(
            root.join(".bundle").join("config"),
            "---\nBUNDLE_PATH: \"vendor/bundle\"\n",
        )
        .await
        .unwrap();
        let discovery = RubyCrawler::discover_bundle_stores_with_path_system_env(
            &root,
            None,
            Some(OsStr::new("true")),
            None,
        )
        .await;
        assert_eq!(discovery.stores, vec![store.clone()]);

        // A falsy local flag sits above the global `path.system`.
        tokio::fs::write(
            root.join(".bundle").join("config"),
            "---\nBUNDLE_PATH__SYSTEM: \"false\"\n",
        )
        .await
        .unwrap();
        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(&root, None, None, None, Some(&global))
                .await;
        assert_eq!(discovery.stores, vec![store]);
    }

    /// Stage a gem under `<root>/.bundle/ruby/3.3.0/gems`, where Bundler
    /// installs when it uses neither an explicit path nor the system gems
    /// (`default_install_uses_path` on 2.x, `simulate_version 5` on 4.x).
    async fn stage_dot_bundle_store(root: &Path) -> PathBuf {
        tokio::fs::write(root.join("Gemfile"), b"gem \"colorize\"\n")
            .await
            .unwrap();
        let store = root.join(".bundle").join("ruby").join("3.3.0").join("gems");
        tokio::fs::create_dir_all(store.join("colorize-0.8.1").join("lib"))
            .await
            .unwrap();
        store
    }

    /// #967: with no tier setting `path`, `path.system` or
    /// `disable_shared_gems`, Bundler's base path is `<root>/.bundle` once
    /// `default_install_uses_path` (2.x) or `simulate_version 5` (4.x) is
    /// on. That store must be crawled. It is not the default root, so the
    /// `gem env` fallback (default gems) stays on.
    #[tokio::test]
    async fn dot_bundle_base_path_is_crawled() {
        for config in [
            None,
            Some("---\nBUNDLE_SIMULATE_VERSION: \"5\"\n"),
            Some("---\nBUNDLE_DEFAULT_INSTALL_USES_PATH: \"true\"\n"),
            // A falsy flag decides the tier without naming a path.
            Some("---\nBUNDLE_PATH__SYSTEM: \"false\"\nBUNDLE_SIMULATE_VERSION: \"5\"\n"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let store = stage_dot_bundle_store(dir.path()).await;
            if let Some(config) = config {
                tokio::fs::write(dir.path().join(".bundle").join("config"), config)
                    .await
                    .unwrap();
            }

            let discovery =
                RubyCrawler::discover_bundle_stores_with_env(dir.path(), None, None, None, None)
                    .await;
            assert_eq!(discovery.stores, vec![store], "{config:?}");
            assert!(!discovery.default_root_has_stores, "{config:?}");
        }
    }

    /// #967, global variant: `bundle config set --global simulate_version
    /// 5` with no path in any tier still installs into `<root>/.bundle`.
    #[tokio::test]
    async fn dot_bundle_base_path_with_global_flag_is_crawled() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        tokio::fs::create_dir_all(&root).await.unwrap();
        let store = stage_dot_bundle_store(&root).await;
        let global = dir.path().join("global-config");
        tokio::fs::write(&global, "---\nBUNDLE_SIMULATE_VERSION: \"5\"\n")
            .await
            .unwrap();

        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(&root, None, None, None, Some(&global))
                .await;
        assert_eq!(discovery.stores, vec![store]);
        assert!(!discovery.default_root_has_stores);
    }

    /// #967 controls: Bundler never uses `<root>/.bundle` when the tier
    /// that decides the path names one (local, env or global) or sets a
    /// truthy `path.system`, and the root only counts for a Ruby project.
    #[tokio::test]
    async fn dot_bundle_base_path_is_skipped_when_bundler_does_not_use_it() {
        // A local path.
        let dir = tempfile::tempdir().unwrap();
        stage_dot_bundle_store(dir.path()).await;
        for config in [
            "---\nBUNDLE_PATH: \"vendor/bundle\"\n",
            "---\nBUNDLE_PATH: \"\"\n",
            "---\nBUNDLE_PATH__SYSTEM: \"true\"\n",
        ] {
            tokio::fs::write(dir.path().join(".bundle").join("config"), config)
                .await
                .unwrap();
            let discovery =
                RubyCrawler::discover_bundle_stores_with_env(dir.path(), None, None, None, None)
                    .await;
            assert!(
                discovery.stores.is_empty(),
                "{config}: {:?}",
                discovery.stores
            );
        }
        tokio::fs::remove_file(dir.path().join(".bundle").join("config"))
            .await
            .unwrap();

        // An env `BUNDLE_PATH`, even an empty one.
        let elsewhere = dir.path().join("elsewhere");
        for env in [elsewhere.as_os_str(), OsStr::new("")] {
            let discovery = RubyCrawler::discover_bundle_stores_with_env(
                dir.path(),
                Some(env),
                None,
                None,
                None,
            )
            .await;
            assert!(
                discovery.stores.is_empty(),
                "{env:?}: {:?}",
                discovery.stores
            );
        }

        // An env `path.system`.
        let discovery = RubyCrawler::discover_bundle_stores_with_path_system_env(
            dir.path(),
            None,
            Some(OsStr::new("true")),
            None,
        )
        .await;
        assert!(discovery.stores.is_empty(), "{:?}", discovery.stores);

        // A global path or `path.system`.
        let global = dir.path().join("global-config");
        for config in [
            "---\nBUNDLE_PATH: \"/opt/bundle\"\n",
            "---\nBUNDLE_PATH__SYSTEM: \"true\"\n",
        ] {
            tokio::fs::write(&global, config).await.unwrap();
            let discovery = RubyCrawler::discover_bundle_stores_with_env(
                dir.path(),
                None,
                None,
                None,
                Some(&global),
            )
            .await;
            assert!(
                discovery.stores.is_empty(),
                "{config}: {:?}",
                discovery.stores
            );
        }

        // Not a Ruby project.
        tokio::fs::remove_file(dir.path().join("Gemfile"))
            .await
            .unwrap();
        let discovery =
            RubyCrawler::discover_bundle_stores_with_env(dir.path(), None, None, None, None).await;
        assert!(discovery.stores.is_empty(), "{:?}", discovery.stores);
    }

    /// Bundler's boolean coercion (`Settings#to_bool`).
    #[test]
    fn bundler_truthy_matches_bundler_to_bool() {
        for value in ["true", "TRUE", "1", "yes", "y", "on", "anything"] {
            assert!(bundler_truthy(value), "{value}");
        }
        for value in ["false", "False", "f", "no", "N", "0", ""] {
            assert!(!bundler_truthy(value), "{value}");
        }
    }

    /// Pure parser contract for the `.bundle/config` scrape: bundler's
    /// own quoted form, unquoted and single-quoted variants, CRLF,
    /// empty-value-as-unset, and no match on `BUNDLE_PATH__SYSTEM:` or
    /// an absent key.
    #[test]
    fn parse_bundle_config_path_contract() {
        assert_eq!(
            parse_bundle_config_path("---\nBUNDLE_PATH: \"vendor/bundle\"\n"),
            Some("vendor/bundle".to_string())
        );
        assert_eq!(
            parse_bundle_config_path("---\nBUNDLE_PATH: vendor/bundle\n"),
            Some("vendor/bundle".to_string())
        );
        assert_eq!(
            parse_bundle_config_path("---\nBUNDLE_PATH: 'vendor/bundle'\n"),
            Some("vendor/bundle".to_string())
        );
        assert_eq!(
            parse_bundle_config_path("---\r\nBUNDLE_PATH: \"vendor/bundle\"\r\n"),
            Some("vendor/bundle".to_string())
        );
        assert_eq!(
            parse_bundle_config_path(
                "---\nBUNDLE_FROZEN: \"true\"\nBUNDLE_PATH: \"vendor/bundle\"\n"
            ),
            Some("vendor/bundle".to_string())
        );
        assert_eq!(parse_bundle_config_path("---\nBUNDLE_PATH: \"\"\n"), None);
        assert_eq!(
            parse_bundle_config_path("---\nBUNDLE_PATH__SYSTEM: \"true\"\n"),
            None
        );
        // `path.system` true means "ignore the recorded path, use the
        // system gem home" — the recorded path must parse as unset,
        // whichever order the keys appear in.
        assert_eq!(
            parse_bundle_config_path(
                "---\nBUNDLE_PATH: \"vendor/bundle\"\nBUNDLE_PATH__SYSTEM: \"true\"\n"
            ),
            None
        );
        assert_eq!(
            parse_bundle_config_path(
                "---\nBUNDLE_PATH__SYSTEM: \"true\"\nBUNDLE_PATH: \"vendor/bundle\"\n"
            ),
            None
        );
        // Bundler's own coercion: "1" is truthy too, "false" is not.
        assert_eq!(
            parse_bundle_config_path(
                "---\nBUNDLE_PATH: \"vendor/bundle\"\nBUNDLE_PATH__SYSTEM: \"1\"\n"
            ),
            None
        );
        assert_eq!(
            parse_bundle_config_path(
                "---\nBUNDLE_PATH: \"vendor/bundle\"\nBUNDLE_PATH__SYSTEM: \"false\"\n"
            ),
            Some("vendor/bundle".to_string())
        );
        assert_eq!(
            parse_bundle_config_path("---\nBUNDLE_FROZEN: \"true\"\n"),
            None
        );
        assert_eq!(parse_bundle_config_path(""), None);
    }

    #[tokio::test]
    async fn test_deduplication() {
        let dir = tempfile::tempdir().unwrap();

        // Create a single gem directory
        let rails_dir = dir.path().join("rails-7.1.0");
        tokio::fs::create_dir_all(rails_dir.join("lib"))
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };

        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].purl, "pkg:gem/rails@7.1.0");
    }

    #[tokio::test]
    async fn test_verify_gem_with_gemspec() {
        let dir = tempfile::tempdir().unwrap();
        let gem_dir = dir.path().join("rails-7.1.0");
        tokio::fs::create_dir_all(&gem_dir).await.unwrap();
        tokio::fs::write(gem_dir.join("rails.gemspec"), "# gemspec")
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        assert!(crawler.verify_gem_at_path(&gem_dir).await);
    }

    #[tokio::test]
    async fn test_verify_gem_empty_dir_fails() {
        let dir = tempfile::tempdir().unwrap();
        let gem_dir = dir.path().join("rails-7.1.0");
        tokio::fs::create_dir_all(&gem_dir).await.unwrap();

        let crawler = RubyCrawler::new();
        assert!(!crawler.verify_gem_at_path(&gem_dir).await);
    }

    /// `"-1.0.0"` — match_indices finds `i=0` (followed by `1`), the
    /// name slice is empty. The defensive empty-name guard at the
    /// bottom of parse_dir_name_version rejects rather than producing
    /// a `Gem("", "1.0.0")` ghost.
    #[test]
    fn test_parse_dir_name_version_empty_name_guard() {
        assert_eq!(RubyCrawler::parse_dir_name_version("-1.0.0"), None);
    }

    // ── platform-suffix resolution end-to-end ─────────────────────

    /// `find_by_purls` must resolve a base PURL to a platform gem dir
    /// that carries a `-<platform>` suffix on disk. Exercises the
    /// `locate_gem_dirs_sync` platform-dir scan, which the original
    /// suite only covered for the exact (plain-platform) case.
    #[tokio::test]
    async fn find_by_purls_resolves_platform_suffixed_dir() {
        let dir = tempfile::tempdir().unwrap();
        let plat_dir = dir.path().join("nokogiri-1.16.5-x86_64-linux");
        tokio::fs::create_dir_all(plat_dir.join("lib"))
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        let purls = vec!["pkg:gem/nokogiri@1.16.5".to_string()];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();

        assert_eq!(result.len(), 1);
        let pkg = result.get("pkg:gem/nokogiri@1.16.5").unwrap();
        assert_eq!(pkg.version, "1.16.5");
        assert_eq!(pkg.path, plat_dir);
    }

    /// A base PURL must NOT resolve to a platform dir whose version is
    /// merely a prefix of the requested one (`1.0` vs `1.0.0`).
    #[tokio::test]
    async fn find_by_purls_rejects_version_prefix_collision() {
        let dir = tempfile::tempdir().unwrap();
        let plat_dir = dir.path().join("foo-1.0.0-x86_64-linux");
        tokio::fs::create_dir_all(plat_dir.join("lib"))
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        // Request version "1.0" — must not match the installed "1.0.0".
        let purls = vec!["pkg:gem/foo@1.0".to_string()];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();
        assert!(
            result.is_empty(),
            "1.0 must not match foo-1.0.0-*; got {result:?}"
        );
    }

    /// `crawl_all` must strip the platform suffix when building the
    /// PURL while keeping `path` pointed at the real (platform) dir.
    #[tokio::test]
    async fn crawl_all_strips_platform_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let plat_dir = dir.path().join("nokogiri-1.16.5-arm64-darwin");
        tokio::fs::create_dir_all(plat_dir.join("lib"))
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };
        let packages = crawler.crawl_all(&options).await;
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].purl, "pkg:gem/nokogiri@1.16.5");
        assert_eq!(packages[0].version, "1.16.5");
        assert_eq!(packages[0].path, plat_dir);
    }

    /// A plain `<name>-<version>` dir comes before any platform sibling
    /// when both are present, so single-copy consumers keep the plain dir.
    #[tokio::test]
    async fn locate_gem_dirs_puts_exact_before_platform() {
        let dir = tempfile::tempdir().unwrap();
        let exact = dir.path().join("rails-7.1.0");
        let plat = dir.path().join("rails-7.1.0-x86_64-linux");
        tokio::fs::create_dir_all(exact.join("lib")).await.unwrap();
        tokio::fs::create_dir_all(plat.join("lib")).await.unwrap();

        let crawler = RubyCrawler::new();
        let purls = vec!["pkg:gem/rails@7.1.0".to_string()];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();
        assert_eq!(result.get("pkg:gem/rails@7.1.0").unwrap().path, exact);
    }

    /// #1092: a gem home holding the ruby-platform build AND platform
    /// builds of one version yields every copy, plain dir first, so apply
    /// patches (and vex checks) the platform copy RubyGems loads too.
    #[tokio::test]
    async fn find_all_by_purls_returns_every_platform_copy() {
        let dir = tempfile::tempdir().unwrap();
        let exact = dir.path().join("ffi-1.17.2");
        let gnu = dir.path().join("ffi-1.17.2-x86_64-linux-gnu");
        let arm = dir.path().join("ffi-1.17.2-aarch64-linux-gnu");
        for d in [&exact, &gnu, &arm] {
            tokio::fs::create_dir_all(d.join("lib")).await.unwrap();
        }
        // Not copies of ffi@1.17.2: a hollow platform dir, another
        // version, and the gem `ffi-1.17.2` at version 3.0.
        tokio::fs::create_dir_all(dir.path().join("ffi-1.17.2-java"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(dir.path().join("ffi-1.17.20-x86_64-linux/lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(dir.path().join("ffi-1.17.2-3.0/lib"))
            .await
            .unwrap();

        let purl = "pkg:gem/ffi@1.17.2".to_string();
        let crawler = RubyCrawler::new();
        let result = crawler
            .find_all_by_purls(dir.path(), std::slice::from_ref(&purl))
            .await
            .unwrap();
        let paths: Vec<&PathBuf> = result[&purl].iter().map(|p| &p.path).collect();
        assert_eq!(paths, vec![&exact, &arm, &gnu]);

        // The single-copy lookup keeps the plain dir.
        let one = crawler
            .find_by_purls(dir.path(), std::slice::from_ref(&purl))
            .await
            .unwrap();
        assert_eq!(one[&purl].path, exact);
    }

    /// A gem home under `root` with a `specifications/` dir; `dir` makes
    /// a gem dir in it and `spec` its gemspec.
    struct LeftoverHome {
        home: PathBuf,
    }
    impl LeftoverHome {
        fn new(home: PathBuf) -> Self {
            std::fs::create_dir_all(home.join("specifications/default")).unwrap();
            Self { home }
        }
        fn dir(&self, leaf: &str) -> PathBuf {
            let dir = self.home.join("gems").join(leaf);
            std::fs::create_dir_all(dir.join("lib")).unwrap();
            dir
        }
        fn spec(&self, leaf: &str) {
            let spec = self.home.join(format!("specifications/{leaf}.gemspec"));
            std::fs::write(spec, "").unwrap();
        }
    }

    /// #2087: among the copies of a gem version in one gem home, a dir
    /// with no `specifications` entry is a leftover nothing loads once
    /// another copy has its own. A default gem's entry is under
    /// `specifications/default/`.
    #[tokio::test]
    async fn retain_loaded_gem_builds_drops_a_dir_with_no_gemspec_beside_a_listed_build() {
        let tmp = tempfile::tempdir().unwrap();
        let home = LeftoverHome::new(tmp.path().join("vendor/bundle/ruby/3.3.0"));

        // The ruby build is installed; the platform dir lost its gemspec.
        let (plain, platform) = (
            home.dir("nokogiri-1.16.0"),
            home.dir("nokogiri-1.16.0-x86_64-linux"),
        );
        home.spec("nokogiri-1.16.0");
        assert_eq!(
            retain_loaded_gem_builds(vec![plain.clone(), platform.clone()]).await,
            vec![plain.clone()]
        );
        // Both builds installed (#1092): both are copies, in order.
        home.spec("nokogiri-1.16.0-x86_64-linux");
        assert_eq!(
            retain_loaded_gem_builds(vec![plain.clone(), platform.clone()]).await,
            vec![plain.clone(), platform.clone()]
        );
        // The reverse: only the platform build is installed.
        std::fs::remove_file(home.home.join("specifications/nokogiri-1.16.0.gemspec")).unwrap();
        assert_eq!(
            retain_loaded_gem_builds(vec![plain.clone(), platform.clone()]).await,
            vec![platform.clone()]
        );

        // A default gem is listed under `default/`.
        let (json, json_java) = (home.dir("json-2.7.2"), home.dir("json-2.7.2-java"));
        std::fs::write(
            home.home.join("specifications/default/json-2.7.2.gemspec"),
            "",
        )
        .unwrap();
        assert_eq!(
            retain_loaded_gem_builds(vec![json.clone(), json_java]).await,
            vec![json]
        );
    }

    /// Everything short of proof keeps a dir: a gem never loses its last
    /// copy in a home, another home's gemspec says nothing, and neither
    /// does a dir outside a `gems/` dir.
    #[tokio::test]
    async fn retain_loaded_gem_builds_keeps_what_no_gemspec_proves_a_leftover() {
        let tmp = tempfile::tempdir().unwrap();
        let home = LeftoverHome::new(tmp.path().join("a/ruby/3.3.0"));
        let other = LeftoverHome::new(tmp.path().join("b/ruby/3.3.0"));

        // No copy of the version is listed: a directory is not a gemspec,
        // and another version's or another gem's entry is not this one's.
        let (plain, java) = (home.dir("puma-6.4.2"), home.dir("puma-6.4.2-java"));
        home.spec("puma-6.4.20");
        home.spec("puma-plugin-6.4.2");
        std::fs::create_dir_all(home.home.join("specifications/puma-6.4.2-java.gemspec")).unwrap();
        assert_eq!(
            retain_loaded_gem_builds(vec![plain.clone(), java.clone()]).await,
            vec![plain.clone(), java.clone()]
        );
        // A lone copy is never dropped, listed or not.
        assert_eq!(
            retain_loaded_gem_builds(vec![plain.clone()]).await,
            vec![plain.clone()]
        );
        // The listed copy is in ANOTHER home.
        let elsewhere = other.dir("puma-6.4.2");
        other.spec("puma-6.4.2");
        assert_eq!(
            retain_loaded_gem_builds(vec![elsewhere.clone(), plain.clone(), java.clone()]).await,
            vec![elsewhere, plain, java]
        );
        // The listed build's own dir is not among the copies (it is
        // missing, or the crawler did not take it for a gem): the dir
        // beside it is all there is to judge.
        let lone = home.dir("ffi-1.17.2-x86_64-linux-gnu");
        home.spec("ffi-1.17.2");
        assert_eq!(
            retain_loaded_gem_builds(vec![lone.clone()]).await,
            vec![lone]
        );
        // Not in a `gems/` dir (a custom `--global-prefix`).
        let prefix = tmp.path().join("prefix");
        let (a, b) = (prefix.join("rack-3.1.0"), prefix.join("rack-3.1.0-java"));
        std::fs::create_dir_all(tmp.path().join("specifications")).unwrap();
        std::fs::write(tmp.path().join("specifications/rack-3.1.0.gemspec"), "").unwrap();
        assert_eq!(
            retain_loaded_gem_builds(vec![a.clone(), b.clone()]).await,
            vec![a, b]
        );
        assert_eq!(
            retain_loaded_gem_builds(Vec::new()).await,
            Vec::<PathBuf>::new()
        );
    }

    /// A gemspec that cannot be probed is not proof the build is gone: only
    /// "not found" is. Here the probe fails because `specifications/default`
    /// is a file, so a path under it is "not a directory".
    #[cfg(unix)]
    #[tokio::test]
    async fn retain_loaded_gem_builds_keeps_a_dir_whose_gemspec_cannot_be_probed() {
        let tmp = tempfile::tempdir().unwrap();
        let home = LeftoverHome::new(tmp.path().join("ruby/3.3.0"));
        let (plain, platform) = (
            home.dir("nokogiri-1.16.0"),
            home.dir("nokogiri-1.16.0-x86_64-linux"),
        );
        home.spec("nokogiri-1.16.0");
        std::fs::remove_dir(home.home.join("specifications/default")).unwrap();
        std::fs::write(home.home.join("specifications/default"), "").unwrap();
        assert_eq!(
            retain_loaded_gem_builds(vec![plain.clone(), platform.clone()]).await,
            vec![plain, platform]
        );
    }

    /// A `bundle install --standalone` tree loads the dirs its
    /// `bundler/setup.rb` names, gemspec or not: in the bundle path of a
    /// scoped home and of a flat one, with or without a require path
    /// after the dir.
    #[tokio::test]
    async fn retain_loaded_gem_builds_keeps_a_dir_a_standalone_setup_loads() {
        let entry = |leaf: &str, tail: &str| {
            format!(
                "$:.unshift File.expand_path(\"#{{__dir__}}/../#{{RUBY_ENGINE}}/\
                 #{{Gem.ruby_api_version}}/gems/{leaf}{tail}\")\n"
            )
        };
        for (home_rel, bundle_rel) in [("bundle/ruby/3.3.0", "bundle"), ("flat", "flat")] {
            let tmp = tempfile::tempdir().unwrap();
            let home = LeftoverHome::new(tmp.path().join(home_rel));
            let (plain, platform) = (
                home.dir("nokogiri-1.16.0"),
                home.dir("nokogiri-1.16.0-x86_64-linux"),
            );
            home.spec("nokogiri-1.16.0");
            let both = vec![plain.clone(), platform.clone()];
            let setup = tmp.path().join(bundle_rel).join("bundler/setup.rb");
            std::fs::create_dir_all(setup.parent().unwrap()).unwrap();

            // A setup file that loads the ruby build, and a longer-named
            // build that is not this dir.
            let other = entry("nokogiri-1.16.0", "/lib")
                + &entry("nokogiri-1.16.0-x86_64-linux-gnu", "/lib")
                + &entry("nokogiri-1.16.0-x86_64-linux.1", "");
            std::fs::write(&setup, &other).unwrap();
            assert_eq!(
                retain_loaded_gem_builds(both.clone()).await,
                vec![plain.clone()],
                "{home_rel}"
            );
            // One that still loads the platform build, from a require
            // path or from the gem's root.
            for tail in ["/lib", ""] {
                let text = other.clone() + &entry("nokogiri-1.16.0-x86_64-linux", tail);
                std::fs::write(&setup, text).unwrap();
                assert_eq!(
                    retain_loaded_gem_builds(both.clone()).await,
                    both,
                    "{home_rel} {tail:?}"
                );
            }
            // One that cannot be read (here: not UTF-8) might.
            std::fs::write(&setup, [0xff, 0xfe]).unwrap();
            assert_eq!(
                retain_loaded_gem_builds(both.clone()).await,
                both,
                "{home_rel}"
            );
        }
    }

    /// Only an unconditional, fully readable, single top-level declaration
    /// with the literal `true` says that Bundler installs the ruby gem.
    #[test]
    fn force_ruby_platform_counts_only_where_it_is_certain() {
        let yes = [
            "group :test do\n  gem \"nokogiri\", force_ruby_platform: true\nend\n",
            "group(:development) do\n  gem 'nokogiri', force_ruby_platform: true\nend\n",
            "group :test, :development do\n  gem 'nokogiri', force_ruby_platform: true\nend\n",
            "gem 'nokogiri', force_ruby_platform: true\ngem 'nokogiri', force_ruby_platform: true\n",
            "gem \"nokogiri\", force_ruby_platform: true\n",
            "source \"https://rubygems.org\"\ngem 'nokogiri', '1.18.10', :force_ruby_platform => true # why\n",
            "gem(\"nokogiri\", \"force_ruby_platform\": true)\n",
            "gem \"nokogiri\",\n    \"1.18.10\",\n    force_ruby_platform: true\n",
        ];
        for text in yes {
            let choices = forced_ruby_declarations(text);
            assert_eq!(choices.forces_ruby("nokogiri"), Some(true), "{text}");
            assert_eq!(choices.forces_ruby("rack"), Some(false), "{text}");
        }
        let no = [
            "gem \"nokogiri\"\n",
            "# force_ruby_platform\ngem \"nokogiri\"\n",
            "gem \"nokogiri\" # force_ruby_platform: true\n",
            "gem \"nokogiri\", require: \"force_ruby_platform: true\"\n",
            "gem \"nokogiri\", force_ruby_platform: false\n",
            "gem \"nokogiri\", force_ruby_platform: FORCE\n",
            "gem \"nokogiri\", force_ruby_platform: true if ENV[\"MUSL\"]\n",
            "if musl?\n  gem \"nokogiri\", force_ruby_platform: true\nend\n",
            "if use_test?\n  group :test do\n    gem 'nokogiri', force_ruby_platform: true\n  end\nend\n",
            "group :test do\n  platforms :ruby do\n    gem 'nokogiri', force_ruby_platform: true\n  end\nend\n",
            "group :test do\n  install_if -> { true } do\n    gem 'nokogiri', force_ruby_platform: true\n  end\nend\n",
            "group_by do\n  gem 'nokogiri', force_ruby_platform: true\nend\n",
            "gem \"nokogiri\", force_ruby_platform: true\ngem \"nokogiri\"\n",
            "gem \"nokogiri\", force_ruby_platform: true, **opts\n",
            "gem \"nokogiri\", force_ruby_platform: true, force_ruby_platform: false\n",
            "gem \"rack\", force_ruby_platform: true\ngem \"nokogiri\"\n",
            "x = 1; gem \"nokogiri\", force_ruby_platform: true\n",
        ];
        for text in no {
            assert_ne!(
                forced_ruby_declarations(text).forces_ruby("nokogiri"),
                Some(true),
                "{text}"
            );
        }
    }

    #[test]
    fn force_ruby_platform_is_per_gem_and_ignores_comments_and_false() {
        let text = r#"
            gem "rack" # force_ruby_platform: true
            gem "rake", force_ruby_platform: false
            gem "ffi", :force_ruby_platform => false
            gem "tzinfo", force_ruby_platform: nil
            gem "nokogiri", force_ruby_platform: true
            gem "sqlite3", :force_ruby_platform => true
        "#;
        let choices = forced_ruby_declarations(text);
        for name in ["nokogiri", "sqlite3"] {
            assert_eq!(choices.forces_ruby(name), Some(true), "{name}");
        }
        for name in ["rack", "rake", "ffi", "tzinfo"] {
            assert_eq!(choices.forces_ruby(name), Some(false), "{name}");
        }
    }

    #[test]
    fn incomplete_gem_calls_leave_only_the_named_platform_unknown() {
        for text in [
            "gem 'nokogiri', require: ENV['X'] ||\n  'nokogiri', force_ruby_platform: true",
            "gem 'nokogiri', require:\n  false, force_ruby_platform: true",
            "gem 'nokogiri', force_ruby_platform: false, require:\n  false",
        ] {
            let choices = forced_ruby_declarations(text);
            assert_eq!(choices.forces_ruby("nokogiri"), None, "{text}");
            assert_eq!(
                choices.uncertainty("nokogiri"),
                Some(BundlerPlatformUncertainty::Declaration)
            );
            assert_eq!(choices.forces_ruby("rack"), Some(false), "{text}");
        }
    }

    #[test]
    fn dynamic_gem_options_may_force_any_platform_without_naming_the_key() {
        for text in [
            "YAML.load_file('gems.yml').each { |name, opts| gem name, **opts }",
            "gem name, opts",
            "gem(name, *args)",
            "gem(*args)",
            "gem name, { **opts }",
            "gem name,\n  **opts",
            "gem \"#{name}\", OPTS",
            "gem deps.fetch(:name), options.fetch(:gem)",
            "opts[:force_ruby_platform] = false\ngem name, **opts",
        ] {
            let choices = forced_ruby_declarations(text);
            assert_eq!(choices.forces_ruby("rack"), None, "{text}");
            assert_eq!(
                choices.uncertainty("rack"),
                Some(BundlerPlatformUncertainty::DynamicName),
                "{text}"
            );
        }
    }

    #[tokio::test]
    async fn evaluating_ruby_source_leaves_the_platform_unknown() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("Gemfile.lock"), "PLATFORMS\n  ruby\n").unwrap();
        std::fs::write(root.join("Gemfile"), "eval_gemfile 'nested.rb'").unwrap();
        for call in [
            "instance_eval(File.read('native.rb'))",
            "eval File.read('native.rb')",
            "self.instance_eval(File.read('native.rb'))",
            "Kernel.eval(File.read('native.rb'), binding)",
        ] {
            std::fs::write(root.join("nested.rb"), call).unwrap();
            let choices = bundler_ruby_platforms(root).await.unwrap();
            assert_eq!(choices.forces_ruby("rack"), None, "{call}");
            assert_eq!(
                choices.uncertainty("rack"),
                Some(BundlerPlatformUncertainty::Include),
                "{call}"
            );
        }
        // A mention inside a literal, comment, symbol or another
        // identifier loads no code. A block is visible in the Gemfile.
        for text in [
            "# instance_eval(File.read('native.rb'))",
            "message = \"eval File.read('native.rb')\"",
            "gem 'rack', require: :eval",
            "eval = false",
            "pre_eval File.read('example.txt')",
            "instance_eval do\n  gem 'rack'\nend",
            "log = <<~NOTE\neval File.read('example.rb')\nNOTE",
        ] {
            std::fs::write(root.join("nested.rb"), text).unwrap();
            let choices = bundler_ruby_platforms(root).await.unwrap();
            assert_eq!(choices.forces_ruby("rack"), Some(false), "{text}");
        }
    }

    #[test]
    fn dynamic_gem_names_only_affect_unattributed_platform_settings() {
        let choices = forced_ruby_declarations(
            r#"
            gem name
            gem "ffi",
                force_ruby_platform: true
            gem "rake", force_ruby_platform: false
            gem "pg", force_ruby_platform: ENV["FORCE"] == "1"
            gem "rack", force_ruby_platform: true if enabled
            if enabled
              gem "branch", force_ruby_platform: true
            end
        "#,
        );
        assert_eq!(choices.forces_ruby("ffi"), Some(true));
        for name in ["pg", "rack", "branch"] {
            assert_eq!(choices.forces_ruby(name), None, "{name}");
        }
        for name in ["rake", "nokogiri"] {
            assert_eq!(choices.forces_ruby(name), Some(false), "{name}");
        }
        for text in [
            "gem name, force_ruby_platform: false",
            "gem name, '1.2.3'",
            "gem(name, require: false)",
            "gem name, require: '**opts'",
            "gem name, platforms: [:ruby]",
            "names.each { |name| gem name }",
            "gem name, VERSION, require: false",
            "gem name, :force_ruby_platform => nil",
            "gem name # force_ruby_platform: true",
            "gem name\ngem 'ffi', :force_ruby_platform => true",
        ] {
            assert_eq!(
                forced_ruby_declarations(text).forces_ruby("pg"),
                Some(false),
                "{text}"
            );
        }
    }

    #[test]
    fn opaque_gem_options_do_not_authorize_prebuild_refresh() {
        assert_eq!(
            forced_ruby_declarations("gem name, force_ruby_platform: true").forces_ruby("ffi"),
            None
        );
        for opts in ["**opts", "{ force_ruby_platform: true }", "OPTS"] {
            let choices = forced_ruby_declarations(&format!("gem 'ffi', {opts}"));
            assert_eq!(choices.forces_ruby("ffi"), None, "{opts}");
            assert_eq!(choices.forces_ruby("rack"), Some(false), "{opts}");
        }
    }

    #[tokio::test]
    async fn forced_platforms_follow_the_loaded_manifest_and_its_includes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("Gemfile"), "eval_gemfile 'native.rb'").unwrap();
        std::fs::write(
            root.join("native.rb"),
            "gem 'ffi', force_ruby_platform: true",
        )
        .unwrap();
        let known = bundler_ruby_platforms(root).await.unwrap();
        assert_eq!(known.forces_ruby("ffi"), Some(true));
        assert_eq!(known.forces_ruby("pg"), Some(false));

        std::fs::write(root.join("Gemfile"), "gem 'ffi'\neval_gemfile 'native.rb'").unwrap();
        let conflict = bundler_ruby_platforms(root).await.unwrap();
        assert_eq!(conflict.forces_ruby("ffi"), None);
        assert_eq!(conflict.forces_ruby("pg"), Some(false));

        // Either manifest could be active. A declaration in one cannot
        // establish what the other loads.
        std::fs::write(root.join("gems.rb"), "gem 'pg', force_ruby_platform: true").unwrap();
        let twin = bundler_ruby_platforms(root).await.unwrap();
        for name in ["ffi", "pg", "rack"] {
            assert_eq!(twin.forces_ruby(name), None, "{name}");
        }

        std::fs::remove_file(root.join("gems.rb")).unwrap();
        std::fs::create_dir(root.join(".bundle")).unwrap();
        std::fs::write(root.join(".bundle/config"), "BUNDLE_GEMFILE: custom.rb\n").unwrap();
        let custom = bundler_ruby_platforms(root).await.unwrap();
        assert_eq!(custom.forces_ruby("ffi"), None);
        assert_eq!(custom.forces_ruby("rack"), None);
    }

    #[tokio::test]
    async fn unreadable_or_computed_includes_leave_the_platform_unknown() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for call in [
            "eval_gemfile 'missing.rb'",
            "eval_gemfile '/outside.rb'",
            "eval_gemfile '../outside.rb'",
            "eval_gemfile File.expand_path('native.rb', __dir__)",
            "eval_gemfile \"#{directory}/native.rb\"",
        ] {
            std::fs::write(root.join("Gemfile"), format!("gem 'rack'\n{call}")).unwrap();
            let choices = bundler_ruby_platforms(root).await.unwrap();
            assert_eq!(choices.forces_ruby("rack"), None, "{call}");
        }

        // Every path exists but the final declaration exceeds the visit bound.
        std::fs::write(root.join("Gemfile"), "eval_gemfile '1.rb'").unwrap();
        for i in 1..=31 {
            std::fs::write(
                root.join(format!("{i}.rb")),
                format!("eval_gemfile '{}.rb'", i + 1),
            )
            .unwrap();
        }
        std::fs::write(root.join("32.rb"), "gem 'rack', force_ruby_platform: true").unwrap();
        assert_eq!(
            bundler_ruby_platforms(root)
                .await
                .unwrap()
                .forces_ruby("rack"),
            None
        );
    }

    #[test]
    fn computed_options_and_conflicting_calls_leave_the_platform_unknown() {
        for value in ["true", "enabled?"] {
            let choices = forced_ruby_declarations(&format!(
                "opts[:force_ruby_platform] = {value}\ngem name, **opts"
            ));
            assert_eq!(choices.forces_ruby("rack"), None, "{value}");
        }
        let choices =
            forced_ruby_declarations("gem 'rack', force_ruby_platform: true\ngem 'rack', **opts");
        assert_eq!(choices.forces_ruby("rack"), None);
    }

    /// #2892: a check drops a prebuild only where Bundler is certain to
    /// load the ruby gem. The lock must name the gem as its ruby gem
    /// alone, and the setting or the gem's own declaration must force
    /// the ruby platform.
    #[tokio::test]
    async fn the_ruby_gem_is_loaded_only_where_the_ruby_platform_is_forced() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let purls = [
            "pkg:gem/ffi@1.17.2".to_string(),
            "pkg:gem/nokogiri@1.18.10".to_string(),
            "pkg:gem/rack@3.2.9".to_string(),
            "pkg:npm/left-pad@1.3.0".to_string(),
        ];
        let lock = |platforms: &str| {
            format!(
                "GEM\n  remote: https://rubygems.org/\n  specs:\n    ffi (1.17.2)\n    \
                 nokogiri (1.18.10)\n    nokogiri (1.18.10-x86_64-linux)\n    rack (3.2.8)\n\n\
                 PLATFORMS\n{platforms}\n\nDEPENDENCIES\n  ffi\n"
            )
        };
        let write = |gemfile: &str, platforms: &str| {
            std::fs::write(root.join("Gemfile"), gemfile).unwrap();
            std::fs::write(root.join("Gemfile.lock"), lock(platforms)).unwrap();
        };
        let purls = &purls;
        let ask = |setting: Option<&'static str>| async move {
            let loads = gems_loaded_as_ruby_gem_with_env(
                root,
                purls,
                setting.map(OsStr::new),
                None,
                false,
                None,
            )
            .await;
            assert_eq!(loads.lock, Some("Gemfile.lock"));
            loads.ruby
        };
        // Only ffi is named as its ruby gem alone: nokogiri has a platform
        // build beside it, rack is locked at another version.
        let ffi = [true, false, false, false];
        let none = [false; 4];
        let plain = "gem 'ffi'\ngem 'nokogiri'\ngem 'rack'\n";

        // Nothing forced on a `ruby`-only lock: Bundler loads a prebuild.
        write(plain, "  ruby");
        assert_eq!(ask(None).await, none);
        // The setting, from the environment or the app config. An empty
        // or false value does not force.
        assert_eq!(ask(Some("true")).await, ffi);
        assert_eq!(ask(Some("false")).await, none);
        assert_eq!(ask(Some("")).await, none);
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        let config = root.join(".bundle/config");
        std::fs::write(&config, "---\nBUNDLE_FORCE_RUBY_PLATFORM: \"true\"\n").unwrap();
        assert_eq!(ask(None).await, ffi);
        // Bundler takes a line with no space after the colon, or one
        // before it, for no setting: the next tier decides.
        for ignored in [
            "BUNDLE_FORCE_RUBY_PLATFORM:true",
            "BUNDLE_FORCE_RUBY_PLATFORM:\"true\"",
            "BUNDLE_FORCE_RUBY_PLATFORM : true",
        ] {
            std::fs::write(&config, format!("---\n{ignored}\n")).unwrap();
            assert_eq!(ask(None).await, none, "{ignored}");
            assert_eq!(ask(Some("true")).await, ffi, "{ignored}");
        }
        // A reader that takes such a line would stop at it, so it must
        // not hide a tier below that turns the setting off, nor stand in
        // for one that turns it on.
        std::fs::write(&config, "---\nBUNDLE_FORCE_RUBY_PLATFORM:false\n").unwrap();
        assert_eq!(ask(Some("true")).await, none);
        std::fs::write(&config, "---\nBUNDLE_FORCE_RUBY_PLATFORM:true\n").unwrap();
        assert_eq!(ask(Some("false")).await, none);
        std::fs::remove_file(&config).unwrap();

        // One unconditional declaration of the gem itself.
        write(
            "gem 'ffi', force_ruby_platform: true\ngem 'nokogiri', force_ruby_platform: true\n",
            "  ruby",
        );
        assert_eq!(ask(None).await, ffi);
        for unclear in [
            "gem 'ffi', force_ruby_platform: ENV['MUSL'] == '1'\n",
            "gem 'ffi', force_ruby_platform: true if musl?\n",
            "gem 'ffi', force_ruby_platform: false\n",
            "gem 'rack', force_ruby_platform: true\ngem 'ffi'\n",
            "gem name, force_ruby_platform: true\ngem 'ffi'\n",
            // A declaration Bundler can leave out: the gem may still load
            // as a dependency, and then nothing forces it.
            "gem 'ffi', force_ruby_platform: true, platforms: :jruby\n",
            "gem 'ffi', force_ruby_platform: true, platform: [:jruby]\n",
            "gem 'ffi', force_ruby_platform: true, group: :test\n",
            "gem 'ffi', :groups => [:test], :force_ruby_platform => true\n",
            "gem 'ffi', force_ruby_platform: true, install_if: -> { musl? }\n",
            "group :test do\n  gem 'ffi', force_ruby_platform: true\nend\n",
            "platforms :jruby do\n  gem 'ffi', force_ruby_platform: true\nend\n",
            "gem 'ffi', force_ruby_platform: true\ngem 'ffi', force_ruby_platform: true, group: :test\n",
        ] {
            write(unclear, "  ruby");
            assert_eq!(ask(None).await, none, "{unclear}");
        }

        // A specific locked platform settles nothing by itself: an old
        // Bundler, or JRuby under `java`, still picks an installed build.
        // The setting and the gem's own declaration hold there too.
        for platforms in [
            "  x86_64-linux",
            "  ruby\n  arm64-darwin",
            "  java",
            "  universal-java-17\n  x86_64-linux",
        ] {
            write(plain, platforms);
            assert_eq!(ask(None).await, none, "{platforms}");
            assert_eq!(ask(Some("true")).await, ffi, "{platforms}");
            write("gem 'ffi', force_ruby_platform: true\n", platforms);
            assert_eq!(ask(None).await, ffi, "{platforms}");
        }

        // A lock Bundler would refuse does not say what it names: the
        // other side of a conflict may add a platform build.
        write(plain, "  ruby");
        let conflicted = lock("  ruby").replace(
            "    nokogiri (1.18.10)\n",
            "<<<<<<< ours\n    nokogiri (1.18.10)\n=======\n    ffi (1.17.2-x86_64-linux)\n>>>>>>> theirs\n",
        );
        std::fs::write(root.join("Gemfile.lock"), conflicted).unwrap();
        let loads = gems_loaded_as_ruby_gem_with_env(
            root,
            purls,
            Some(OsStr::new("true")),
            None,
            false,
            None,
        )
        .await;
        assert_eq!((loads.lock, loads.ruby), (None, none.to_vec()));

        // No lock Bundler loads: nothing says which build is the project's.
        std::fs::remove_file(root.join("Gemfile.lock")).unwrap();
        let loads = gems_loaded_as_ruby_gem_with_env(
            root,
            purls,
            Some(OsStr::new("true")),
            None,
            false,
            None,
        )
        .await;
        assert_eq!((loads.lock, loads.ruby), (None, none.to_vec()));
    }

    #[tokio::test]
    async fn a_specific_locked_platform_rules_out_implicit_prebuilds() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("Gemfile"), "gem 'rack'").unwrap();
        for platforms in ["  x86_64-linux", "  ruby\n  x86_64-linux"] {
            std::fs::write(
                root.join("Gemfile.lock"),
                format!("PLATFORMS\n{platforms}\n"),
            )
            .unwrap();
            assert!(bundler_ruby_platforms(root).await.is_none(), "{platforms}");
        }
        std::fs::write(root.join("Gemfile.lock"), "PLATFORMS\n  ruby\n").unwrap();
        assert_eq!(
            bundler_ruby_platforms(root)
                .await
                .unwrap()
                .forces_ruby("rack"),
            Some(false)
        );
    }

    #[tokio::test]
    async fn force_ruby_platform_is_read_by_tier() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("proj");
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        let global = tmp.path().join("global-config");
        let forced = |env: Option<&'static str>, global: Option<PathBuf>| {
            let root = root.clone();
            async move {
                bundler_forces_ruby_platform_with_env(
                    &root,
                    env.map(OsStr::new),
                    None,
                    false,
                    global.as_deref(),
                )
                .await
            }
        };
        assert!(!forced(None, None).await);
        assert!(forced(Some("true"), None).await);
        assert!(!forced(Some("false"), None).await);
        assert!(!forced(Some(""), None).await);

        std::fs::write(&global, "---\nBUNDLE_FORCE_RUBY_PLATFORM: \"true\"\n").unwrap();
        assert!(forced(None, Some(global.clone())).await);
        assert!(!forced(Some("false"), Some(global.clone())).await);

        assert!(!forced(Some(""), Some(global.clone())).await);
        let app = root.join(".bundle").join("config");
        std::fs::write(&app, "---\nBUNDLE_FORCE_RUBY_PLATFORM: \"\"\n").unwrap();
        assert!(!forced(Some("true"), Some(global.clone())).await);
        std::fs::write(&app, "---\nBUNDLE_FORCE_RUBY_PLATFORM: \"false\"\n").unwrap();
        assert!(!forced(Some("true"), Some(global.clone())).await);
        std::fs::write(&app, "---\nBUNDLE_FORCE_RUBY_PLATFORM: \"true\"\n").unwrap();
        assert!(forced(Some("false"), None).await);
    }

    /// `force_ruby_platform`, by tier and by declaration: the app config
    /// decides before the environment, the environment before the global
    /// config, a falsy value at a higher tier shadows a truthy one below.
    /// A manifest counts for the gem it declares with the option, never
    /// for a mention of the word, and only when every manifest says so.
    #[tokio::test]
    async fn force_ruby_platform_is_read_by_tier_and_by_declaration() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("proj");
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        let global = tmp.path().join("global-config");
        let names = ["nokogiri".to_string(), "rack".to_string()];
        let forced = |env: Option<&'static str>, global: Option<PathBuf>| {
            let (root, names) = (root.clone(), names.clone());
            async move {
                gems_forced_to_ruby_platform_with_env(
                    &root,
                    &names,
                    env.map(OsStr::new),
                    None,
                    false,
                    global.as_deref(),
                )
                .await
            }
        };
        let (all, none) = (vec![true, true], vec![false, false]);
        assert_eq!(forced(None, None).await, none);
        assert_eq!(forced(Some("true"), None).await, all);
        assert_eq!(forced(Some("false"), None).await, none);
        assert_eq!(forced(Some(""), None).await, none);

        std::fs::write(&global, "---\nBUNDLE_FORCE_RUBY_PLATFORM: \"true\"\n").unwrap();
        assert_eq!(forced(None, Some(global.clone())).await, all);
        assert_eq!(forced(Some("false"), Some(global.clone())).await, none);

        let app = root.join(".bundle").join("config");
        std::fs::write(&app, "---\nBUNDLE_FORCE_RUBY_PLATFORM: \"false\"\n").unwrap();
        assert_eq!(forced(Some("true"), Some(global.clone())).await, none);
        std::fs::write(&app, "---\nBUNDLE_FORCE_RUBY_PLATFORM: \"true\"\n").unwrap();
        assert_eq!(forced(Some("false"), None).await, all);
        std::fs::remove_file(&app).unwrap();

        // The gem's own declaration, for that gem alone.
        let gemfile = root.join("Gemfile");
        let declared = "gem \"nokogiri\", force_ruby_platform: true\ngem \"rack\"\n";
        std::fs::write(&gemfile, declared).unwrap();
        assert_eq!(forced(None, None).await, [true, false]);
        // The compatibility API makes no positive claim if any name is
        // computed, even when a bare dynamic call supplies no options.
        std::fs::write(&gemfile, format!("gem name\n{declared}")).unwrap();
        assert_eq!(forced(None, None).await, none);
        // A mention of the word is no setting.
        std::fs::write(&gemfile, "# force_ruby_platform\ngem \"nokogiri\"\n").unwrap();
        assert_eq!(forced(None, None).await, none);
        // Both manifests must say it, and an unreadable one says nothing.
        std::fs::write(&gemfile, declared).unwrap();
        std::fs::write(root.join("gems.rb"), "gem \"nokogiri\"\n").unwrap();
        assert_eq!(forced(None, None).await, none);
        std::fs::write(root.join("gems.rb"), declared).unwrap();
        assert_eq!(forced(None, None).await, [true, false]);
        std::fs::write(root.join("gems.rb"), [0xff, 0xfe]).unwrap();
        assert_eq!(forced(None, None).await, none);
    }

    /// #2619: the platform builds of a gem version a gem home holds. Never
    /// the ruby-platform gem, another version, another gem whose name
    /// starts the same way, or a dir that is no installed gem.
    #[tokio::test]
    async fn platform_builds_are_listed_by_gem_version() {
        let tmp = tempfile::tempdir().unwrap();
        let gems = tmp.path().join("gems");
        for (dir, installed) in [
            ("foo-1.0", true),
            ("foo-1.0-x86_64-linux-gnu", true),
            ("foo-1.0-arm64-darwin", true),
            ("foo-1.0-java", false),
            ("foo-1.0-2.0", true),
            ("foo-1.1-x86_64-linux-gnu", true),
            ("foobar-1.0-x86_64-linux-gnu", true),
        ] {
            let dir = gems.join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            if installed {
                std::fs::create_dir(dir.join("lib")).unwrap();
            }
        }
        let purls = [
            "pkg:gem/foo@1.0".to_string(),
            "pkg:gem/foo@1.0?platform=ruby".to_string(),
            "pkg:gem/bar@1.0".to_string(),
            "pkg:npm/foo@1.0".to_string(),
        ];
        let leaves = |found: &[Vec<crate::formats::gem::GemBuild>]| -> Vec<Vec<String>> {
            found
                .iter()
                .map(|builds| builds.iter().map(|b| b.leaf.clone()).collect())
                .collect()
        };
        let found = RubyCrawler::new().find_platform_builds(&gems, &purls).await;
        let both = vec![
            "foo-1.0-arm64-darwin".to_string(),
            "foo-1.0-x86_64-linux-gnu".to_string(),
        ];
        assert_eq!(
            leaves(&found),
            [both.clone(), both.clone(), Vec::new(), Vec::new()]
        );
        assert_eq!(found[0][0].platform.as_deref(), Some("arm64-darwin"));
    }

    /// A dir that merely starts with `<name>-<version>-` is not a platform
    /// copy when it parses as another gem (`foo-1.0` at `2.0`).
    #[test]
    fn is_platform_dir_of_rejects_another_gem_sharing_the_prefix() {
        assert!(is_platform_dir_of("foo-1.0-x86_64-linux", "foo", "1.0"));
        assert!(is_platform_dir_of("foo-1.0-x86_64-darwin-21", "foo", "1.0"));
        assert!(is_platform_dir_of("foo-1.0-java", "foo", "1.0"));
        assert!(is_platform_dir_of(
            "json-1.8.6-universal-java-1.8",
            "json",
            "1.8.6"
        ));
        assert!(!is_platform_dir_of("foo-1.0-2.0", "foo", "1.0"));
        assert!(!is_platform_dir_of("foo-1.0", "foo", "1.0"));
        assert!(!is_platform_dir_of("foo-1.0-", "foo", "1.0"));
        assert!(!is_platform_dir_of("foo-1.0.1-x86_64-linux", "foo", "1.0"));
        assert!(!is_platform_dir_of("foobar-1.0-x86_64-linux", "foo", "1.0"));
    }

    // ── gem env memo ──────────────────────────────────────────────

    /// Every caller gets the first answer, however many ask at once, and
    /// the subprocess pair runs exactly once.
    #[tokio::test]
    async fn gem_env_homes_are_asked_once_per_cell() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let cell = Arc::new(tokio::sync::OnceCell::new());
        let asks = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let (cell, asks) = (Arc::clone(&cell), Arc::clone(&asks));
            tasks.push(tokio::spawn(async move {
                memoize_gem_env_homes(&cell, || async {
                    let n = asks.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                    (
                        (Some(format!("/gems/home-{n}")), Some("/gems/path".into())),
                        true,
                    )
                })
                .await
            }));
        }
        let first = (
            Some("/gems/home-0".to_string()),
            Some("/gems/path".to_string()),
        );
        for task in tasks {
            assert_eq!(task.await.expect("memo task"), first);
        }
        assert_eq!(asks.load(Ordering::SeqCst), 1);
        let later =
            memoize_gem_env_homes(&cell, || async { ((None, Some("x".into())), true) }).await;
        assert_eq!(later, first);
    }

    /// A failed or partial ask is not kept: the asker gets its own answer
    /// and the next caller asks again, as every caller did before the memo.
    /// So is an answer the environment changed under.
    #[tokio::test]
    async fn gem_env_homes_failures_are_asked_again() {
        let cell = tokio::sync::OnceCell::new();
        let good = (
            Some("/gems/home".to_string()),
            Some("/gems/path".to_string()),
        );
        for unkept in [
            ((None, None), true),
            ((Some("/gems/home".to_string()), None), true),
            ((None, Some("/gems/path".to_string())), true),
            (good.clone(), false),
        ] {
            let want = unkept.0.clone();
            assert_eq!(
                memoize_gem_env_homes(&cell, || async { unkept }).await,
                want
            );
            assert!(cell.get().is_none(), "{want:?} must not be kept");
        }
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let ask = || async {
            asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (good.clone(), true)
        };
        assert_eq!(memoize_gem_env_homes(&cell, ask).await, good);
        assert_eq!(
            memoize_gem_env_homes(&cell, || async { ((None, None), true) }).await,
            good
        );
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// One cell per inherited environment: the same key shares a cell, a
    /// swapped `PATH` gets its own.
    #[test]
    fn gem_env_cells_are_keyed_on_the_inherited_environment() {
        let memo = GemEnvMemo::default();
        let key = |path: &str| -> EnvKey {
            (
                vec![("PATH".into(), path.into())],
                Some(PathBuf::from("/work")),
            )
        };
        let a = gem_env_cell(&memo, key("/usr/bin"));
        let again = gem_env_cell(&memo, key("/usr/bin"));
        let swapped = gem_env_cell(&memo, key("/tmp/fake-bin"));
        assert!(std::sync::Arc::ptr_eq(&a, &again));
        assert!(!std::sync::Arc::ptr_eq(&a, &swapped));
    }

    // ── gem env gempath splitting (OS path separator) ─────────────

    /// `gem env gempath` lists several gem homes joined by the OS path
    /// separator. The splitter must use the platform separator, not a
    /// hardcoded `:` — otherwise Windows drive-letter paths (`C:\…;D:\…`)
    /// are shredded. Building the input with `std::env::join_paths` makes
    /// this assertion exercise the real platform separator: a regression
    /// to `split(':')` fails on Windows (join uses `;`) while staying
    /// correct on Unix.
    #[test]
    fn gem_homes_split_honors_os_separator() {
        let home_a = PathBuf::from(if cfg!(windows) {
            r"C:\rubies\3.2.0"
        } else {
            "/opt/rubies/3.2.0"
        });
        let home_b = PathBuf::from(if cfg!(windows) {
            r"D:\gems\global"
        } else {
            "/home/dev/.gem/ruby/3.2.0"
        });
        let joined = std::env::join_paths([&home_a, &home_b]).unwrap();
        let joined = joined.to_str().unwrap();

        let dirs = gem_homes_to_gems_dirs(joined);
        assert_eq!(
            dirs,
            vec![home_a.join("gems"), home_b.join("gems")],
            "gempath {joined:?} must split on the OS separator into per-home gems/ dirs"
        );
    }

    /// Empty segments (leading/trailing/double separators) are dropped so
    /// we never probe a bare `gems/` relative to the cwd.
    #[test]
    fn gem_homes_split_drops_empty_segments() {
        let sep = if cfg!(windows) { ';' } else { ':' };
        let only = if cfg!(windows) {
            r"C:\rubies\3.2.0"
        } else {
            "/opt/rubies/3.2.0"
        };
        let input = format!("{sep}{only}{sep}{sep}");
        let dirs = gem_homes_to_gems_dirs(&input);
        assert_eq!(dirs, vec![PathBuf::from(only).join("gems")]);
        assert!(gem_homes_to_gems_dirs("").is_empty());
    }

    // ── crawl/parse robustness regressions ────────────────────────

    /// A base PURL must not resolve to a *plain* dir whose version merely
    /// shares the requested version as a dotted prefix (`1.0` vs `1.0.0`).
    /// Complements the platform-suffixed collision test.
    #[tokio::test]
    async fn find_by_purls_rejects_plain_version_prefix_collision() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::create_dir_all(dir.path().join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        let crawler = RubyCrawler::new();
        let result = crawler
            .find_by_purls(dir.path(), &["pkg:gem/foo@1.0".to_string()])
            .await
            .unwrap();
        assert!(
            result.is_empty(),
            "1.0 wrongly matched plain foo-1.0.0: {result:?}"
        );
    }

    /// `crawl_all` must skip dirs that parse as `<name>-<version>` but are
    /// not gems (no `lib/`, no `.gemspec`) and must ignore `.gem` cache
    /// files that string-match the `<name>-<version>` pattern.
    #[tokio::test]
    async fn crawl_all_skips_non_gem_dirs_and_cache_files() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::create_dir_all(dir.path().join("rails-7.1.0").join("lib"))
            .await
            .unwrap();
        // Parses as a gem name but has no lib/ or gemspec — not a gem.
        tokio::fs::create_dir_all(dir.path().join("junk-1.0.0"))
            .await
            .unwrap();
        // A cached `.gem` archive (a file, not a dir) that matches the pattern.
        tokio::fs::write(dir.path().join("rails-7.1.0.gem"), b"x")
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };
        let packages = crawler.crawl_all(&options).await;
        let purls: HashSet<_> = packages.iter().map(|p| p.purl.as_str()).collect();
        assert_eq!(purls, HashSet::from(["pkg:gem/rails@7.1.0"]));
    }

    /// A requested version that is *longer* than what is installed must
    /// not resolve. The prefix scan keys on `<name>-<version>-`, so a
    /// requested `1.0.0` must reject both a plain `foo-1.0/` and a
    /// platform `foo-1.0-x86_64-linux/` (installed version `1.0`). Guards
    /// against a future change that compares versions bidirectionally.
    #[tokio::test]
    async fn find_by_purls_rejects_longer_requested_version() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::create_dir_all(dir.path().join("foo-1.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(dir.path().join("foo-1.0-x86_64-linux").join("lib"))
            .await
            .unwrap();
        let crawler = RubyCrawler::new();
        let result = crawler
            .find_by_purls(dir.path(), &["pkg:gem/foo@1.0.0".to_string()])
            .await
            .unwrap();
        assert!(
            result.is_empty(),
            "1.0.0 must not match installed 1.0 dirs: {result:?}"
        );
    }

    /// The exact-match arm of `locate_gem_dirs_sync` must *verify gem content*,
    /// not merely accept that `<name>-<version>/` exists on disk. When the
    /// exact dir is present but empty (no `lib/`, no `.gemspec` — a
    /// malformed/partial install), resolution must fall through to a valid
    /// platform sibling rather than returning the hollow exact dir.
    #[tokio::test]
    async fn locate_gem_dir_skips_invalid_exact_for_valid_platform() {
        let dir = tempfile::tempdir().unwrap();
        // Exact dir exists but is hollow — not a real gem.
        tokio::fs::create_dir_all(dir.path().join("nokogiri-1.16.5"))
            .await
            .unwrap();
        // Valid platform sibling.
        let plat = dir.path().join("nokogiri-1.16.5-x86_64-linux");
        tokio::fs::create_dir_all(plat.join("lib")).await.unwrap();

        let crawler = RubyCrawler::new();
        let result = crawler
            .find_by_purls(dir.path(), &["pkg:gem/nokogiri@1.16.5".to_string()])
            .await
            .unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result.get("pkg:gem/nokogiri@1.16.5").unwrap().path, plat);
    }

    /// `parse_gem_env_output` is the pure parser for `gem env <key>`
    /// stdout: empty/whitespace-only input yields `None` (gem absent or no
    /// path), and surrounding whitespace/newlines are trimmed off a real
    /// path so it joins cleanly with `gems/`.
    #[test]
    fn parse_gem_env_output_contract() {
        assert_eq!(parse_gem_env_output(""), None);
        assert_eq!(parse_gem_env_output("   \n\t "), None);
        assert_eq!(
            parse_gem_env_output("  /usr/lib/ruby/gems/3.2.0\n"),
            Some("/usr/lib/ruby/gems/3.2.0".to_string())
        );
    }

    /// Local mode must not walk the global gem store for a non-Ruby
    /// project: with no `vendor/bundle/ruby/` and neither `Gemfile` nor
    /// `Gemfile.lock` present, `get_gem_paths` returns empty (it never even
    /// shells out to `gem env`). This pins the project-detection gate that
    /// keeps a JS/Python checkout from being scanned as Ruby.
    #[tokio::test]
    async fn get_gem_paths_empty_for_non_ruby_project() {
        let dir = tempfile::tempdir().unwrap();
        // A decoy non-Ruby file; no Gemfile, no vendor/bundle/ruby.
        tokio::fs::write(dir.path().join("package.json"), b"{}")
            .await
            .unwrap();
        let crawler = RubyCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: None,
        };
        let paths = crawler.get_gem_paths(&options).await.unwrap();
        assert!(
            paths.is_empty(),
            "non-Ruby project must yield no gem paths: {paths:?}"
        );
    }

    // ── PURL coordinate traversal (untrusted manifest input) ──────

    /// A tampered manifest PURL whose name carries `..` must not resolve
    /// to a directory outside the gem root. `locate_gem_dirs_sync` joins
    /// `<name>-<version>` straight onto `gem_path`, and
    /// `verify_gem_at_path` only checks for `lib/`/`.gemspec` (in the dir,
    /// or the home's `specifications/`), so without a coordinate gate
    /// `pkg:gem/../outside@1.0.0` escapes the gem store and the patch
    /// applies in place out of tree.
    #[tokio::test]
    async fn find_by_purls_rejects_traversal_coordinates() {
        let dir = tempfile::tempdir().unwrap();
        let gems = dir.path().join("gems");
        tokio::fs::create_dir_all(&gems).await.unwrap();
        // A verifying "gem" OUTSIDE the gem root that `..` escapes to.
        tokio::fs::create_dir_all(dir.path().join("outside-1.0.0").join("lib"))
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        let purls = vec!["pkg:gem/../outside@1.0.0".to_string()];
        let result = crawler.find_by_purls(&gems, &purls).await.unwrap();
        assert!(
            result.is_empty(),
            "`..` name must not escape the gem root: {result:?}"
        );
    }

    /// An absolute path smuggled in as the gem name replaces the gem root
    /// wholesale in `Path::join` — must be rejected fail-closed.
    #[tokio::test]
    async fn find_by_purls_rejects_absolute_coordinates() {
        let dir = tempfile::tempdir().unwrap();
        let gems = dir.path().join("gems");
        tokio::fs::create_dir_all(&gems).await.unwrap();
        let outside = dir.path().join("abs");
        tokio::fs::create_dir_all(outside.join("evil-1.0.0").join("lib"))
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        let purl = format!("pkg:gem/{}@1.0.0", outside.join("evil").display());
        let result = crawler.find_by_purls(&gems, &[purl]).await.unwrap();
        assert!(
            result.is_empty(),
            "absolute name must not replace the gem root: {result:?}"
        );
    }

    /// A separator smuggled into the *version* half of the coordinate is
    /// just as dangerous as one in the name — both halves are formatted
    /// into the joined `<name>-<version>` segment.
    #[tokio::test]
    async fn find_by_purls_rejects_separator_in_version() {
        let dir = tempfile::tempdir().unwrap();
        let gems = dir.path().join("gems");
        tokio::fs::create_dir_all(&gems).await.unwrap();
        // `foo-1.0/../../outside-1.0.0` needs `foo-1.0` to traverse through.
        tokio::fs::create_dir_all(gems.join("foo-1.0"))
            .await
            .unwrap();
        tokio::fs::create_dir_all(dir.path().join("outside-1.0.0").join("lib"))
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        let purls = vec!["pkg:gem/foo@1.0/../../outside-1.0.0".to_string()];
        let result = crawler.find_by_purls(&gems, &purls).await.unwrap();
        assert!(
            result.is_empty(),
            "version with separators must not escape the gem root: {result:?}"
        );
    }

    /// Names with embedded `-<digit>` runs (`http-2`, `http-2-next`) must
    /// keep the digits in the name: the boundary is the LAST dash-digit
    /// whose version token is dotted, not the first dash-digit. Without
    /// that preference `http-2-1.0.1` parsed as `("http", "2")` — a ghost
    /// PURL — and the real gem was never discovered.
    #[test]
    fn parse_dir_name_version_prefers_last_dotted_boundary() {
        assert_eq!(
            RubyCrawler::parse_dir_name_version("http-2-1.0.1"),
            Some(("http-2".to_string(), "1.0.1".to_string()))
        );
        assert_eq!(
            RubyCrawler::parse_dir_name_version("http-2-next-1.0.3"),
            Some(("http-2-next".to_string(), "1.0.3".to_string()))
        );
        // A platform suffix after the real version still drops.
        assert_eq!(
            RubyCrawler::parse_dir_name_version("http-2-1.0.1-java"),
            Some(("http-2".to_string(), "1.0.1".to_string()))
        );
    }

    /// The dotted-boundary preference must not regress the plain shapes:
    /// dotted versions, prereleases, platform dirs, and — via the
    /// first-boundary fallback — bare single-segment versions (legal per
    /// RubyGems, just vanishingly rare).
    #[test]
    fn parse_dir_name_version_boundary_shapes() {
        assert_eq!(
            RubyCrawler::parse_dir_name_version("rack-3.1.0"),
            Some(("rack".to_string(), "3.1.0".to_string()))
        );
        assert_eq!(
            RubyCrawler::parse_dir_name_version("aws-sdk-s3-1.140.0"),
            Some(("aws-sdk-s3".to_string(), "1.140.0".to_string()))
        );
        assert_eq!(
            RubyCrawler::parse_dir_name_version("gem2-1.0"),
            Some(("gem2".to_string(), "1.0".to_string()))
        );
        // No dotted candidate → first dash-digit boundary fallback.
        assert_eq!(
            RubyCrawler::parse_dir_name_version("g-1"),
            Some(("g".to_string(), "1".to_string()))
        );
        // Prerelease dashes render as dots, so the token stays dotted.
        assert_eq!(
            RubyCrawler::parse_dir_name_version("rails-7.1.0.beta1"),
            Some(("rails".to_string(), "7.1.0.beta1".to_string()))
        );
        assert_eq!(
            RubyCrawler::parse_dir_name_version("nokogiri-1.16.0-arm64-darwin"),
            Some(("nokogiri".to_string(), "1.16.0".to_string()))
        );
    }

    /// Gem names with embedded underscores/digits and multi-dash names
    /// must keep their full name; the version starts at the dash-then-digit
    /// boundary that opens the dotted version token.
    #[test]
    fn parse_dir_name_version_name_shapes() {
        assert_eq!(
            RubyCrawler::parse_dir_name_version("ruby2_keywords-0.0.5"),
            Some(("ruby2_keywords".to_string(), "0.0.5".to_string()))
        );
        assert_eq!(
            RubyCrawler::parse_dir_name_version("aws-sdk-s3-1.143.0"),
            Some(("aws-sdk-s3".to_string(), "1.143.0".to_string()))
        );
        assert_eq!(
            RubyCrawler::parse_dir_name_version("concurrent-ruby-1.2.3"),
            Some(("concurrent-ruby".to_string(), "1.2.3".to_string()))
        );
    }

    // ── audited coverage gaps (2026-09) ────────────────────────────

    /// A stray FILE inside an engine dir (`vendor/bundle/ruby/README.txt`,
    /// a `.DS_Store`, …) must be skipped by the scoped
    /// `<root>/<engine>/<version>/gems` walk — only real `<version>/gems`
    /// dirs count. (A file directly under the root exercises the outer
    /// non-dir guard; this one sits one level down, inside the engine dir.)
    #[tokio::test]
    async fn scoped_engine_walk_skips_stray_files() {
        let dir = tempfile::tempdir().unwrap();
        let ruby_dir = dir.path().join("vendor").join("bundle").join("ruby");
        let gems = ruby_dir.join("3.2.0").join("gems");
        tokio::fs::create_dir_all(gems.join("foo-1.0.0").join("lib"))
            .await
            .unwrap();
        tokio::fs::write(ruby_dir.join("README.txt"), b"stray")
            .await
            .unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), None, None).await;
        assert_eq!(paths, vec![gems]);
    }

    /// `scan_gem_dir` (via `crawl_all`) must skip hidden dot-directories —
    /// even one that parses AND verifies as a gem (`.hidden-2.0.0/lib/`
    /// would surface a ghost `pkg:gem/.hidden@2.0.0` without the guard) —
    /// and dirs with no dash-digit name/version boundary at all.
    #[tokio::test]
    async fn crawl_all_skips_hidden_and_unparseable_dirs() {
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::create_dir_all(dir.path().join("rails-7.1.0").join("lib"))
            .await
            .unwrap();
        // Parses as (".hidden", "2.0.0") and verifies (has lib/) — only
        // the hidden-directory guard can exclude it.
        tokio::fs::create_dir_all(dir.path().join(".hidden-2.0.0").join("lib"))
            .await
            .unwrap();
        // No dash-digit boundary → parse_dir_name_version None → skipped.
        tokio::fs::create_dir_all(dir.path().join("noversiondir").join("lib"))
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        let options = CrawlerOptions {
            cwd: dir.path().to_path_buf(),
            global: false,
            global_prefix: Some(dir.path().to_path_buf()),
        };
        let packages = crawler.crawl_all(&options).await;
        let purls: HashSet<_> = packages.iter().map(|p| p.purl.as_str()).collect();
        assert_eq!(purls, HashSet::from(["pkg:gem/rails@7.1.0"]));
    }

    /// A lib-less dir whose entries are NOT `.gemspec` files (a partially
    /// deleted gem: README-style files, a stale `.gemspec.bak`) must fail
    /// verification — the `.bak` name also pins the `ends_with(".gemspec")`
    /// check against a contains-style regression.
    #[tokio::test]
    async fn verify_gem_lib_less_dir_with_non_gemspec_files_fails() {
        let dir = tempfile::tempdir().unwrap();
        let gem_dir = dir.path().join("rails-7.1.0");
        tokio::fs::create_dir_all(&gem_dir).await.unwrap();
        tokio::fs::write(gem_dir.join("README.md"), b"# docs")
            .await
            .unwrap();
        tokio::fs::write(gem_dir.join("rails.gemspec.bak"), b"# stale")
            .await
            .unwrap();

        let crawler = RubyCrawler::new();
        assert!(!crawler.verify_gem_at_path(&gem_dir).await);
    }

    /// A gem that ships neither `lib/` nor a `.gemspec` (`cassandra-web`:
    /// `app.rb`, `app/`, `bin/` at its root) is installed when its gem home
    /// has `specifications/<leaf>.gemspec`, for the PURL lookup and the
    /// scan alike; without that spec, or with only a
    /// `specifications/default/` one, the dir is still no gem.
    #[tokio::test]
    async fn verify_gem_lib_less_dir_listed_by_its_home_spec() {
        let home = tempfile::tempdir().unwrap();
        let gems = home.path().join("gems");
        let gem_dir = gems.join("cassandra-web-0.5.0");
        tokio::fs::create_dir_all(gem_dir.join("app"))
            .await
            .unwrap();
        tokio::fs::write(gem_dir.join("app.rb"), b"# app")
            .await
            .unwrap();
        let specs = home.path().join("specifications");
        tokio::fs::create_dir_all(&specs).await.unwrap();

        let crawler = RubyCrawler::new();
        let purls = vec!["pkg:gem/cassandra-web@0.5.0".to_string()];
        let options = CrawlerOptions {
            cwd: home.path().to_path_buf(),
            global: false,
            global_prefix: Some(gems.clone()),
        };
        assert!(!crawler.verify_gem_at_path(&gem_dir).await);
        assert!(crawler
            .find_by_purls(&gems, &purls)
            .await
            .unwrap()
            .is_empty());
        assert!(crawler.crawl_all(&options).await.is_empty());

        // A default gem's spec does not make its executables-only dir a copy.
        tokio::fs::create_dir_all(specs.join("default"))
            .await
            .unwrap();
        tokio::fs::write(
            specs.join("default").join("cassandra-web-0.5.0.gemspec"),
            b"# default spec",
        )
        .await
        .unwrap();
        assert!(!crawler.verify_gem_at_path(&gem_dir).await);
        assert!(crawler
            .find_by_purls(&gems, &purls)
            .await
            .unwrap()
            .is_empty());
        assert!(crawler.crawl_all(&options).await.is_empty());

        tokio::fs::write(specs.join("cassandra-web-0.5.0.gemspec"), b"# spec")
            .await
            .unwrap();
        assert!(crawler.verify_gem_at_path(&gem_dir).await);
        let found = crawler.find_by_purls(&gems, &purls).await.unwrap();
        assert_eq!(found["pkg:gem/cassandra-web@0.5.0"].path, gem_dir);
        let scanned: Vec<_> = crawler
            .crawl_all(&options)
            .await
            .into_iter()
            .map(|p| p.purl)
            .collect();
        assert_eq!(scanned, ["pkg:gem/cassandra-web@0.5.0"]);
    }

    /// `locate_gem_dirs_sync`' platform-dir scan must skip a `<name>-<version>-*` dir
    /// that matches the prefix but fails gem verification (a hollow
    /// platform dir — no `lib/`, no `.gemspec`): alone it resolves
    /// nothing, and beside a valid platform sibling the sibling wins.
    #[tokio::test]
    async fn locate_gem_dir_continues_past_hollow_platform_dir() {
        // (a) ONLY the hollow platform dir: the prefix matches, verify
        // fails, the scan exhausts and the purl stays unresolved.
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::create_dir_all(dir.path().join("nokogiri-1.16.5-x86_64-linux"))
            .await
            .unwrap();
        let crawler = RubyCrawler::new();
        let purls = vec!["pkg:gem/nokogiri@1.16.5".to_string()];
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();
        assert!(
            result.is_empty(),
            "hollow platform dir must not resolve: {result:?}"
        );

        // (b) The hollow dir PLUS a valid platform sibling: the valid one
        // is returned (order-independent — only one candidate verifies).
        let dir = tempfile::tempdir().unwrap();
        tokio::fs::create_dir_all(dir.path().join("nokogiri-1.16.5-x86_64-linux"))
            .await
            .unwrap();
        let valid = dir.path().join("nokogiri-1.16.5-arm64-darwin");
        tokio::fs::create_dir_all(valid.join("lib")).await.unwrap();
        let result = crawler.find_by_purls(dir.path(), &purls).await.unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result.get("pkg:gem/nokogiri@1.16.5").unwrap().path, valid);
    }

    /// With a home PRESENT, only the bare-`~` form expands: `~user` (which
    /// would need the passwd lookup bundler itself does) and plain relative
    /// values are left untouched, and bare `~` maps to home itself.
    #[test]
    fn expand_tilde_untouched_forms_with_home_present() {
        let home = Path::new(if cfg!(windows) {
            r"C:\home\u"
        } else {
            "/home/u"
        });
        assert_eq!(
            expand_tilde(Path::new("~user/store"), Some(home)),
            PathBuf::from("~user/store")
        );
        assert_eq!(
            expand_tilde(Path::new("rel/store"), Some(home)),
            PathBuf::from("rel/store")
        );
        // Bare `~` → home itself (PathBuf equality is components-based,
        // tolerating join("")'s trailing-separator artifact).
        assert_eq!(expand_tilde(Path::new("~"), Some(home)), home.to_path_buf());
    }

    // ── find_each_by_purl ≡ per-PURL find_by_purls ─────────────────────

    #[tokio::test]
    async fn find_each_by_purl_matches_per_purl_find_by_purls() {
        use crate::crawlers::oracle_support::{mkdir, symlink, write, PermGuard};
        use crate::test_rng::Rng;

        const GEMS: &[&str] = &["rails", "nokogiri", "rack", "rails-html"];
        const VERSIONS: &[&str] = &["7.1.0", "1.16.5", "3.0.0"];
        const SUFFIXES: &[&str] = &["", "-x86_64-linux", "-arm64-darwin", "-java"];
        let mut found = 0;
        for seed in 0..48u64 {
            let mut rng = Rng::new(seed);
            let tmp = tempfile::tempdir().unwrap();
            let mut perms = PermGuard::default();
            let root = tmp.path().join("gems");
            mkdir(&root);
            for i in 0..rng.below(16) {
                let dir = root.join(format!(
                    "{}-{}{}",
                    rng.pick(GEMS),
                    rng.pick(VERSIONS),
                    rng.pick(SUFFIXES)
                ));
                match rng.below(8) {
                    0 => write(&dir, "file"),
                    1 => write(&dir.join("x.gemspec"), ""),
                    2 => mkdir(&dir.join("x.gemspec")),
                    3 => {
                        let target = tmp.path().join(format!("t{i}"));
                        if rng.chance(70) {
                            mkdir(&target.join("lib"));
                        }
                        symlink(&target, &dir);
                    }
                    4 => {
                        mkdir(&dir.join("lib"));
                        perms.plan(&dir, 0o000);
                    }
                    5 => mkdir(&dir),
                    _ => mkdir(&dir.join("lib")),
                }
            }
            perms.apply();
            let mut purls: Vec<String> = Vec::new();
            for gem in GEMS {
                for version in VERSIONS {
                    purls.push(format!("pkg:gem/{gem}@{version}"));
                }
            }
            purls.push("pkg:gem/..@1.0.0".to_string());
            purls.push("pkg:npm/rails@7.1.0".to_string());

            let crawler = RubyCrawler::new();
            let each = crawler.find_each_by_purl(&root, &purls).await;
            assert_eq!(each.len(), purls.len());
            for (purl, got) in purls.iter().zip(each) {
                let single = crawler
                    .find_by_purls(&root, std::slice::from_ref(purl))
                    .await
                    .unwrap();
                let want = single.get(purl);
                assert_eq!(
                    got.as_ref()
                        .map(|p| (&p.name, &p.version, &p.namespace, &p.purl, &p.path)),
                    want.map(|p| (&p.name, &p.version, &p.namespace, &p.purl, &p.path)),
                    "seed {seed}: {purl}"
                );
                found += usize::from(got.is_some());
            }
        }
        assert!(found > 50, "vacuous fixtures: {found}");
    }

    /// #951: Bundler's config loader (`Gem::YAMLSerializer#strip_comment`,
    /// RubyGems / Bundler 2.5.6+) cuts a `.bundle/config` value at its
    /// first `#` unless the value starts with one, and applies that to the
    /// unquoted value. Pinned against the real loader's output.
    #[test]
    fn bundle_config_values_drop_a_trailing_comment_like_bundler() {
        let text = "---\nBUNDLE_PATH: .gems # project-local gems\n\
                    BUNDLE_A: \"a#b\"\nBUNDLE_B: x#y\nBUNDLE_C: #z\n\
                    BUNDLE_D: \"vendor/bundle\" # quoted then commented\n\
                    BUNDLE_E: \"a # b\"\nBUNDLE_F: ' q ' \n";
        let get = |key| bundle_config_setting_including_empty(text, key);
        assert_eq!(get("BUNDLE_PATH").as_deref(), Some(".gems"));
        assert_eq!(get("BUNDLE_A").as_deref(), Some("a"));
        assert_eq!(get("BUNDLE_B").as_deref(), Some("x"));
        // A value that STARTS with `#` is kept whole.
        assert_eq!(get("BUNDLE_C").as_deref(), Some("#z"));
        // The closing quote is not at the end of the line, so the loader
        // matches no quote pair: the quotes stay part of the value.
        assert_eq!(get("BUNDLE_D").as_deref(), Some("\"vendor/bundle\""));
        assert_eq!(get("BUNDLE_E").as_deref(), Some("a"));
        // No `#`: the unquoted value is kept as is.
        assert_eq!(get("BUNDLE_F").as_deref(), Some(" q "));
    }

    /// #951: a commented `path`, `path.system`, `cache_path` and `gemfile`
    /// read the way Bundler reads them.
    #[tokio::test]
    async fn commented_bundle_config_settings_follow_bundler() {
        assert_eq!(
            parse_bundle_config_path("---\nBUNDLE_PATH: .gems # project-local gems\n"),
            Some(".gems".to_string())
        );
        assert_eq!(
            parse_bundle_config_path(
                "---\nBUNDLE_PATH: vendor/bundle\nBUNDLE_PATH__SYSTEM: true # use system gems\n"
            ),
            None
        );
        assert_eq!(
            crate::formats::gem::manifest::config_gemfile("---\nBUNDLE_GEMFILE: gems.rb # twin\n")
                .as_deref(),
            Some("gems.rb")
        );

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(".bundle")).unwrap();
        std::fs::write(
            root.join(".bundle").join("config"),
            "---\nBUNDLE_CACHE_PATH: vendor/gems # committed gem cache\n",
        )
        .unwrap();
        assert_eq!(
            bundler_app_cache_dir_with_env(root, None, None, false, None).await,
            root.join("vendor").join("gems")
        );
    }

    /// #951 repro: `BUNDLE_PATH: .gems # comment` must discover the
    /// `.gems` store Bundler installs into, not a directory named after
    /// the whole line.
    #[tokio::test]
    async fn commented_app_config_bundle_path_discovers_the_bundler_store() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Gemfile"), b"gem \"colorize\"\n").unwrap();
        std::fs::create_dir_all(dir.path().join(".bundle")).unwrap();
        std::fs::write(
            dir.path().join(".bundle").join("config"),
            "---\nBUNDLE_PATH: .gems # project-local gems\n",
        )
        .unwrap();
        let gems = dir
            .path()
            .join(".gems")
            .join("ruby")
            .join("3.3.0")
            .join("gems");
        std::fs::create_dir_all(gems.join("colorize-0.8.1").join("lib")).unwrap();
        std::fs::create_dir_all(dir.path().join(".gems/ruby/3.3.0/specifications")).unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), None, None).await;
        assert_eq!(paths, vec![gems]);
    }

    /// Bundler before 2.5.6 (or 2.4/2.5 on RubyGems before 3.5.6) keeps the
    /// comment in the value and installs into a directory named after it.
    /// When only that legacy-era directory exists, discovery must still
    /// find the store (the pre-#951 behaviour), not fall back to the
    /// system gem homes.
    #[tokio::test]
    async fn commented_bundle_path_keeps_the_legacy_bundler_store() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Gemfile"), b"gem \"colorize\"\n").unwrap();
        std::fs::create_dir_all(dir.path().join(".bundle")).unwrap();
        std::fs::write(
            dir.path().join(".bundle").join("config"),
            "---\nBUNDLE_PATH: .gems # note\n",
        )
        .unwrap();
        let root = dir.path().join(".gems # note");
        let gems = root.join("ruby").join("2.7.0").join("gems");
        std::fs::create_dir_all(gems.join("colorize-0.8.1").join("lib")).unwrap();
        std::fs::create_dir_all(root.join("ruby/2.7.0/specifications")).unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), None, None).await;
        assert_eq!(paths, vec![gems]);

        // Same for the cache path: only the legacy-era dir exists.
        std::fs::write(
            dir.path().join(".bundle").join("config"),
            "---\nBUNDLE_CACHE_PATH: vendor/gems # c\n",
        )
        .unwrap();
        let legacy_cache = dir.path().join("vendor").join("gems # c");
        std::fs::create_dir_all(&legacy_cache).unwrap();
        assert_eq!(
            bundler_app_cache_dir_with_env(dir.path(), None, None, false, None).await,
            legacy_cache
        );
    }

    /// Bugbot on #953: a commented `path.system: true` drops the recorded
    /// path under the current loader. A leftover directory at that
    /// recorded path must not bring it back through the legacy reading.
    #[tokio::test]
    async fn commented_path_system_true_ignores_a_leftover_recorded_path() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Gemfile"), b"gem \"foo\"\n").unwrap();
        std::fs::create_dir_all(dir.path().join(".bundle")).unwrap();
        std::fs::write(
            dir.path().join(".bundle").join("config"),
            "---\nBUNDLE_PATH: vendor/mygems\nBUNDLE_PATH__SYSTEM: true # use system gems\n",
        )
        .unwrap();
        let root = dir.path().join("vendor").join("mygems");
        std::fs::create_dir_all(root.join("gems").join("foo-1.0.0").join("lib")).unwrap();
        std::fs::create_dir_all(root.join("specifications")).unwrap();

        let paths = RubyCrawler::get_vendor_bundle_paths_with_env(dir.path(), None, None).await;
        assert!(
            paths.is_empty(),
            "a commented path.system=true must still drop the config root: {paths:?}"
        );
    }
}

//! The one hermetic environment for every child process the CLI tests spawn.
//!
//! The binary binds a wide `SOCKET_*` env surface (SOCKET_CWD,
//! SOCKET_DRY_RUN, SOCKET_STRICT, SOCKET_GLOBAL, SOCKET_MANIFEST_PATH, ...).
//! An ambient value silently changes what a test exercises:
//! `SOCKET_DRY_RUN=true` turns every real apply into a no-op,
//! `SOCKET_GLOBAL_PREFIX` flips commands into global mode (aiming mutations
//! at the host's *real* global caches), and the output-mode trio
//! (`SOCKET_JSON` / `SOCKET_SILENT` / `SOCKET_VERBOSE`) flips which printer a
//! test's assertions run against.
//!
//! [`command`] (and [`binary_command`] for the built binary) is the only way
//! a test spawns `socket-patch`; `common::run_bin_with_env` is built on it.
//! `command` does not move `HOME`: only `run_bin_with_env` (and suites that
//! call `jvm_env::isolate_cli` themselves) point the child at a stand-in.
//! PTY suites use [`pty_command`] / [`pty_binary_command`], which carry the
//! same environment onto a `portable_pty::CommandBuilder`.
//! Package-manager children the same tests spawn get [`scrub_socket_vars`]
//! plus whichever [`Extra`] scrubs their tool needs, and are started in
//! their project with [`start_in`].
//!
//! Files that don't need the rest of `common` pull this in on its own with
//! `#[path = "common/hermetic.rs"] mod hermetic;`.
//!
//! ## Ordering
//!
//! `Command`'s env operations are keyed by variable name and the last call
//! for a given name wins. So scrub first (the sweeps iterate the *parent*
//! environment and would otherwise remove values set earlier), then
//! `cache_env::isolate`, then any env the individual test needs.

#![allow(dead_code)]

use std::path::Path;
use std::process::Command;

/// The env the CLI's color and width policy reads (`ui::color_enabled`,
/// `ui::width_of`) besides `TERM`. An ambient `CLICOLOR_FORCE=1` puts ANSI
/// codes into every captured stdout. `TERM` is left alone: the PTY suites
/// hand the binary a real terminal and pick their own.
pub const COLOR_ENV: &[&str] = &["NO_COLOR", "CLICOLOR", "CLICOLOR_FORCE", "COLUMNS"];

/// The opt-outs [`command`] forces on in every child: the config layer
/// (a developer's real `socket login` must never authenticate a test
/// child), the passive update notifier (no child may fetch release metadata
/// from real GitHub; the PTY suites hand the binary a real terminal, so the
/// stderr-TTY guard doesn't hold there) and telemetry (an unauthenticated
/// child would POST to the real public proxy; the workspace `[env]` default
/// can be overridden by the developer's shell). Suites that clear the
/// environment re-apply these after the clear. Notifier and telemetry
/// suites opt back in via caller env, which lands last.
pub const FORCED_OPT_OUTS: &[(&str, &str)] = &[
    ("SOCKET_NO_CONFIG", "1"),
    ("SOCKET_NO_UPDATE_CHECK", "1"),
    ("SOCKET_TELEMETRY_DISABLED", "1"),
];

/// The other variables that switch telemetry off (the v4 name, the
/// cross-tool convention, the vitest guard). [`command`] removes them, so
/// `SOCKET_TELEMETRY_DISABLED` alone decides whether a child sends.
pub const TELEMETRY_OPT_OUT_ALIASES: &[&str] =
    &["SOCKET_PATCH_TELEMETRY_DISABLED", "DO_NOT_TRACK", "VITEST"];

/// A `Command` for `bin` with the hermetic environment: every flag-bound
/// and every other ambient `SOCKET_*` removed (removing `SOCKET_API_TOKEN`
/// also forces the public proxy), [`COLOR_ENV`] removed, and the three
/// opt-outs (config layer, update notifier, telemetry) forced on. Callers
/// add args, cwd and their own env afterwards; caller env lands last, so
/// explicit injections survive the scrub.
pub fn command(bin: &Path) -> Command {
    let mut cmd = Command::new(bin);
    for k in COLOR_ENV {
        cmd.env_remove(k);
    }
    // The variables an AI coding agent sets for the commands it runs. An
    // agent running this suite has them in its environment, and they
    // would turn the terminal output the PTY suites test into the plain
    // output an agent gets. (`SOCKET_PLAIN` goes with the other
    // `SOCKET_*` below.)
    for k in socket_patch_cli::ui::AGENT_ENV_VARS {
        cmd.env_remove(k);
    }
    // The flag-bound vars are removed by name, not only when the sweep below
    // finds them: in-process tests in the same binary set some of them
    // (`apply_env_toggles`, env save/restore helpers), and one set between
    // this sweep and the spawn would otherwise reach the child.
    for k in socket_patch_cli::args::GLOBAL_ARG_ENV_VARS
        .iter()
        .chain(socket_patch_cli::args::LOCAL_ARG_ENV_VARS)
    {
        cmd.env_remove(k);
    }
    cmd.env_remove("SOCKET_API_TOKEN");
    // Not flag-bound; removed by name for the same reason.
    cmd.env_remove("SOCKET_UPDATE_BASE_URL");
    cmd.env_remove("SOCKET_UPDATE_STATE_DIR");
    // The `SOCKET_CLI_*` peer names too: the binary promotes each onto its
    // canonical `SOCKET_*` name, so a peer token set mid-run would put the
    // child on the authenticated path.
    for (_, peer) in socket_patch_core::utils::env_compat::PEER_ENV_ALIASES {
        cmd.env_remove(peer);
    }
    scrub_socket_vars(&mut cmd);
    // Belt-and-braces on top of the `.cargo/config.toml` `[env]` defaults
    // (see `FORCED_OPT_OUTS`): a developer's real `socket login` would flip
    // every "no token → public proxy" assertion onto the authed path.
    // Telemetry suites opt back in with `SOCKET_TELEMETRY_DISABLED=0` and a
    // wiremock endpoint.
    cmd.envs(FORCED_OPT_OUTS.iter().copied());
    // That opt-in must be the whole switch: the other opt-outs a
    // developer's shell may carry would silently void a suite's event
    // counts.
    for k in TELEMETRY_OPT_OUT_ALIASES {
        cmd.env_remove(k);
    }
    // A suite that counts the events its mock received must not race the
    // binary's exit: lift the short grace it gives telemetry still in
    // flight (the send's own 5 s request timeout still ends the wait).
    cmd.env("SOCKET_TELEMETRY_GRACE_MS", "30000");
    // Hosted mode weighs the mirrors of the machine's Maven settings before
    // it adds a repository to a pom. The settings of whoever runs a suite
    // (a `mirrorOf=*` in `~/.m2/settings.xml`, or in the installation's)
    // must not decide what its scan wires.
    cmd.env("MAVEN_ARGS", neutral_maven_args());
    cmd
}

/// The Maven settings file every socket-patch child is pointed at: real,
/// valid and empty, so it declares no mirror.
const NEUTRAL_MAVEN_SETTINGS: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\"/>\n";

/// The file of [`NEUTRAL_MAVEN_SETTINGS`], written on first use: one per
/// account, in the temp directory, outside every test's scratch tree and
/// never removed, so it outlives every test that was handed its path.
pub fn neutral_maven_settings() -> std::path::PathBuf {
    static FILE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let file = FILE.get_or_init(|| {
        // USER can be unset or shared by different accounts in the same
        // temp directory. Keep the owner-only file private to its writer.
        #[cfg(unix)]
        // SAFETY: geteuid has no preconditions.
        let account = format!("uid-{}", unsafe { libc::geteuid() });
        #[cfg(not(unix))]
        let account: String = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_default()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let dir = std::env::temp_dir().join(format!("socket-patch-cli-maven-settings-{account}"));
        std::fs::create_dir_all(&dir).expect("create the neutral Maven settings directory");
        let file = dir.join("settings.xml");
        // Written beside and renamed over, so a suite running at the same
        // time never reads half a file.
        if std::fs::read_to_string(&file).ok().as_deref() != Some(NEUTRAL_MAVEN_SETTINGS) {
            // A test binary can include this module by path more than once.
            // Each copy has its own OnceLock, so a PID alone can collide.
            use std::io::Write as _;
            let mut staged =
                tempfile::NamedTempFile::new_in(&dir).expect("stage the neutral Maven settings");
            staged
                .write_all(NEUTRAL_MAVEN_SETTINGS.as_bytes())
                .expect("write the neutral Maven settings");
            if let Err(error) = staged.persist(&file) {
                // Another writer can have published and opened the same
                // file before our rename, especially on Windows.
                assert_eq!(
                    std::fs::read_to_string(&file).ok().as_deref(),
                    Some(NEUTRAL_MAVEN_SETTINGS),
                    "place the neutral Maven settings: {error}"
                );
            }
        }
        file
    });
    assert!(
        file.is_file(),
        "the neutral Maven settings file is gone: {}",
        file.display()
    );
    file.clone()
}

/// The `MAVEN_ARGS` of a socket-patch child: [`neutral_maven_settings`] as
/// both the user settings (`-s`) and the global settings (`-gs`).
/// `MAVEN_ARGS` is where the CLI looks for the settings a build would be
/// started with, so with this value it reads no settings of the machine
/// at all.
///
/// The value is for the socket-patch process alone. [`command`] is the
/// only place that sets it, and no test builds a Maven or a Gradle child
/// with [`command`]; `jvm_env::isolate_cli`, which Maven children do go
/// through, removes `MAVEN_ARGS` from a command that does not already
/// carry one. A real Maven reads `MAVEN_ARGS` too: it would take these
/// settings over the ones a test names on its command line, and it refuses
/// to start when a settings file named there does not exist, which is why
/// the file is a real one.
pub fn neutral_maven_args() -> String {
    let file = neutral_maven_settings();
    let file = file.to_string_lossy();
    // (The CLI reads a double-quoted argument as one, on every platform.)
    if file.contains(char::is_whitespace) {
        format!("-s \"{file}\" -gs \"{file}\"")
    } else {
        format!("-s {file} -gs {file}")
    }
}

/// [`command`] for the `socket-patch` binary cargo built for this test run.
pub fn binary_command() -> Command {
    command(Path::new(env!("CARGO_BIN_EXE_socket-patch")))
}

/// A `Command` for the package-manager tool `name` on `PATH`, resolved with
/// the CLI's `resolve_tool` (every `PATHEXT` extension on Windows). npm and Node install `pnpm`, `corepack` and `npm` as `.cmd`
/// shims there, and a bare `Command::new("corepack")` only finds
/// `corepack.exe`, so the pnpm suites' probes reported the tool missing and
/// every Windows test skipped. A tool that isn't on `PATH` keeps the bare
/// name, so spawning it still fails the way the probes expect.
pub fn tool_command(name: &str) -> Command {
    Command::new(
        socket_patch_core::utils::process::resolve_tool(name)
            .map_or_else(|| name.into(), std::path::PathBuf::into_os_string),
    )
}

/// `dir` in the one spelling the operating system gives it: every link
/// resolved and, on Windows, every 8.3 short name expanded, without the
/// verbatim `\\?\` prefix `canonicalize` adds there (Java rejects it, and
/// no tool prints it). `dir` must exist: a test creates a directory before
/// it names it, so one that cannot be resolved stops the test here.
pub fn os_spelling(dir: &Path) -> std::path::PathBuf {
    let canonical = std::fs::canonicalize(dir)
        .unwrap_or_else(|e| panic!("cannot resolve the directory {}: {e}", dir.display()));
    socket_patch_core::utils::pnpm_workspace::without_verbatim_prefix(canonical)
}

/// Start `cmd`, a package manager, in `dir` as [`os_spelling`] spells it:
/// its working directory and the root it resolves from it must be one
/// string. pnpm 11 keys a project in the lock by the path from
/// `fs.realpath.native(cwd)` (links resolved, 8.3 short names expanded) to
/// `fs.realpathSync(cwd)` (links resolved, a short name left as spelled),
/// and `pnpm add`, `remove` and `update` write a second importer when the
/// two differ, as they do under a temp directory spelled with a short name.
pub fn start_in<'a>(cmd: &'a mut Command, dir: &Path) -> &'a mut Command {
    cmd.current_dir(os_spelling(dir))
}

/// [`command`] for a PTY child: the same hermetic environment on a
/// `portable_pty::CommandBuilder` for `program`. The PTY suites hand the
/// binary a real terminal, so they can't use `std::process::Command`;
/// before this they each hand-rolled a scrub, and the copies drifted (one
/// stripped the opt-outs, several didn't force them, none removed the
/// flag-bound vars by name). `program` is usually the binary, or a shell
/// that `exec`s it, which inherits the same environment.
///
/// The builder's environment is replaced outright with what [`command`]'s
/// child would see. The copy here and [`command`]'s own sweep each read the
/// process environment, so a var a parallel in-process test clears between
/// the two reads would survive the plan; the copy is swept once more with
/// the same rule. Callers add args, cwd and env
/// afterwards, as with [`command`].
pub fn pty_command(program: impl AsRef<std::ffi::OsStr>) -> portable_pty::CommandBuilder {
    let program = program.as_ref();
    let mut env: std::collections::BTreeMap<_, _> = std::env::vars_os().collect();
    for (key, value) in command(Path::new(program)).get_envs() {
        match value {
            Some(value) => env.insert(key.to_owned(), value.to_owned()),
            None => env.remove(key),
        };
    }
    env.retain(|key, _| !is_scrubbed_socket_var(key));
    let mut pty = portable_pty::CommandBuilder::new(program);
    pty.env_clear();
    for (key, value) in env {
        pty.env(key, value);
    }
    pty
}

/// [`pty_command`] for the `socket-patch` binary cargo built for this run.
pub fn pty_binary_command() -> portable_pty::CommandBuilder {
    pty_command(env!("CARGO_BIN_EXE_socket-patch"))
}

/// Remove every ambient `SOCKET_*` var from `cmd`, except the telemetry
/// opt-outs (an opted-out developer stays opted out), `SOCKET_NO_CONFIG`
/// and `SOCKET_NO_UPDATE_CHECK`. [`command`] runs this; package-manager
/// children call it directly.
pub fn scrub_socket_vars(cmd: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if is_scrubbed_socket_var(&key) {
            cmd.env_remove(&key);
        }
    }
}

/// Whether [`scrub_socket_vars`] removes the var `key`.
fn is_scrubbed_socket_var(key: &std::ffi::OsStr) -> bool {
    let name = key.to_string_lossy();
    name.starts_with("SOCKET_")
        && !name.contains("TELEMETRY")
        && name != "SOCKET_NO_CONFIG"
        && name != "SOCKET_NO_UPDATE_CHECK"
}

/// The in-process half, for test binaries that only parse argv with clap:
/// clap reads every env-bound `SOCKET_*` flag at parse time, so an ambient
/// value (or a `.cargo/config.toml` `[env]` default such as
/// `SOCKET_TELEMETRY_DISABLED=1`) changes what a parse yields. Removes every
/// `SOCKET_*` var from this process, once; later calls wait for the first.
/// Nothing is restored, so call it only from binaries where no test needs a
/// `SOCKET_*` var, and call it before every parse so no parse reads the
/// environment while it is being changed.
pub fn scrub_process_socket_env() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("SOCKET_") {
                std::env::remove_var(&key);
            }
        }
    });
}

/// `Cli::try_parse_from` with the ambient `SOCKET_*` environment removed
/// first (see [`scrub_process_socket_env`]): clap reads the env-bound flags
/// at parse time, so without it the workspace `SOCKET_TELEMETRY_DISABLED=1`
/// default (or a developer's shell) would set `--no-telemetry` and friends
/// in every parse.
pub fn try_parse(argv: &[&str]) -> Result<socket_patch_cli::Cli, clap::Error> {
    scrub_process_socket_env();
    <socket_patch_cli::Cli as clap::Parser>::try_parse_from(argv)
}

/// Opt-in scrubs for the ambient config of the tools a suite drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extra {
    /// `VIRTUAL_ENV`: an activated venv redirects Python discovery.
    Venv,
    /// Every `YARN_*` var. Yarn berry lets any `.yarnrc.yml` setting be
    /// overridden by env, so an ambient `YARN_NODE_LINKER=pnp` would build a
    /// PnP tree and void the node_modules probes.
    Yarn,
    /// Every `PNPM_*` and `npm_config_*` var (any case). pnpm lets any
    /// `.npmrc` setting be overridden by an `npm_config_*` env var (env
    /// outranks the project npmrc), so an ambient
    /// `npm_config_node_linker=pnp` makes pnpm emit a `.pnp.cjs` that
    /// `vendor` refuses.
    Pnpm,
    /// Yarn 1's ambient config: the cache folder in any spelling
    /// (`YARN_CACHE_FOLDER`, `yarn_cache_folder`, `npm_config_cache_folder`;
    /// the harness pins its own through `cache_env::isolate`, so run this
    /// first), any `yarn_*` / `npm_config_*` (any case) offline-mirror or
    /// `userconfig` override, and `PREFIX`. An ambient mirror setting or a
    /// redirected rc file would make both yarn and the hosted scan see a
    /// mirror the leg did not set up. This is the redirect-classic suite's
    /// old private scrub plus the cache-folder spellings; [`Extra::Yarn`] is
    /// the full `YARN_*` sweep.
    YarnClassic,
    /// Every `BUNDLE_*` var. Bundler lets any `.bundle/config` setting be
    /// overridden by env, and the gem crawler reads `BUNDLE_PATH`,
    /// `BUNDLE_APP_CONFIG` and friends, so an ambient value moves the gem
    /// store the suite points it at. Also `RUBYOPT` and `RUBYLIB`: under
    /// `bundle exec` they carry `-rbundler/setup` and the outer bundler's
    /// lib dir, which pin every child ruby to the outer Gemfile and bundler.
    /// `GEM_HOME`/`GEM_PATH` are kept on purpose: rvm/chruby
    /// export them and `bundle` itself resolves through them (see
    /// `cache_env.rs`). Run it before the suite sets its own `BUNDLE_*`
    /// values.
    Bundle,
    /// Every `PDM_*` var plus `UV_PROJECT_ENVIRONMENT`: PDM reads any
    /// setting from `PDM_<NAME>`, and its uv backend follows
    /// `UV_PROJECT_ENVIRONMENT` to a different venv.
    Pdm,
    /// Every `POETRY_*` var: Poetry reads any config key from
    /// `POETRY_<KEY>` (`POETRY_VIRTUALENVS_PATH`, repository URLs, ...).
    Poetry,
    /// Every `COMPOSER_*` var, then `COMPOSER_HOME` pinned to a missing
    /// directory. The crawler resolves a project's vendor directory from
    /// `COMPOSER_VENDOR_DIR`, else the user-level `config.json` in the
    /// Composer home, which it finds through `COMPOSER_HOME` or an
    /// absolute `XDG_CONFIG_HOME`; any of them moves the crawl off the
    /// fixture's `vendor/`. The pin outranks `XDG_CONFIG_HOME` and holds
    /// no config. Run it before the suite sets its own `COMPOSER_*` values.
    Composer,
    /// `GOFLAGS`, `GOWORK`, `GOPATH` and `GOMODCACHE` removed, then
    /// `GOENV=off`. The go crawler finds installed modules through
    /// `GOMODCACHE`/`GOPATH`, and Go apply, `vex` and `vendor` honor
    /// `GOFLAGS=-modfile` and `GOWORK` (`utils::go_env`), so an ambient
    /// value moves the crawl off the fixture or turns a replace into a
    /// refusal. `GOENV=off` stops the same keys arriving from the user's
    /// `go env -w` file. Tests that need a value set it after the scrub.
    Go,
}

/// The [`Extra`] scrubs for a `socket-patch` child that crawls a real
/// project tree: the binary's own crawlers read `VIRTUAL_ENV`, bundler's
/// `BUNDLE_PATH`/`BUNDLE_APP_CONFIG`/`BUNDLE_GEMFILE`, Composer's vendor
/// dir and home, and Go's module cache and flags, so an ambient value
/// moves discovery (and the installed evidence `vex` hashes) off the
/// fixture. Any env the test sets after the scrub still wins. Apply it
/// with [`scrub_crawler_inputs`].
pub const CRAWLER_EXTRAS: [Extra; 4] = [Extra::Venv, Extra::Bundle, Extra::Composer, Extra::Go];

/// Where [`scrub_crawler_inputs`] points `BUNDLE_USER_CONFIG`.
pub const NO_BUNDLE_USER_CONFIG: &str = "/nonexistent/bundle-user-config";

/// Apply [`CRAWLER_EXTRAS`] to a `socket-patch` child, and pin
/// `BUNDLE_USER_CONFIG` to a missing file. Without the pin the ruby
/// crawler falls back to `$HOME/.bundle/config`, the developer's global
/// bundler config (a `path` or `gemfile` there moves the gem crawl), the
/// same way `Extra::Composer` pins `COMPOSER_HOME`. The pin lives here,
/// not in `Extra::Bundle`, because `bundle` children get their own
/// `BUNDLE_USER_HOME` from `cache_env::isolate`, which the pin would
/// shadow. A test that sets `BUNDLE_USER_CONFIG` afterwards still wins.
pub fn scrub_crawler_inputs(cmd: &mut Command) {
    scrub_extra(cmd, &CRAWLER_EXTRAS);
    cmd.env("BUNDLE_USER_CONFIG", NO_BUNDLE_USER_CONFIG);
}

/// Apply each of `extras` to `cmd` (see [`Extra`]). Run it before
/// `cache_env::isolate`, which sets some of the same names.
pub fn scrub_extra(cmd: &mut Command, extras: &[Extra]) {
    for extra in extras {
        match extra {
            Extra::Venv => {
                cmd.env_remove("VIRTUAL_ENV");
            }
            Extra::Yarn => {
                for (key, _) in std::env::vars_os() {
                    if key.to_string_lossy().starts_with("YARN_") {
                        cmd.env_remove(&key);
                    }
                }
            }
            Extra::Pnpm => {
                for (key, _) in std::env::vars_os() {
                    let name = key.to_string_lossy();
                    if name.starts_with("PNPM_")
                        || name.to_ascii_lowercase().starts_with("npm_config_")
                    {
                        cmd.env_remove(&key);
                    }
                }
            }
            Extra::YarnClassic => {
                cmd.env_remove("YARN_CACHE_FOLDER");
                for (key, _) in std::env::vars_os() {
                    let lower = key.to_string_lossy().to_ascii_lowercase();
                    let config = lower.starts_with("yarn_") || lower.starts_with("npm_config_");
                    if config
                        && (lower.contains("offline_mirror")
                            || lower.ends_with("userconfig")
                            || lower.ends_with("cache_folder"))
                    {
                        cmd.env_remove(&key);
                    }
                }
                cmd.env_remove("PREFIX");
            }
            Extra::Bundle => {
                for (key, _) in std::env::vars_os() {
                    if key.to_string_lossy().starts_with("BUNDLE_") {
                        cmd.env_remove(&key);
                    }
                }
                cmd.env_remove("RUBYOPT");
                cmd.env_remove("RUBYLIB");
            }
            Extra::Pdm => {
                for (key, _) in std::env::vars_os() {
                    if key.to_string_lossy().starts_with("PDM_") {
                        cmd.env_remove(&key);
                    }
                }
                cmd.env_remove("UV_PROJECT_ENVIRONMENT");
            }
            Extra::Poetry => {
                for (key, _) in std::env::vars_os() {
                    if key.to_string_lossy().starts_with("POETRY_") {
                        cmd.env_remove(&key);
                    }
                }
            }
            Extra::Composer => {
                for (key, _) in std::env::vars_os() {
                    if key.to_string_lossy().starts_with("COMPOSER_") {
                        cmd.env_remove(&key);
                    }
                }
                cmd.env("COMPOSER_HOME", "/nonexistent/composer-home");
            }
            Extra::Go => {
                for key in ["GOFLAGS", "GOWORK", "GOPATH", "GOMODCACHE"] {
                    cmd.env_remove(key);
                }
                cmd.env("GOENV", "off");
            }
        }
    }
}

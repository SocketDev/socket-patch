//! Integration coverage for `crawlers::npm_crawler`. Drives the
//! local-discovery paths apply-CLI tests skip (parse_package_name,
//! read_package_json, find_by_purls scoped vs unscoped, crawl_all
//! over a synthetic node_modules tree).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use socket_patch_core::crawlers::npm_crawler::{
    build_npm_purl, bun_global_dir_from_env, find_store_peer_variant_copies, get_bun_global_prefix,
    get_bun_global_prefix_with, get_npm_global_prefix, get_npm_global_prefix_with,
    get_pnpm_global_prefix, get_pnpm_global_prefix_with, get_yarn_global_prefix,
    get_yarn_global_prefix_or, get_yarn_global_prefix_with, parse_bun_ls_global_output,
    parse_npm_root_output, parse_package_name, parse_pnpm_root_output, parse_yarn_dir_output,
    read_package_json, resolve_bun_global_prefix_with,
};
use socket_patch_core::crawlers::types::CrawlerOptions;
use socket_patch_core::crawlers::NpmCrawler;
use socket_patch_core::hash::git_sha256::compute_git_sha256_from_bytes;
use socket_patch_core::manifest::schema::PatchFileInfo;
use socket_patch_core::patch::apply::{apply_package_patch, MismatchPolicy, PatchSources};

fn options_at(root: &Path) -> CrawlerOptions {
    CrawlerOptions {
        cwd: root.to_path_buf(),
        global: false,
        global_prefix: None,
    }
}

/// Moves into `dir` and restores the working directory however the test
/// ends. Tests using it are `#[serial]`: the cwd is process-wide.
struct CwdGuard(PathBuf);

impl CwdGuard {
    fn enter(dir: &Path) -> Self {
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(dir).unwrap();
        Self(prev)
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.0);
    }
}

/// Stage a package inside node_modules. `name` may include a `@scope/`
/// prefix.
async fn stage_npm_pkg(node_modules: &Path, name: &str, version: &str) {
    let pkg_dir = node_modules.join(name);
    tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
    let pkg_json = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
    tokio::fs::write(pkg_dir.join("package.json"), pkg_json)
        .await
        .unwrap();
}

// ── parse_package_name ─────────────────────────────────────────

#[test]
#[serial_test::parallel]
fn parse_package_name_unscoped() {
    let (ns, name) = parse_package_name("lodash");
    assert_eq!(ns, None);
    assert_eq!(name, "lodash");
}

#[test]
#[serial_test::parallel]
fn parse_package_name_scoped() {
    let (ns, name) = parse_package_name("@types/node");
    assert_eq!(ns.as_deref(), Some("@types"));
    assert_eq!(name, "node");
}

#[test]
#[serial_test::parallel]
fn parse_package_name_at_only_no_slash() {
    // `@foo` with no `/` — treated as unscoped.
    let (ns, name) = parse_package_name("@oops");
    assert_eq!(ns, None);
    assert_eq!(name, "@oops");
}

// ── build_npm_purl ─────────────────────────────────────────────

#[test]
#[serial_test::parallel]
fn build_npm_purl_unscoped() {
    let purl = build_npm_purl(None, "lodash", "4.17.21");
    assert_eq!(purl, "pkg:npm/lodash@4.17.21");
}

#[test]
#[serial_test::parallel]
fn build_npm_purl_scoped() {
    let purl = build_npm_purl(Some("@types"), "node", "20.0.0");
    assert_eq!(purl, "pkg:npm/@types/node@20.0.0");
}

// ── read_package_json ──────────────────────────────────────────

#[tokio::test]
#[serial_test::parallel]
async fn read_package_json_well_formed() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg = tmp.path().join("package.json");
    tokio::fs::write(&pkg, r#"{"name":"lodash","version":"4.17.21"}"#)
        .await
        .unwrap();

    let result = read_package_json(&pkg).await;
    assert_eq!(result, Some(("lodash".to_string(), "4.17.21".to_string())));
}

#[tokio::test]
#[serial_test::parallel]
async fn read_package_json_missing_returns_none() {
    let tmp = tempfile::tempdir().unwrap();
    let result = read_package_json(&tmp.path().join("nope.json")).await;
    assert_eq!(result, None);
}

#[tokio::test]
#[serial_test::parallel]
async fn read_package_json_malformed_returns_none() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg = tmp.path().join("package.json");
    tokio::fs::write(&pkg, b"{ this is not json").await.unwrap();

    let result = read_package_json(&pkg).await;
    assert_eq!(result, None);
}

#[tokio::test]
#[serial_test::parallel]
async fn read_package_json_missing_name_returns_none() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg = tmp.path().join("package.json");
    tokio::fs::write(&pkg, r#"{"version":"1.0.0"}"#)
        .await
        .unwrap();

    let result = read_package_json(&pkg).await;
    assert_eq!(result, None);
}

#[tokio::test]
#[serial_test::parallel]
async fn read_package_json_missing_version_returns_none() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg = tmp.path().join("package.json");
    tokio::fs::write(&pkg, r#"{"name":"lodash"}"#)
        .await
        .unwrap();

    let result = read_package_json(&pkg).await;
    assert_eq!(result, None);
}

/// Both fields present but empty strings — parse succeeds but the
/// downstream is_empty guard must reject.
#[tokio::test]
#[serial_test::parallel]
async fn read_package_json_empty_name_returns_none() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg = tmp.path().join("package.json");
    tokio::fs::write(&pkg, r#"{"name":"","version":"1.0.0"}"#)
        .await
        .unwrap();
    assert_eq!(read_package_json(&pkg).await, None);
}

#[tokio::test]
#[serial_test::parallel]
async fn read_package_json_empty_version_returns_none() {
    let tmp = tempfile::tempdir().unwrap();
    let pkg = tmp.path().join("package.json");
    tokio::fs::write(&pkg, r#"{"name":"lodash","version":""}"#)
        .await
        .unwrap();
    assert_eq!(read_package_json(&pkg).await, None);
}

// ── NpmCrawler construction ────────────────────────────────────

#[test]
#[serial_test::parallel]
fn npm_crawler_new_and_default_construct_cleanly() {
    let _a = NpmCrawler::new();
    let _b = NpmCrawler::default();
}

// ── get_node_modules_paths ─────────────────────────────────────

/// `global_prefix` always takes precedence over discovery, even when
/// `global` flag is also set.
#[tokio::test]
#[serial_test::parallel]
async fn get_node_modules_paths_global_prefix_passthrough() {
    let tmp = tempfile::tempdir().unwrap();
    let custom = tmp.path().join("custom-nm");
    tokio::fs::create_dir_all(&custom).await.unwrap();

    let crawler = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global);
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: false,
        global_prefix: Some(custom.clone()),
    };
    let paths = crawler.get_node_modules_paths(&opts).await.unwrap();
    assert_eq!(paths, vec![custom]);
}

/// `global_prefix` even when only `global` is set without a prefix —
/// must fall through to `get_global_node_modules_paths()`. Since the
/// test env may have npm/yarn/pnpm/bun installed, we just assert the
/// call returns Ok (it can return any set of real or empty paths).
#[tokio::test]
#[serial_test::parallel]
async fn get_node_modules_paths_global_mode_no_prefix() {
    let tmp = tempfile::tempdir().unwrap();
    let crawler = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global);
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: None,
    };
    // Just must not panic — the actual list depends on the host.
    let _paths = crawler.get_node_modules_paths(&opts).await.unwrap();
}

// ── parse_bun_ls_global_output ─────────────────────────────────

/// Bun's global node_modules is `<dir>/node_modules`, where `<dir>` heads
/// the `bun pm ls -g` tree. Both the pre-1.4 `(N)` and the 1.4
/// `(N installed)` count suffixes parse, and a dir with spaces survives.
///
/// Skipped on Windows: `PathBuf::join` uses `\` there, so the joined
/// suffix is expressed in the host's separator.
#[cfg(unix)]
#[test]
#[serial_test::parallel]
fn parse_bun_ls_global_output_well_formed_unix() {
    for (stdout, want) in [
        (
            "/home/foo/.bun/install/global node_modules (1)\n\u{2514}\u{2500}\u{2500} is-number@7.0.0\n",
            "/home/foo/.bun/install/global/node_modules",
        ),
        (
            "/home/foo/g dir \u{fc} node_modules (2 installed)\n",
            "/home/foo/g dir \u{fc}/node_modules",
        ),
    ] {
        assert_eq!(parse_bun_ls_global_output(stdout).as_deref(), Some(want));
    }
}

#[test]
#[serial_test::parallel]
fn parse_bun_ls_global_output_empty_or_unrecognized_returns_none() {
    assert_eq!(parse_bun_ls_global_output(""), None);
    assert_eq!(parse_bun_ls_global_output("   \n  "), None);
    // `bun pm bin -g`'s answer is not a global dir.
    assert_eq!(parse_bun_ls_global_output("/home/foo/.bun/bin\n"), None);
    assert_eq!(parse_bun_ls_global_output(" node_modules (1)"), None);
}

// ── shell-out wrappers via PATH stubbing ──────────────────────

/// Sub-helper: temporarily set `PATH` to a directory that does NOT
/// contain `npm`, `yarn`, `pnpm`, or `bun`, run the callback, then
/// restore. Used to force the `.output().ok()?` Err arm in each
/// global-prefix wrapper without depending on whether the dev host
/// has those binaries installed.
fn with_empty_path<F: FnOnce()>(f: F) {
    let prev = std::env::var("PATH").ok();
    let empty = tempfile::tempdir().unwrap();
    std::env::set_var("PATH", empty.path());
    f();
    if let Some(v) = prev {
        std::env::set_var("PATH", v);
    } else {
        std::env::remove_var("PATH");
    }
}

#[test]
#[serial_test::serial]
fn get_npm_global_prefix_returns_err_when_npm_not_on_path() {
    with_empty_path(|| {
        let result = get_npm_global_prefix();
        assert!(
            result.is_err(),
            "npm-not-on-PATH must return Err; got {result:?}"
        );
    });
}

#[test]
#[serial_test::serial]
fn get_yarn_global_prefix_returns_none_when_yarn_not_on_path() {
    with_empty_path(|| {
        assert_eq!(get_yarn_global_prefix(), None);
    });
}

#[test]
#[serial_test::serial]
fn get_pnpm_global_prefix_returns_none_when_pnpm_not_on_path() {
    with_empty_path(|| {
        assert_eq!(get_pnpm_global_prefix(), None);
    });
}

/// #443: with no `bun` to ask, the bun prefix is still Bun's own
/// resolution of its global dir from the environment.
#[test]
#[serial_test::serial]
fn get_bun_global_prefix_falls_back_to_env_when_bun_not_on_path() {
    with_empty_path(|| {
        let want = bun_global_dir_from_env(&|var| std::env::var_os(var))
            .ok()
            .map(|dir| dir.join("node_modules").to_string_lossy().to_string());
        assert_eq!(get_bun_global_prefix(), want);
    });
}

// ── injected-CommandRunner success-arm tests ───────────────────

/// `get_npm_global_prefix_with` drives the success arm: a mock
/// runner returns canned stdout, and the helper returns the parsed
/// path. This covers the "binary present, returned valid output"
/// arm without needing npm on PATH.
#[test]
#[serial_test::parallel]
fn get_npm_global_prefix_with_mock_runner_returns_path() {
    let runner = common::MockCommandRunner::new().with_response(
        "npm",
        &["root", "-g"],
        Some("/usr/local/lib/node_modules\n"),
    );
    let result = get_npm_global_prefix_with(&runner);
    assert_eq!(result, Ok("/usr/local/lib/node_modules".to_string()));
}

#[test]
#[serial_test::parallel]
fn get_npm_global_prefix_with_mock_runner_empty_stdout_returns_err() {
    let runner = common::MockCommandRunner::new().with_response("npm", &["root", "-g"], Some(""));
    assert!(get_npm_global_prefix_with(&runner).is_err());
}

// Skipped on Windows: same path-separator reason as
// `parse_bun_ls_global_output_well_formed_unix` above.
#[cfg(unix)]
#[test]
#[serial_test::parallel]
fn get_yarn_global_prefix_with_mock_runner_success() {
    let runner = common::MockCommandRunner::new().with_response(
        "yarn",
        &["global", "dir"],
        Some("/Users/foo/.yarn/global\n"),
    );
    assert_eq!(
        get_yarn_global_prefix_with(&runner).as_deref(),
        Some("/Users/foo/.yarn/global/node_modules")
    );
}

/// The core unit tests' env guard, compiled into this test binary too.
#[allow(dead_code)]
#[path = "../src/test_env.rs"]
mod test_env;
use test_env::EnvGuard;

/// #437: yarn 1.0.0 - 1.0.2 has no `yarn global dir` (it exits 1), so
/// the folder yarn 1.0.x itself uses stands in for the answer it can't
/// give. Real process environment: HOME points at a scratch home and
/// FAKEROOTKEY keeps a root test runner on the plain-home layout.
#[cfg(unix)]
#[test]
#[serial_test::serial]
fn get_yarn_global_prefix_with_falls_back_for_yarn_1_0() {
    let home = tempfile::tempdir().unwrap();
    let global = home.path().join(".config/yarn/global/node_modules");
    std::fs::create_dir_all(global.join("left-pad")).unwrap();
    let _env = EnvGuard::many([
        ("HOME", Some(home.path())),
        ("FAKEROOTKEY", Some(Path::new("1"))),
    ]);
    let runner = common::MockCommandRunner::new()
        .with_response("yarn", &["global", "dir"], None)
        .with_response("yarn", &["--version"], Some("1.0.2\n"));
    assert_eq!(
        get_yarn_global_prefix_with(&runner).map(PathBuf::from),
        Some(global.clone())
    );

    // A project's `.yarnrc` in the cwd names a global folder that exists:
    // it can't stand in for the machine-wide answer, which yarn run from
    // the neutral probe dir (HOME) never sees.
    let project = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(project.path().join("g/node_modules")).unwrap();
    std::fs::write(project.path().join(".yarnrc"), "--global-folder \"./g\"\n").unwrap();
    let cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(project.path()).unwrap();
    let got = get_yarn_global_prefix_with(&runner);
    std::env::set_current_dir(cwd).unwrap();
    assert_eq!(got.map(PathBuf::from), Some(global));
}

/// The fallback is for yarn 1.0.x only: a newer yarn whose
/// `yarn global dir` failed, or no yarn at all, still finds nothing. The
/// first candidate folder that exists wins, and none existing finds
/// nothing without asking yarn for its version.
#[test]
#[serial_test::parallel]
fn get_yarn_global_prefix_or_falls_back_only_for_yarn_1_0() {
    let tmp = tempfile::tempdir().unwrap();
    let configured = tmp.path().join("configured");
    let default = tmp.path().join("default");
    std::fs::create_dir_all(default.join("node_modules")).unwrap();
    let folders = || vec![configured.clone(), default.clone()];
    let want = default.join("node_modules");
    for version in ["1.0.0", "1.0.1\n", "1.0.2", "1.0.2-rc.1"] {
        let runner = common::MockCommandRunner::new()
            .with_response("yarn", &["global", "dir"], None)
            .with_response("yarn", &["--version"], Some(version));
        assert_eq!(
            get_yarn_global_prefix_or(&runner, folders).map(PathBuf::from),
            Some(want.clone()),
            "{version:?}"
        );
    }
    for version in [
        Some("1.1.0"),
        Some("1.22.22"),
        Some("1.0"),
        Some("4.5.0"),
        None,
    ] {
        let runner = common::MockCommandRunner::new()
            .with_response("yarn", &["global", "dir"], None)
            .with_response("yarn", &["--version"], version);
        assert_eq!(
            get_yarn_global_prefix_or(&runner, folders),
            None,
            "{version:?}"
        );
    }
    // A configured global folder that exists comes before the default.
    std::fs::create_dir_all(configured.join("node_modules")).unwrap();
    let runner = common::MockCommandRunner::new()
        .with_response("yarn", &["global", "dir"], None)
        .with_response("yarn", &["--version"], Some("1.0.2"));
    assert_eq!(
        get_yarn_global_prefix_or(&runner, folders).map(PathBuf::from),
        Some(configured.join("node_modules"))
    );
    // No candidate folder: no version probe is needed (the mock has no
    // answer for it either way).
    let runner = common::MockCommandRunner::new().with_response("yarn", &["global", "dir"], None);
    assert_eq!(get_yarn_global_prefix_or(&runner, Vec::new), None);
    // A yarn that answers `yarn global dir` is taken at its word.
    let runner = common::MockCommandRunner::new()
        .with_response("yarn", &["global", "dir"], Some("/other/global\n"))
        .with_response("yarn", &["--version"], Some("1.0.2"));
    assert_eq!(
        get_yarn_global_prefix_or(&runner, folders).map(PathBuf::from),
        Some(Path::new("/other/global").join("node_modules"))
    );
}

#[test]
#[serial_test::parallel]
fn get_pnpm_global_prefix_with_mock_runner_success() {
    let runner = common::MockCommandRunner::new().with_response(
        "pnpm",
        &["root", "-g"],
        Some("/Users/foo/.pnpm-global\n"),
    );
    assert_eq!(
        get_pnpm_global_prefix_with(&runner).as_deref(),
        Some("/Users/foo/.pnpm-global")
    );
}

// Skipped on Windows: same path-separator reason as
// `parse_bun_ls_global_output_well_formed_unix` above.
#[cfg(unix)]
#[test]
#[serial_test::parallel]
fn get_bun_global_prefix_with_mock_runner_success() {
    let runner = common::MockCommandRunner::new().with_response(
        "bun",
        &["pm", "ls", "-g"],
        Some("/Users/foo/.bun/install/global node_modules (1 installed)\n"),
    );
    assert_eq!(
        get_bun_global_prefix_with(&runner).as_deref(),
        Some("/Users/foo/.bun/install/global/node_modules")
    );
}

// ── bun global dir: env resolution and the undetermined case (#443) ──

/// An environment holding exactly `vars`.
fn env_of<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<std::ffi::OsString> + 'a {
    move |name| {
        vars.iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| std::ffi::OsString::from(v))
    }
}

/// Bun uses the first of `BUN_INSTALL_GLOBAL_DIR`, `BUN_INSTALL`,
/// `XDG_CACHE_HOME`, home that is SET, as it is: one that is empty or
/// relative names a dir relative to wherever `bun add -g` ran, so the dir
/// can't be told, and a later variable is not a stand-in for it.
#[cfg(unix)]
#[test]
#[serial_test::parallel]
fn bun_global_dir_from_env_follows_the_first_set_variable() {
    let ok = |vars: &[(&str, &str)], want: &str| {
        assert_eq!(
            bun_global_dir_from_env(&env_of(vars)),
            Ok(std::path::PathBuf::from(want)),
            "{vars:?}"
        );
    };
    ok(
        &[
            ("BUN_INSTALL_GLOBAL_DIR", "/g"),
            ("BUN_INSTALL", "/b"),
            ("HOME", "/h"),
        ],
        "/g",
    );
    ok(
        &[("BUN_INSTALL", "/b"), ("XDG_CACHE_HOME", "/x")],
        "/b/install/global",
    );
    ok(
        &[("XDG_CACHE_HOME", "/x"), ("HOME", "/h")],
        "/x/.bun/install/global",
    );
    ok(&[("HOME", "/h")], "/h/.bun/install/global");

    for (vars, named) in [
        (
            &[("BUN_INSTALL_GLOBAL_DIR", "rel/g"), ("HOME", "/h")][..],
            "BUN_INSTALL_GLOBAL_DIR",
        ),
        (
            &[("BUN_INSTALL_GLOBAL_DIR", ""), ("BUN_INSTALL", "/b")][..],
            "BUN_INSTALL_GLOBAL_DIR",
        ),
        (&[("BUN_INSTALL", "rel"), ("HOME", "/h")][..], "BUN_INSTALL"),
        (
            &[("XDG_CACHE_HOME", "rel"), ("HOME", "/h")][..],
            "XDG_CACHE_HOME",
        ),
        (&[][..], "HOME"),
    ] {
        let why = bun_global_dir_from_env(&env_of(vars)).unwrap_err();
        assert!(why.contains(named), "{vars:?}: {why}");
    }
}

/// #443: when `bun pm ls -g` can't answer and the environment can't name
/// the dir either, a global scan learns why (to say so) as long as Bun is
/// in use: `bun` on PATH, or a `BUN_INSTALL*` variable set. Without Bun
/// there is nothing to report.
#[test]
#[serial_test::parallel]
fn resolve_bun_global_prefix_reports_an_undeterminable_dir() {
    let silent_bun = common::MockCommandRunner::new();
    let relative = [("BUN_INSTALL_GLOBAL_DIR", "rel/g"), ("HOME", "/h")];
    let why = resolve_bun_global_prefix_with(&silent_bun, &env_of(&relative), false).unwrap_err();
    assert!(why.contains("BUN_INSTALL_GLOBAL_DIR"), "{why}");
    assert!(resolve_bun_global_prefix_with(&silent_bun, &env_of(&[]), true).is_err());
    assert_eq!(
        resolve_bun_global_prefix_with(&silent_bun, &env_of(&[]), false),
        Ok(None),
        "no Bun in use: nothing to report"
    );

    // Bun's own answer wins over an environment we can't read.
    let answering_bun = common::MockCommandRunner::new().with_response(
        "bun",
        &["pm", "ls", "-g"],
        Some("/g node_modules (1 installed)\n"),
    );
    let want = std::path::PathBuf::from("/g").join("node_modules");
    assert_eq!(
        resolve_bun_global_prefix_with(&answering_bun, &env_of(&relative), true),
        Ok(Some(want.to_string_lossy().to_string()))
    );
}

// ── parse_npm_root_output ──────────────────────────────────────

#[test]
#[serial_test::parallel]
fn parse_npm_root_output_well_formed() {
    assert_eq!(
        parse_npm_root_output("/usr/local/lib/node_modules\n").as_deref(),
        Some("/usr/local/lib/node_modules")
    );
}

#[test]
#[serial_test::parallel]
fn parse_npm_root_output_empty_returns_none() {
    assert_eq!(parse_npm_root_output(""), None);
    assert_eq!(parse_npm_root_output("  \n  "), None);
}

// ── parse_yarn_dir_output ──────────────────────────────────────

/// yarn global dir prints `<dir>`; we append `/node_modules`.
///
/// Skipped on Windows: same path-separator reason as the other
/// `_unix`-style tests above.
#[cfg(unix)]
#[test]
#[serial_test::parallel]
fn parse_yarn_dir_output_appends_node_modules() {
    let parsed = parse_yarn_dir_output("/Users/foo/.yarn/global\n");
    assert_eq!(
        parsed.as_deref(),
        Some("/Users/foo/.yarn/global/node_modules")
    );
}

#[test]
#[serial_test::parallel]
fn parse_yarn_dir_output_empty_returns_none() {
    assert_eq!(parse_yarn_dir_output(""), None);
    assert_eq!(parse_yarn_dir_output("\n  \n"), None);
}

// ── parse_pnpm_root_output ─────────────────────────────────────

#[test]
#[serial_test::parallel]
fn parse_pnpm_root_output_returns_trimmed_path() {
    let parsed = parse_pnpm_root_output("/home/foo/.local/share/pnpm/global/5/node_modules\n");
    assert_eq!(
        parsed.as_deref(),
        Some("/home/foo/.local/share/pnpm/global/5/node_modules")
    );
}

#[test]
#[serial_test::parallel]
fn parse_pnpm_root_output_empty_returns_none() {
    assert_eq!(parse_pnpm_root_output(""), None);
    assert_eq!(parse_pnpm_root_output("   \n  "), None);
}

// ── find_by_purls ──────────────────────────────────────────────

#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_unscoped_package() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    stage_npm_pkg(&nm, "lodash", "4.17.21").await;

    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/lodash@4.17.21".to_string()])
        .await
        .unwrap();
    assert_eq!(result.len(), 1, "exactly one match expected");
    // Map MUST be keyed by the requested purl, and the resolved package
    // must describe lodash@4.17.21 (not some other staged dir). A single
    // install resolves to a one-element copy list.
    let copies = result
        .get("pkg:npm/lodash@4.17.21")
        .expect("result must be keyed by the requested purl");
    assert_eq!(copies.len(), 1, "single install => one copy");
    let pkg = &copies[0];
    assert_eq!(pkg.name, "lodash");
    assert_eq!(pkg.version, "4.17.21");
    assert_eq!(pkg.namespace, None);
    assert_eq!(pkg.purl, "pkg:npm/lodash@4.17.21");
    assert_eq!(
        pkg.path,
        nm.join("lodash"),
        "path must point at the on-disk package dir"
    );
}

#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_scoped_package() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    stage_npm_pkg(&nm, "@types/node", "20.0.0").await;

    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/@types/node@20.0.0".to_string()])
        .await
        .unwrap();
    assert_eq!(result.len(), 1, "exactly one match expected");
    let pkg = &result
        .get("pkg:npm/@types/node@20.0.0")
        .expect("result must be keyed by the requested scoped purl")[0];
    assert_eq!(pkg.name, "node");
    assert_eq!(pkg.version, "20.0.0");
    assert_eq!(pkg.namespace.as_deref(), Some("@types"));
    assert_eq!(pkg.purl, "pkg:npm/@types/node@20.0.0");
    assert_eq!(
        pkg.path,
        nm.join("@types").join("node"),
        "scoped path must include the @scope segment"
    );
}

#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_version_mismatch_returns_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    stage_npm_pkg(&nm, "lodash", "4.17.21").await;

    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/lodash@99.99.99".to_string()])
        .await
        .unwrap();
    assert!(result.is_empty(), "version mismatch must skip");
}

/// A qualified PURL (`pkg:npm/lodash@4.17.21?extension=tgz`) must resolve:
/// `parse_purl_components` strips the `?...` qualifier to locate the package
/// dir, and the entry is keyed by the *verbatim* input PURL (qualifier
/// included). The dispatcher looks results back up under the PURL it handed
/// in, so keying by a stripped/reconstructed PURL would silently drop every
/// qualified PURL.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_resolves_qualified_purl_keyed_by_input() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    stage_npm_pkg(&nm, "lodash", "4.17.21").await;

    let crawler = NpmCrawler::default();
    let qualified = "pkg:npm/lodash@4.17.21?extension=tgz".to_string();
    let result = crawler
        .find_by_purls(&nm, std::slice::from_ref(&qualified))
        .await
        .unwrap();

    // Resolved, keyed by the verbatim qualified input, and the stored
    // package carries that same verbatim PURL.
    assert_eq!(result.len(), 1, "qualified PURL must resolve");
    let pkg = &result
        .get(&qualified)
        .expect("result must be keyed by the verbatim input PURL")[0];
    assert_eq!(pkg.name, "lodash");
    assert_eq!(pkg.version, "4.17.21");
    assert_eq!(pkg.purl, qualified);
}

/// A qualifier value that itself contains an `@`
/// (`?vcs_url=git@github.com:...`) must NOT corrupt version parsing.
/// `parse_purl_components` strips the `?qualifier` *before* it calls
/// `rfind('@')` to split name from version. If those two steps were
/// reordered, `rfind('@')` would latch onto the `@` inside `git@github`
/// and parse a bogus version (`github.com:...`), so the package would
/// fail to match its on-disk `1.0.0` and silently drop out of
/// apply/rollback. The other qualified-PURL tests only use qualifiers
/// WITHOUT an `@`, so this is the one that pins the strip order.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_qualifier_containing_at_does_not_corrupt_version() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    stage_npm_pkg(&nm, "foo", "1.0.0").await;
    stage_npm_pkg(&nm, "@types/node", "20.0.0").await;

    let crawler = NpmCrawler::default();
    let unscoped_q = "pkg:npm/foo@1.0.0?vcs_url=git@github.com:x/y.git".to_string();
    let scoped_q = "pkg:npm/@types/node@20.0.0?maintainer=a@b.com".to_string();
    let result = crawler
        .find_by_purls(&nm, &[unscoped_q.clone(), scoped_q.clone()])
        .await
        .unwrap();

    assert_eq!(result.len(), 2, "both @-bearing qualifiers must resolve");
    let foo = &result
        .get(&unscoped_q)
        .expect("@-in-qualifier unscoped PURL must resolve to foo@1.0.0")[0];
    assert_eq!(foo.name, "foo");
    assert_eq!(foo.version, "1.0.0");
    assert_eq!(foo.purl, unscoped_q);

    let node = &result
        .get(&scoped_q)
        .expect("@-in-qualifier scoped PURL must resolve to @types/node@20.0.0")[0];
    assert_eq!(node.namespace.as_deref(), Some("@types"));
    assert_eq!(node.name, "node");
    assert_eq!(node.version, "20.0.0");
    assert_eq!(node.purl, scoped_q);
}

/// PURL with no `@` (no version separator) must be rejected via the
/// `rfind('@')?` arm.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_purl_without_at_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/lodash".to_string()])
        .await
        .unwrap();
    assert!(result.is_empty());
}

/// PURL with `@` but an empty version (`pkg:npm/lodash@`) — covers the
/// `version.is_empty()` arm.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_purl_with_empty_version_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/lodash@".to_string()])
        .await
        .unwrap();
    assert!(result.is_empty());
}

/// PURL with scope marker but no slash (`pkg:npm/@foo@1.0`) — covers
/// the scoped-namespace `find('/')` split.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_scoped_purl_without_slash_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/@foo@1.0".to_string()])
        .await
        .unwrap();
    assert!(result.is_empty());
}

/// Scoped PURL with empty name after slash (`pkg:npm/@scope/@1.0`) —
/// covers the `name.is_empty()` arm.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_scoped_purl_with_empty_name_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/@scope/@1.0".to_string()])
        .await
        .unwrap();
    assert!(result.is_empty());
}

#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_invalid_purl_skipped() {
    let tmp = tempfile::tempdir().unwrap();
    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(tmp.path(), &["pkg:not-npm/foo@1.0".to_string()])
        .await
        .unwrap();
    assert!(result.is_empty());
}

// ── crawl_all ─────────────────────────────────────────────────

#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_discovers_unscoped_and_scoped() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    stage_npm_pkg(&nm, "lodash", "4.17.21").await;
    stage_npm_pkg(&nm, "@types/node", "20.0.0").await;

    let crawler = NpmCrawler::default();
    let opts = options_at(tmp.path());
    let result = crawler.crawl_all(&opts).await;
    assert_eq!(
        result.len(),
        2,
        "exactly the two staged packages, no spurious entries; got {result:?}"
    );

    let lodash = result
        .iter()
        .find(|p| p.name == "lodash")
        .expect("lodash must be discovered");
    assert_eq!(lodash.version, "4.17.21");
    assert_eq!(lodash.namespace, None);
    assert_eq!(lodash.purl, "pkg:npm/lodash@4.17.21");

    let node = result
        .iter()
        .find(|p| p.name == "node")
        .expect("@types/node must be discovered");
    assert_eq!(node.version, "20.0.0");
    assert_eq!(node.namespace.as_deref(), Some("@types"));
    assert_eq!(
        node.purl, "pkg:npm/@types/node@20.0.0",
        "scoped purl must carry the namespace"
    );
}

#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_skips_dirs_without_package_json() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    tokio::fs::create_dir_all(nm.join("not_a_pkg"))
        .await
        .unwrap();
    // No package.json — must be skipped.

    let crawler = NpmCrawler::default();
    let opts = options_at(tmp.path());
    let result = crawler.crawl_all(&opts).await;
    assert!(result.is_empty());
}

/// `find_workspace_node_modules` should recurse into subdirectories
/// looking for nested `node_modules`, while skipping hidden dirs and
/// well-known build-output dirs.
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_recurses_into_workspace_packages() {
    let tmp = tempfile::tempdir().unwrap();
    // Root has no node_modules but a workspace subdir does.
    let pkg_dir = tmp.path().join("packages").join("ws-a");
    stage_npm_pkg(&pkg_dir.join("node_modules"), "lodash", "4.17.21").await;

    let crawler = NpmCrawler::default();
    let opts = options_at(tmp.path());
    let result = crawler.crawl_all(&opts).await;
    let lodash = result
        .iter()
        .find(|p| p.name == "lodash")
        .unwrap_or_else(|| {
            panic!(
                "workspace recursion must discover nested node_modules; got {:?}",
                result.iter().map(|p| p.name.as_str()).collect::<Vec<_>>()
            )
        });
    assert_eq!(lodash.version, "4.17.21");
    assert_eq!(lodash.purl, "pkg:npm/lodash@4.17.21");
    assert_eq!(
        lodash.path,
        pkg_dir.join("node_modules").join("lodash"),
        "discovered path must be the nested workspace location"
    );
}

/// Stage a workspace member at `rel` (its `package.json` plus a nested
/// dependency npm could not hoist, named after the member so `crawl_all`,
/// which reports each name@version once, lists every copy).
async fn stage_member(root: &Path, rel: &str) -> PathBuf {
    let dir = root.join(rel);
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let name = rel.replace('/', "-");
    tokio::fs::write(
        dir.join("package.json"),
        format!(r#"{{"name":"{name}","version":"1.0.0","dependencies":{{"dep-{name}":"2.0.0"}}}}"#),
    )
    .await
    .unwrap();
    let dep = format!("dep-{name}");
    stage_npm_pkg(&dir.join("node_modules"), &dep, "2.0.0").await;
    dir.join("node_modules").join(dep)
}

/// #1627: a declared `workspaces` member whose directory carries a
/// SKIP_DIRS name (`build`, `dist`, `vendor`, ...) is still crawled: npm,
/// yarn and Bun install its unhoistable deps into `<member>/node_modules`
/// from the root lock. Each member layout the report lists is covered,
/// plus a literal pattern, a brace pattern and the `{packages: [...]}`
/// field shape.
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_finds_declared_members_with_skip_dir_names() {
    for (workspaces, members) in [
        (
            r#"["packages/*"]"#,
            &["packages/build", "packages/dist", "packages/lib"][..],
        ),
        (r#"["vendor/*"]"#, &["vendor/lib"][..]),
        (r#"["tools/build"]"#, &["tools/build"][..]),
        (r#"["{tools,apps}/*"]"#, &["tools/coverage", "apps/tmp"][..]),
        (
            r#"{"packages":["packages/**"]}"#,
            &["packages/temp/inner"][..],
        ),
        // yarn berry reads a leading `!(` as an extglob group, not a negation.
        (r#"["!(docs)/*"]"#, &["tools/build"][..]),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        tokio::fs::write(
            root.join("package.json"),
            format!(r#"{{"name":"root","private":true,"workspaces":{workspaces}}}"#),
        )
        .await
        .unwrap();
        stage_npm_pkg(&root.join("node_modules"), "ms", "2.1.3").await;
        let mut expected = vec![root.join("node_modules").join("ms")];
        for member in members {
            expected.push(stage_member(root, member).await);
        }

        let result = NpmCrawler::new().crawl_all(&options_at(root)).await;
        let mut got: Vec<PathBuf> = result.iter().map(|p| p.path.clone()).collect();
        got.sort();
        expected.sort();
        assert_eq!(got, expected, "workspaces {workspaces}");
    }
}

/// #1827: a declared `workspaces` member inside a hidden directory (a
/// JavaScript GitHub Action kept at `.github/actions/<name>`, an explicit
/// `.config/tool`) is crawled too, though the walk prunes hidden dirs:
/// npm, yarn and Bun install its unhoistable deps into
/// `<member>/node_modules` from the root lock.
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_finds_declared_members_in_hidden_dirs() {
    for (workspaces, members) in [
        (r#"[".github/actions/*"]"#, &[".github/actions/x"][..]),
        (
            r#"["packages/*",".github/actions/*"]"#,
            &["packages/y", ".github/actions/x"][..],
        ),
        (r#"[".config/tool"]"#, &[".config/tool"][..]),
        (r#"{"packages":[".github/**"]}"#, &[".github/actions/x"][..]),
        (
            r#"["{.github/actions,tools}/*"]"#,
            &[".github/actions/x"][..],
        ),
        (
            r#"["{.github,packages}/**"]"#,
            &[".github/actions/x", "packages/build"][..],
        ),
        // A dot the glob part spells, below a skip-named dir, and a
        // skip-named member below a hidden one.
        (
            r#"["build/.*",".tools/*"]"#,
            &["build/.x", ".tools/dist"][..],
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        tokio::fs::write(
            root.join("package.json"),
            format!(r#"{{"name":"root","private":true,"workspaces":{workspaces}}}"#),
        )
        .await
        .unwrap();
        stage_npm_pkg(&root.join("node_modules"), "ms", "2.1.3").await;
        let mut expected = vec![root.join("node_modules").join("ms")];
        for member in members {
            expected.push(stage_member(root, member).await);
        }

        let result = NpmCrawler::new().crawl_all(&options_at(root)).await;
        let mut got: Vec<PathBuf> = result.iter().map(|p| p.path.clone()).collect();
        got.sort();
        expected.sort();
        assert_eq!(got, expected, "workspaces {workspaces}");
    }
}

/// #1827 control: a hidden dir no `workspaces` pattern declares, one
/// declared but without a `package.json`, and one a wildcard reaches but
/// no pattern spells (build output such as Nuxt's `.output/server`)
/// stay pruned.
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_still_skips_undeclared_hidden_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    tokio::fs::write(
        root.join("package.json"),
        r#"{"name":"root","private":true,"workspaces":["packages/*",".github/actions/*","apps/**","{.github,tools}/**"]}"#,
    )
    .await
    .unwrap();
    // Reached only through a wildcard.
    stage_member(root, "packages/.hidden").await;
    stage_member(root, "apps/site/.output/server").await;
    // A brace alternative that spells a dot reaches only the dir it
    // names, not every hidden dir.
    stage_member(root, ".git/build").await;
    stage_member(root, "tools/.cache/build").await;
    // Undeclared: `.cache/tool` at the root and `packages/x/.out` below a
    // member, each a would-be member with its own `package.json`.
    stage_member(root, ".cache/tool").await;
    let member = stage_member(root, "packages/x").await;
    stage_member(root, "packages/x/.out").await;
    // Declared by `.github/actions/*` but no package.json.
    stage_npm_pkg(
        &root.join(".github/actions/bare/node_modules"),
        "not-a-member",
        "1.0",
    )
    .await;

    let result = NpmCrawler::new().crawl_all(&options_at(root)).await;
    let got: Vec<PathBuf> = result.iter().map(|p| p.path.clone()).collect();
    assert_eq!(got, vec![member]);
}

/// #1627: the members of a workspace nested below the scan root (found by
/// the walk through its own `node_modules`) count too.
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_finds_skip_dir_members_of_a_nested_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let web = root.join("web");
    tokio::fs::create_dir_all(&web).await.unwrap();
    tokio::fs::write(
        web.join("package.json"),
        r#"{"name":"web","private":true,"workspaces":["packages/*"]}"#,
    )
    .await
    .unwrap();
    stage_npm_pkg(&web.join("node_modules"), "ms", "2.1.3").await;
    let member = stage_member(root, "web/packages/dist").await;

    let result = NpmCrawler::new().crawl_all(&options_at(root)).await;
    let mut got: Vec<PathBuf> = result.iter().map(|p| p.path.clone()).collect();
    got.sort();
    assert_eq!(got, vec![web.join("node_modules").join("ms"), member]);
}

/// #1627: the member walk keeps the walk's other rules. A member inside a
/// tagged cache dir stays pruned (through a glob or a literal pattern), and a pattern that spells a member dir
/// in another case than the disk (`packages/build` for `packages/Build`,
/// which the walk does not prune) lists its copy once.
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_member_walk_keeps_the_walk_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    tokio::fs::write(
        root.join("package.json"),
        r#"{"name":"root","private":true,"workspaces":["cache/*/*","cache/build/lit","packages/build"]}"#,
    )
    .await
    .unwrap();
    stage_member(root, "cache/build/pkg").await;
    stage_member(root, "cache/build/lit").await;
    tokio::fs::write(
        root.join("cache").join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .await
    .unwrap();
    let member = stage_member(root, "packages/Build").await;

    let result = NpmCrawler::new().crawl_all(&options_at(root)).await;
    let got: Vec<PathBuf> = result.iter().map(|p| p.path.clone()).collect();
    assert_eq!(got, vec![member]);
}

/// #1627: a tagged scan root is still crawled (as the walk crawls it), so
/// its skip-named members are found through a pattern that starts with a
/// glob too.
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_finds_members_of_a_tagged_scan_root() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    tokio::fs::write(
        root.join("package.json"),
        r#"{"name":"root","private":true,"workspaces":["{apps,packages}/*"]}"#,
    )
    .await
    .unwrap();
    tokio::fs::write(
        root.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .await
    .unwrap();
    let member = stage_member(root, "apps/build").await;

    let result = NpmCrawler::new().crawl_all(&options_at(root)).await;
    let got: Vec<PathBuf> = result.iter().map(|p| p.path.clone()).collect();
    assert_eq!(got, vec![member]);
}

/// #1627 control: the name-based prune still holds for a `build` / `dist`
/// dir no `workspaces` pattern declares, for a declared dir without a
/// `package.json` (no package manager calls it a member).
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_still_skips_undeclared_skip_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    tokio::fs::write(
        root.join("package.json"),
        r#"{"name":"root","private":true,"workspaces":["packages/*","build/*"]}"#,
    )
    .await
    .unwrap();
    // Undeclared: `dist` at the root and `packages/x/build` below a member.
    stage_npm_pkg(
        &root.join("dist").join("node_modules"),
        "not-root-dist",
        "1.0",
    )
    .await;
    let member = stage_member(root, "packages/x").await;
    stage_npm_pkg(
        &root.join("packages/x/build/node_modules"),
        "not-member-build",
        "1.0",
    )
    .await;
    // Declared by `build/*` but no package.json.
    stage_npm_pkg(&root.join("build/out/node_modules"), "not-a-member", "1.0").await;

    let result = NpmCrawler::new().crawl_all(&options_at(root)).await;
    let got: Vec<PathBuf> = result.iter().map(|p| p.path.clone()).collect();
    assert_eq!(got, vec![member]);
}

#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_skips_hidden_and_skip_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    // Hidden dirs and SKIP_DIRS entries (dist/build/coverage/tmp/...) are skipped.
    stage_npm_pkg(
        &tmp.path().join(".hidden").join("node_modules"),
        "should-not-find",
        "1.0",
    )
    .await;
    stage_npm_pkg(
        &tmp.path().join("dist").join("node_modules"),
        "also-not",
        "1.0",
    )
    .await;
    // But a real workspace dir should be picked up.
    stage_npm_pkg(
        &tmp.path().join("real-ws").join("node_modules"),
        "found-me",
        "1.0",
    )
    .await;

    let crawler = NpmCrawler::default();
    let opts = options_at(tmp.path());
    let result = crawler.crawl_all(&opts).await;
    let names: Vec<&str> = result.iter().map(|p| p.name.as_str()).collect();
    assert!(names.contains(&"found-me"));
    assert!(
        !names.contains(&"should-not-find"),
        "hidden dir must be skipped"
    );
    assert!(
        !names.contains(&"also-not"),
        "SKIP_DIRS dir must be skipped"
    );
    // Exactly the one real workspace package — proves the skips are not
    // merely absent-by-accident alongside unexpected extras.
    assert_eq!(
        result.len(),
        1,
        "only the real workspace package survives the skip rules; got {names:?}"
    );
}

#[path = "common/mod.rs"]
mod common;

/// `gather_node_modules` short-circuits when read_dir returns Err.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_handles_unreadable_node_modules() {
    if common::uid_is_root() {
        eprintln!("SKIP: chmod 000 is a no-op under root");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    stage_npm_pkg(&nm, "would-be-found", "1.0.0").await;
    common::chmod_unreadable(&nm);

    let crawler = NpmCrawler::default();
    let opts = options_at(tmp.path());
    let result = crawler.crawl_all(&opts).await;
    common::chmod_readable(&nm);

    assert!(
        result.is_empty(),
        "unreadable node_modules must yield empty"
    );
}

/// `find_workspace_node_modules` short-circuits cleanly when it
/// encounters an unreadable workspace subdir — drives its
/// unreadable-dir arm by chmod 000-ing one workspace
/// while leaving a readable one alongside.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_handles_unreadable_workspace_dir() {
    if common::uid_is_root() {
        eprintln!("SKIP: chmod 000 is a no-op under root");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    // Readable workspace.
    stage_npm_pkg(
        &tmp.path().join("readable").join("node_modules"),
        "ok",
        "1.0.0",
    )
    .await;
    // Unreadable workspace.
    let blocked = tmp.path().join("blocked");
    tokio::fs::create_dir(&blocked).await.unwrap();
    stage_npm_pkg(&blocked.join("node_modules"), "hidden", "2.0.0").await;
    common::chmod_unreadable(&blocked);

    let crawler = NpmCrawler::default();
    let opts = options_at(tmp.path());
    let result = crawler.crawl_all(&opts).await;
    common::chmod_readable(&blocked);

    let names: Vec<&str> = result.iter().map(|p| p.name.as_str()).collect();
    assert!(names.contains(&"ok"));
    assert!(
        !names.contains(&"hidden"),
        "unreadable workspace must be skipped"
    );
}

/// Drives scoped-package scanning + nested node_modules recursion +
/// the hidden-and-file-entries skip arms of both walks.
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_handles_nested_and_messy_scope_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");

    // Regular package with its own nested node_modules containing another
    // package — exercises the unscoped → nested node_modules path.
    stage_npm_pkg(&nm, "outer", "1.0.0").await;
    stage_npm_pkg(&nm.join("outer").join("node_modules"), "inner", "2.0.0").await;

    // Scoped package — exercises the scoped-walk happy path.
    stage_npm_pkg(&nm, "@scope/scoped-pkg", "3.0.0").await;

    // Scoped package WITH a nested node_modules → the nested walk is
    // reached from inside the scoped walk.
    stage_npm_pkg(
        &nm.join("@scope").join("scoped-pkg").join("node_modules"),
        "scoped-dep",
        "4.0.0",
    )
    .await;

    // Hidden subdir inside @scope — must be skipped.
    tokio::fs::create_dir_all(nm.join("@scope").join(".hidden"))
        .await
        .unwrap();
    // A plain file inside @scope — must be skipped via the !is_dir &&
    // !is_symlink arm.
    tokio::fs::write(nm.join("@scope").join("README.md"), b"x")
        .await
        .unwrap();
    // A plain file at top of node_modules too — exercises the same arm
    // in the top-level walk.
    tokio::fs::write(nm.join("top-level-file.txt"), b"y")
        .await
        .unwrap();

    // Nested node_modules with a scoped subentry — drives the
    // nested → scoped arm.
    stage_npm_pkg(
        &nm.join("outer").join("node_modules"),
        "@nest/leaf",
        "5.0.0",
    )
    .await;

    let crawler = NpmCrawler::default();
    let opts = options_at(tmp.path());
    let result = crawler.crawl_all(&opts).await;

    // Assert each expected package is present AT its staged version — a
    // regression that mis-mapped a dir to the wrong metadata, or that
    // surfaced the hidden/file entries as packages, would change this set.
    let ver = |n: &str| -> Option<&str> {
        result
            .iter()
            .find(|p| p.name == n)
            .map(|p| p.version.as_str())
    };
    assert_eq!(ver("outer"), Some("1.0.0"));
    assert_eq!(ver("inner"), Some("2.0.0"));
    assert_eq!(ver("scoped-pkg"), Some("3.0.0"));
    assert_eq!(ver("scoped-dep"), Some("4.0.0"));
    assert_eq!(ver("leaf"), Some("5.0.0"));

    // The scoped entries must retain their namespaces in the purl.
    let scoped = result.iter().find(|p| p.name == "scoped-pkg").unwrap();
    assert_eq!(scoped.namespace.as_deref(), Some("@scope"));
    assert_eq!(scoped.purl, "pkg:npm/@scope/scoped-pkg@3.0.0");
    let leaf = result.iter().find(|p| p.name == "leaf").unwrap();
    assert_eq!(leaf.namespace.as_deref(), Some("@nest"));
    assert_eq!(leaf.purl, "pkg:npm/@nest/leaf@5.0.0");

    // The hidden dir, README.md, and top-level-file.txt must NOT appear
    // as packages: exactly the five real packages, nothing else.
    let names: Vec<&str> = result.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        result.len(),
        5,
        "only the five real packages, no hidden/file entries; got {names:?}"
    );
}

#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_discovers_deeply_nested_transitive_deps() {
    // The npm crawler recurses `node_modules` at UNBOUNDED depth, so a patch
    // targeting a deeply-nested *transitive* dependency is discovered — and thus
    // patchable — exactly like a direct dependency (apply is path-agnostic). The
    // other nested tests stage only 2 levels; this pins 4, so a regression that
    // capped recursion depth (or stopped descending after the first nested
    // node_modules) would surface here. See CLI_CONTRACT "Monorepo /
    // multi-project discovery model".
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");

    // a → b → c → d, each staged in the previous package's own node_modules.
    let a_nm = nm.join("a").join("node_modules");
    let b_nm = a_nm.join("b").join("node_modules");
    let c_nm = b_nm.join("c").join("node_modules");
    stage_npm_pkg(&nm, "a", "1.0.0").await;
    stage_npm_pkg(&a_nm, "b", "2.0.0").await;
    stage_npm_pkg(&b_nm, "c", "3.0.0").await;
    stage_npm_pkg(&c_nm, "d", "4.0.0").await;

    let crawler = NpmCrawler::default();
    let result = crawler.crawl_all(&options_at(tmp.path())).await;

    let ver = |n: &str| -> Option<&str> {
        result
            .iter()
            .find(|p| p.name == n)
            .map(|p| p.version.as_str())
    };
    assert_eq!(ver("a"), Some("1.0.0"), "direct dep at depth 1");
    assert_eq!(ver("b"), Some("2.0.0"), "transitive at depth 2");
    assert_eq!(ver("c"), Some("3.0.0"), "transitive at depth 3");
    assert_eq!(
        ver("d"),
        Some("4.0.0"),
        "the depth-4 transitive dep must still be discovered (unbounded recursion)"
    );
    let names: Vec<&str> = result.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        result.len(),
        4,
        "exactly the four chained packages; got {names:?}"
    );
}

#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_skips_dirs_with_corrupt_package_json() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let bad = nm.join("broken");
    tokio::fs::create_dir_all(&bad).await.unwrap();
    tokio::fs::write(bad.join("package.json"), b"{ corrupt")
        .await
        .unwrap();

    let crawler = NpmCrawler::default();
    let opts = options_at(tmp.path());
    let result = crawler.crawl_all(&opts).await;
    assert!(result.is_empty());
}

/// A symlinked package inside a nested `node_modules` (the
/// shape pnpm and `npm link` produce — top-level entries are symlinks
/// into a content-addressed store) must itself be recorded, but the
/// crawler must NOT recurse *through* the symlink into the store. Doing
/// so would surface store-internal packages that aren't part of the
/// project's dependency tree and could escape the project root
/// entirely. The nested node_modules walk only descends into real
/// directories (never through a symlink); this pins that behavior.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_does_not_recurse_through_symlinked_nested_package() {
    use std::os::unix::fs::symlink;

    // The "store" lives OUTSIDE the crawled cwd, so the only route to it
    // is through the symlink — not via workspace discovery.
    let store = tempfile::tempdir().unwrap();
    let linked_pkg = store.path().join("linked-pkg");
    stage_npm_pkg(store.path(), "linked-pkg", "2.0.0").await;
    // The store package has its own nested node_modules with a package
    // that must only be reachable by following the symlink.
    stage_npm_pkg(&linked_pkg.join("node_modules"), "buried", "3.0.0").await;

    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    // A real host package with a real nested node_modules...
    stage_npm_pkg(&nm, "host", "1.0.0").await;
    let host_nm = nm.join("host").join("node_modules");
    tokio::fs::create_dir_all(&host_nm).await.unwrap();
    // ...containing a SYMLINK to the out-of-tree store package.
    symlink(&linked_pkg, host_nm.join("linked-pkg")).unwrap();

    let crawler = NpmCrawler::default();
    let opts = options_at(tmp.path());
    let result = crawler.crawl_all(&opts).await;
    let names: Vec<&str> = result.iter().map(|p| p.name.as_str()).collect();

    assert!(names.contains(&"host"), "real host package must be found");
    assert!(
        names.contains(&"linked-pkg"),
        "the symlinked package itself must still be recorded"
    );
    assert!(
        !names.contains(&"buried"),
        "crawler must not recurse through the symlink into the store"
    );
}

// ── regression pins: metadata identity + nested lookup ─────────

/// npm (and Node's own loader) strip a leading UTF-8 BOM from
/// `package.json`, so a published package may legitimately ship one
/// (Windows-authored packages do). `serde_json::from_str` rejects the BOM,
/// so without stripping it the crawler would silently skip the package — a
/// vulnerable install invisible to `scan` and unpatchable by `apply`. Same
/// class as the `strip_bom` handling in `package_json/detect.rs`.
#[tokio::test]
#[serial_test::parallel]
async fn read_package_json_tolerates_utf8_bom() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let pkg_dir = nm.join("bommed");
    tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
    tokio::fs::write(
        pkg_dir.join("package.json"),
        "\u{feff}{\"name\":\"bommed\",\"version\":\"1.0.0\"}",
    )
    .await
    .unwrap();

    let result = read_package_json(&pkg_dir.join("package.json")).await;
    assert_eq!(
        result,
        Some(("bommed".to_string(), "1.0.0".to_string())),
        "a BOM'd package.json is npm-valid and must parse"
    );

    // The production symptom: the package must be visible to scan…
    let crawler = NpmCrawler::default();
    let crawled = crawler.crawl_all(&options_at(tmp.path())).await;
    assert_eq!(
        crawled.len(),
        1,
        "BOM'd package must be discovered by crawl_all; got {crawled:?}"
    );

    // …and resolvable by apply's lookup.
    let found = crawler
        .find_by_purls(&nm, &["pkg:npm/bommed@1.0.0".to_string()])
        .await
        .unwrap();
    assert!(
        found.contains_key("pkg:npm/bommed@1.0.0"),
        "BOM'd package must resolve in find_by_purls; got {found:?}"
    );
}

/// `find_by_purls` must verify the *name* of the probed `package.json`, not
/// just its version. An npm alias install (`npm i foo@npm:bar@1.0.0`) puts
/// package `bar` in `node_modules/foo`; a version-only probe would
/// "resolve" a patch for `foo@1.0.0` to bar's directory and apply it to a
/// completely different package's files (with the default mismatch policy
/// applying the full patched blob of `foo` over `bar`).
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_rejects_alias_dir_with_matching_version() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");

    // `npm i foo@npm:bar@1.0.0` layout: dir name ≠ package.json name.
    let alias_dir = nm.join("foo");
    tokio::fs::create_dir_all(&alias_dir).await.unwrap();
    tokio::fs::write(
        alias_dir.join("package.json"),
        r#"{"name":"bar","version":"1.0.0"}"#,
    )
    .await
    .unwrap();

    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/foo@1.0.0".to_string()])
        .await
        .unwrap();
    assert!(
        result.is_empty(),
        "an aliased dir holding a different package must not be identified \
         as the PURL target; got {result:?}"
    );

    // Scoped twin: @s/x aliasing some other package.
    let scoped_alias = nm.join("@s").join("x");
    tokio::fs::create_dir_all(&scoped_alias).await.unwrap();
    tokio::fs::write(
        scoped_alias.join("package.json"),
        r#"{"name":"@other/pkg","version":"2.0.0"}"#,
    )
    .await
    .unwrap();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/@s/x@2.0.0".to_string()])
        .await
        .unwrap();
    assert!(
        result.is_empty(),
        "scoped alias must not be misidentified; got {result:?}"
    );
}

/// CLI_CONTRACT promises "deeply nested transitive dependencies are fully
/// supported … `apply` is path-agnostic … patched identically to a direct
/// one", and `crawl_all` (scan) discovers them at unbounded depth — so
/// `find_by_purls` (apply's resolver) must too. A version that exists
/// *only* nested (root holds a different major, the classic
/// hoisting-conflict layout) must not be scannable yet unpatchable.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_resolves_nested_only_install() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");

    // Root: a@1.0.0 and the shadowing b@3.0.0. The patched b@2.0.0 lives
    // only at a/node_modules/b (npm's layout when siblings conflict).
    stage_npm_pkg(&nm, "a", "1.0.0").await;
    stage_npm_pkg(&nm, "b", "3.0.0").await;
    let a_nm = nm.join("a").join("node_modules");
    stage_npm_pkg(&a_nm, "b", "2.0.0").await;
    // Depth 3: a → b → c.
    let b_nm = a_nm.join("b").join("node_modules");
    stage_npm_pkg(&b_nm, "c", "5.0.0").await;
    // Nested scoped package.
    stage_npm_pkg(&a_nm, "@s/d", "1.0.0").await;

    let crawler = NpmCrawler::default();
    let purls = vec![
        "pkg:npm/b@2.0.0".to_string(),
        "pkg:npm/c@5.0.0".to_string(),
        "pkg:npm/@s/d@1.0.0".to_string(),
    ];
    let result = crawler.find_by_purls(&nm, &purls).await.unwrap();

    // Each of b/c/d is installed exactly once (nested-only), so one copy.
    let b = result
        .get("pkg:npm/b@2.0.0")
        .expect("nested-only b@2.0.0 must resolve (root b@3.0.0 shadows it)");
    assert_eq!(b.len(), 1, "b@2.0.0 has one physical copy");
    assert_eq!(b[0].path, a_nm.join("b"), "must point at the nested copy");
    let c = result
        .get("pkg:npm/c@5.0.0")
        .expect("depth-3 transitive c@5.0.0 must resolve");
    assert_eq!(c[0].path, b_nm.join("c"));
    let d = result
        .get("pkg:npm/@s/d@1.0.0")
        .expect("nested scoped @s/d@1.0.0 must resolve");
    assert_eq!(d[0].path, a_nm.join("@s").join("d"));
}

/// A FIFO planted at a `package.json` path must be skipped promptly, never
/// opened blockingly. A plain `open(2)` on a FIFO waits for a writer that
/// never comes — so one special file inside `node_modules` (a malicious
/// package's postinstall can create one; npm itself never extracts FIFOs)
/// would wedge `scan` (crawl_all) and `apply` (find_by_purls) indefinitely,
/// with no error and no timeout. Same class as the `open_regular_file` guards in
/// `patch/file_hash.rs`, the cargo sidecar, and the vendor harvest/verify
/// readers.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn read_package_json_rejects_fifo_without_hanging() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let fifo_pkg = nm.join("fifo-pkg");
    tokio::fs::create_dir_all(&fifo_pkg).await.unwrap();
    let fifo = fifo_pkg.join("package.json");
    // mkfifo(2) directly, not the /usr/bin/mkfifo binary: spawning a child
    // here made the test flake under heavy parallel load (fork/exec
    // starvation panicked the fixture setup before the code under test
    // ever ran), and the syscall needs no process at all.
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
    // A sibling real package proves the tree stays crawlable around the FIFO.
    stage_npm_pkg(&nm, "real-pkg", "1.0.0").await;

    // On timeout the open is wedged in a `spawn_blocking` thread that the
    // runtime waits for on shutdown; connect a writer to release it so the
    // test can FAIL instead of hanging the whole suite.
    let release_and_panic = |what: &str| -> ! {
        let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
        panic!("{what} must complete promptly with a FIFO package.json in the tree");
    };
    let deadline = std::time::Duration::from_secs(5);

    let Ok(direct) = tokio::time::timeout(deadline, read_package_json(&fifo)).await else {
        release_and_panic("read_package_json");
    };
    assert_eq!(direct, None, "a FIFO is not a valid package.json");

    let crawler = NpmCrawler::default();
    let Ok(crawled) =
        tokio::time::timeout(deadline, crawler.crawl_all(&options_at(tmp.path()))).await
    else {
        release_and_panic("crawl_all (scan)");
    };
    let names: Vec<&str> = crawled.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["real-pkg"],
        "the sibling real package must still be discovered, the FIFO skipped"
    );

    let Ok(found) = tokio::time::timeout(
        deadline,
        crawler.find_by_purls(&nm, &["pkg:npm/fifo-pkg@1.0.0".to_string()]),
    )
    .await
    else {
        release_and_panic("find_by_purls (apply's resolver)");
    };
    assert!(
        found.unwrap().is_empty(),
        "the FIFO-backed purl must resolve to nothing"
    );
}

// ── pnpm isolated-linker virtual store (.pnpm) ─────────────────

/// Hand-build the tree `pnpm install` (isolated linker) produces for a
/// project depending on mkdirp@0.5.5 (whose dep is minimist), plus a second
/// minimist version and a scoped transitive package:
///
/// ```text
/// node_modules/
///   mkdirp -> .pnpm/mkdirp@0.5.5/node_modules/mkdirp   (direct dep)
///   .pnpm/
///     mkdirp@0.5.5/node_modules/
///       mkdirp/                                        (real dir)
///       minimist -> ../../minimist@1.2.8/node_modules/minimist
///     minimist@1.2.8/node_modules/minimist/            (real dir)
///     minimist@0.0.8/node_modules/minimist/            (real dir)
///     @scope+leaf@2.0.0/node_modules/@scope/leaf/      (real dir)
///     node_modules/                                    (internal hoist dir)
///     .hidden-meta@1.0.0/…                             (store metadata)
/// ```
///
/// minimist (both versions) and @scope/leaf are *transitive-only*: their
/// sole physical home is the hidden `.pnpm` virtual store, with no
/// importer-root entry at all — yet they are runtime-loaded. Decoy packages
/// are planted where the traversal must NOT look (the internal hoist dir,
/// a hidden store child) so a policy regression turns the tests red.
#[cfg(unix)]
async fn stage_pnpm_isolated_tree(root: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::symlink;

    let nm = root.join("node_modules");
    let store = nm.join(".pnpm");

    stage_npm_pkg(
        &store.join("mkdirp@0.5.5").join("node_modules"),
        "mkdirp",
        "0.5.5",
    )
    .await;
    stage_npm_pkg(
        &store.join("minimist@1.2.8").join("node_modules"),
        "minimist",
        "1.2.8",
    )
    .await;
    stage_npm_pkg(
        &store.join("minimist@0.0.8").join("node_modules"),
        "minimist",
        "0.0.8",
    )
    .await;
    stage_npm_pkg(
        &store.join("@scope+leaf@2.0.0").join("node_modules"),
        "@scope/leaf",
        "2.0.0",
    )
    .await;

    // mkdirp's dependency: a sibling symlink inside its own store entry.
    symlink(
        store.join("minimist@1.2.8/node_modules/minimist"),
        store.join("mkdirp@0.5.5/node_modules/minimist"),
    )
    .unwrap();

    // Importer root: the direct dep is a symlink into the store.
    symlink(
        store.join("mkdirp@0.5.5/node_modules/mkdirp"),
        nm.join("mkdirp"),
    )
    .unwrap();

    // pnpm's internal hoist dir `.pnpm/node_modules`: symlinks into sibling
    // entries. A REAL decoy package is planted where the traversal would
    // land if the hoist-dir skip were dropped.
    let hoist = store.join("node_modules");
    tokio::fs::create_dir_all(&hoist).await.unwrap();
    symlink(
        store.join("minimist@1.2.8/node_modules/minimist"),
        hoist.join("minimist"),
    )
    .unwrap();
    stage_npm_pkg(&hoist.join("node_modules"), "hoist-decoy", "9.9.9").await;

    // Hidden store child (metadata): must never be probed.
    stage_npm_pkg(
        &store.join(".hidden-meta@1.0.0").join("node_modules"),
        "hidden-decoy",
        "9.9.9",
    )
    .await;
    // A plain file at the store top level (pnpm writes lock.yaml here).
    tokio::fs::write(store.join("lock.yaml"), b"lockfileVersion: 9\n")
        .await
        .unwrap();

    nm
}

/// pnpm 7–12: a transitive-only dependency living solely at
/// `.pnpm/<x>/node_modules/<name>` must be visible to `find_by_purls`, or
/// apply reports `package_not_installed` for a package that is installed
/// and runtime-loaded. The virtual store must be probed;
/// the name@version match keeps two store versions of one package distinct;
/// the root-linked direct dep must still resolve at its importer-root path
/// (BFS root-first); and the hoist-dir/hidden decoys must stay unreachable.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_resolves_pnpm_virtual_store_transitives() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = stage_pnpm_isolated_tree(tmp.path()).await;
    let store = nm.join(".pnpm");

    let crawler = NpmCrawler::default();
    let purls = vec![
        "pkg:npm/mkdirp@0.5.5".to_string(),
        "pkg:npm/minimist@1.2.8".to_string(),
        "pkg:npm/minimist@0.0.8".to_string(),
        "pkg:npm/@scope/leaf@2.0.0".to_string(),
        "pkg:npm/hoist-decoy@9.9.9".to_string(),
        "pkg:npm/hidden-decoy@9.9.9".to_string(),
    ];
    let result = crawler.find_by_purls(&nm, &purls).await.unwrap();

    // The direct dep resolves at the importer root (probed before any
    // .pnpm entry is dequeued), not at its store home.
    // The root-linked direct dep resolves to exactly one importer-root
    // copy; its store peer-variants are the apply engine's fan-out job, not
    // the resolver's, so they are NOT enumerated here.
    let mkdirp = result
        .get("pkg:npm/mkdirp@0.5.5")
        .expect("root-linked direct dep must resolve");
    assert_eq!(mkdirp.len(), 1, "one importer-root copy for the direct dep");
    assert_eq!(
        mkdirp[0].path,
        nm.join("mkdirp"),
        "root-linked install must win over the store copy"
    );

    // Transitive-only: reachable only via the virtual store. It may be
    // found through mkdirp's sibling symlink or its own store entry —
    // both name the same physical package.
    let m1 = result
        .get("pkg:npm/minimist@1.2.8")
        .expect("transitive-only minimist@1.2.8 must resolve via .pnpm");
    assert_eq!(
        std::fs::canonicalize(&m1[0].path).unwrap(),
        std::fs::canonicalize(store.join("minimist@1.2.8/node_modules/minimist")).unwrap(),
        "resolved path must be the store's physical minimist@1.2.8"
    );

    // Second store version of the same package stays distinct.
    let m0 = result
        .get("pkg:npm/minimist@0.0.8")
        .expect("second store version must resolve independently");
    assert_eq!(
        m0[0].path,
        store.join("minimist@0.0.8/node_modules/minimist"),
        "version match must bind each purl to its own store entry"
    );

    // Scoped transitive-only package.
    let leaf = result
        .get("pkg:npm/@scope/leaf@2.0.0")
        .expect("scoped transitive-only package must resolve via .pnpm");
    assert_eq!(
        leaf[0].path,
        store.join("@scope+leaf@2.0.0/node_modules/@scope/leaf")
    );

    // The hoist dir and hidden store children are never probed.
    assert!(
        !result.contains_key("pkg:npm/hoist-decoy@9.9.9"),
        "`.pnpm/node_modules` (internal hoist dir) must not be probed"
    );
    assert!(
        !result.contains_key("pkg:npm/hidden-decoy@9.9.9"),
        "hidden store children must not be probed"
    );
    assert_eq!(result.len(), 4, "exactly the four real packages resolve");
}

/// Scan twin of the resolver test: `crawl_all` must not skip `.pnpm` as
/// just-another-hidden-dir, or a transitive-only install never reaches the
/// batch API request. Each package must be inventoried exactly once (the
/// root pass wins the `seen` dedup for the root-linked direct dep; store
/// entries are accepted only as real dirs so a sibling symlink cannot
/// double-count), both store versions surface, and the decoys stay out.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_inventories_pnpm_virtual_store_exactly_once() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = stage_pnpm_isolated_tree(tmp.path()).await;
    let store = nm.join(".pnpm");

    let crawler = NpmCrawler::default();
    let result = crawler.crawl_all(&options_at(tmp.path())).await;

    let purls: Vec<&str> = result.iter().map(|p| p.purl.as_str()).collect();
    assert_eq!(
        result.len(),
        4,
        "exactly the four real packages, each once — no symlink double-hits, \
         no hoist/hidden decoys; got {purls:?}"
    );

    let by_purl = |purl: &str| -> &socket_patch_core::crawlers::types::CrawledPackage {
        result
            .iter()
            .find(|p| p.purl == purl)
            .unwrap_or_else(|| panic!("{purl} must be inventoried; got {purls:?}"))
    };

    // Root-linked direct dep is recorded at its importer-root path (the
    // root pass runs before the deferred store pass).
    assert_eq!(by_purl("pkg:npm/mkdirp@0.5.5").path, nm.join("mkdirp"));
    // Transitive-only packages are recorded at their physical store homes.
    assert_eq!(
        by_purl("pkg:npm/minimist@1.2.8").path,
        store.join("minimist@1.2.8/node_modules/minimist"),
        "store entry must be recorded at its real dir, not a sibling symlink"
    );
    assert_eq!(
        by_purl("pkg:npm/minimist@0.0.8").path,
        store.join("minimist@0.0.8/node_modules/minimist")
    );
    let leaf = by_purl("pkg:npm/@scope/leaf@2.0.0");
    assert_eq!(leaf.namespace.as_deref(), Some("@scope"));
    assert_eq!(
        leaf.path,
        store.join("@scope+leaf@2.0.0/node_modules/@scope/leaf")
    );
}

/// Two-pass contract: the filtered pass skips a store entry whose dir
/// name decodes to a non-pending package (perf: a manifest routinely
/// lists packages that simply aren't installed), but a target physically
/// present ONLY inside such an entry must still resolve — the unfiltered
/// fallback pass probes every entry for the leftovers. A final filter
/// would leave these installed, scan-visible packages invisible to apply
/// (fail-open).
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_fallback_pass_probes_store_entries_decoding_to_other_names() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".pnpm");

    // Entry advertises `decoy@1.0.0`, but its node_modules holds the
    // pending target `wanted@1.0.0` — reachable only via the fallback.
    stage_npm_pkg(
        &store.join("decoy@1.0.0").join("node_modules"),
        "wanted",
        "1.0.0",
    )
    .await;
    // Scoped twin.
    stage_npm_pkg(
        &store.join("@other+decoy@1.0.0").join("node_modules"),
        "@s/wanted",
        "1.0.0",
    )
    .await;

    let crawler = NpmCrawler::default();
    let purls = vec![
        "pkg:npm/wanted@1.0.0".to_string(),
        "pkg:npm/@s/wanted@1.0.0".to_string(),
    ];
    let result = crawler.find_by_purls(&nm, &purls).await.unwrap();

    assert_eq!(
        result
            .get("pkg:npm/wanted@1.0.0")
            .map(|v| v[0].path.clone()),
        Some(store.join("decoy@1.0.0/node_modules/wanted")),
        "a target hidden behind another entry's name must resolve via the \
         fallback pass; got {result:?}"
    );
    assert_eq!(
        result
            .get("pkg:npm/@s/wanted@1.0.0")
            .map(|v| v[0].path.clone()),
        Some(store.join("@other+decoy@1.0.0/node_modules/@s/wanted")),
        "scoped twin must resolve via the fallback pass; got {result:?}"
    );
}

/// The name filter's positive half: an entry whose (peer-suffixed) dir
/// name decodes to a pending target's name IS enqueued and its package
/// resolves. Uses a pnpm-9 paren peer suffix so the decode path — not a
/// literal string match — is what admits the entry.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_resolves_pnpm_store_entry_with_peer_suffix() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".pnpm");

    let entry_nm = store.join("wanted@1.0.0(peer@2.0.0)").join("node_modules");
    stage_npm_pkg(&entry_nm, "wanted", "1.0.0").await;

    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/wanted@1.0.0".to_string()])
        .await
        .unwrap();

    let pkg = result
        .get("pkg:npm/wanted@1.0.0")
        .expect("peer-suffixed store entry for a pending name must be probed");
    assert_eq!(pkg[0].path, entry_nm.join("wanted"));
}

/// The conservative fallback: pnpm truncates over-long dir names (the cut
/// can land anywhere) and appends `_<hash>`, so such an entry's identity
/// is unknowable from its name — it must STAY probeable, and a pending
/// target living inside it must resolve.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_probes_undecodable_pnpm_store_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".pnpm");

    // No `@X.Y.Z` tail survives the `_<hash>` strip → undecodable.
    let entry_nm = store
        .join("wanted-with-a-very-long-truncated_abc123def456")
        .join("node_modules");
    stage_npm_pkg(&entry_nm, "wanted2", "1.0.0").await;

    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/wanted2@1.0.0".to_string()])
        .await
        .unwrap();

    let pkg = result
        .get("pkg:npm/wanted2@1.0.0")
        .expect("undecodable (truncated/hash-suffixed) store entries must remain probeable");
    assert_eq!(pkg[0].path, entry_nm.join("wanted2"));
}

/// The store pass skips re-reading a root-linked direct dep's own
/// package.json (its decoded name@version already won the `seen` dedup at
/// the importer root), but must still walk INTO the entry: bundled
/// dependencies are real dirs nested inside the package itself, physically
/// present only there.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_inventories_bundled_dep_under_seen_store_entry() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".pnpm");

    let host_store_nm = store.join("host@1.0.0").join("node_modules");
    stage_npm_pkg(&host_store_nm, "host", "1.0.0").await;
    // Bundled dep: a REAL dir inside the package's own node_modules.
    stage_npm_pkg(
        &host_store_nm.join("host").join("node_modules"),
        "bundled",
        "3.3.3",
    )
    .await;
    // Root-linked direct dep (importer pass inventories it first).
    symlink(host_store_nm.join("host"), nm.join("host")).unwrap();

    let crawler = NpmCrawler::default();
    let result = crawler.crawl_all(&options_at(tmp.path())).await;

    let host = result
        .iter()
        .find(|p| p.name == "host")
        .expect("root-linked host must be inventoried");
    assert_eq!(
        host.path,
        nm.join("host"),
        "importer-root path wins the seen dedup"
    );
    let bundled = result
        .iter()
        .find(|p| p.name == "bundled")
        .expect("bundled dep must be inventoried via the store walk even when its host's identity is already seen");
    assert_eq!(
        bundled.path,
        host_store_nm
            .join("host")
            .join("node_modules")
            .join("bundled")
    );
    let names: Vec<&str> = result.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(result.len(), 2, "exactly host + bundled; got {names:?}");
}

/// Multi-copy: when the same `name@version` exists at the root *and*
/// nested, BOTH physical copies must be returned (patching only one leaves
/// a live vulnerable copy — the silent partial). Root preference survives
/// as ORDERING ONLY — the root copy leads the list for a caller needing one
/// representative — never as a stop condition that
/// drops the nested duplicate.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_returns_root_and_nested_duplicate_root_first() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    stage_npm_pkg(&nm, "a", "1.0.0").await;
    stage_npm_pkg(&nm, "dup", "1.0.0").await;
    stage_npm_pkg(&nm.join("a").join("node_modules"), "dup", "1.0.0").await;

    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/dup@1.0.0".to_string()])
        .await
        .unwrap();
    let copies = result
        .get("pkg:npm/dup@1.0.0")
        .expect("dup@1.0.0 must resolve");
    assert_eq!(
        copies.len(),
        2,
        "BOTH copies must be returned; got {copies:?}"
    );
    assert_eq!(
        copies[0].path,
        nm.join("dup"),
        "root copy must lead (ordering, not a stop condition)"
    );
    let paths: std::collections::HashSet<_> = copies.iter().map(|c| c.path.clone()).collect();
    assert!(paths.contains(&nm.join("dup")), "root copy present");
    assert!(
        paths.contains(&nm.join("a").join("node_modules").join("dup")),
        "nested duplicate must ALSO be returned"
    );
}

// ── pnpm 4/5 NESTED virtual store (.pnpm/<registry-host>/…) ────

/// Byte-accurate replica of a captured real `pnpm@4.14.4` install
/// (layoutVersion 3, and the same shape synthetic pnpm-5 trees showed):
/// store entries are nested by registry host —
/// `.pnpm/registry.npmjs.org/<name>/<version>/node_modules/<name>` — so
/// the `.pnpm` child (`registry.npmjs.org`) has NO `node_modules` of its
/// own and the flat-entry walk finds nothing behind it:
///
/// ```text
/// node_modules/
///   mkdirp -> .pnpm/registry.npmjs.org/mkdirp/0.5.5/node_modules/mkdirp
///   .pnpm/
///     lock.yaml
///     node_modules/minimist -> …            (internal hoist dir)
///     registry.npmjs.org/
///       mkdirp/0.5.5/node_modules/
///         mkdirp/                            (real dir)
///         minimist -> ../../../minimist/1.2.8/node_modules/minimist
///       minimist/1.2.8/node_modules/minimist/   (real dir, TRANSITIVE-ONLY)
///       @scope/leaf/2.0.0/node_modules/@scope/leaf/  (real, transitive-only)
///       decoy/1.0.0/node_modules/wanted/     (advertises decoy, holds wanted)
///       loop -> ../..                        (symlink cycle bait)
/// ```
#[cfg(unix)]
async fn stage_pnpm4_nested_tree(root: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::symlink;

    let nm = root.join("node_modules");
    let store = nm.join(".pnpm");
    let host = store.join("registry.npmjs.org");

    stage_npm_pkg(&host.join("mkdirp/0.5.5/node_modules"), "mkdirp", "0.5.5").await;
    stage_npm_pkg(
        &host.join("minimist/1.2.8/node_modules"),
        "minimist",
        "1.2.8",
    )
    .await;
    // Scoped transitive-only package: one nesting level deeper
    // (host/@scope/name/version), the deepest shape the layout produces.
    stage_npm_pkg(
        &host.join("@scope/leaf/2.0.0/node_modules"),
        "@scope/leaf",
        "2.0.0",
    )
    .await;

    // mkdirp's dependency: a sibling symlink inside its own store entry
    // (relative, exactly as captured).
    symlink(
        Path::new("../../../minimist/1.2.8/node_modules/minimist"),
        host.join("mkdirp/0.5.5/node_modules/minimist"),
    )
    .unwrap();

    // Importer root: the direct dep is a symlink into the nested store.
    symlink(
        Path::new(".pnpm/registry.npmjs.org/mkdirp/0.5.5/node_modules/mkdirp"),
        nm.join("mkdirp"),
    )
    .unwrap();

    // pnpm 4's internal hoist dir `.pnpm/node_modules` (captured: symlinks
    // into the nested entries), plus a REAL decoy planted where the walk
    // would land if the hoist-dir skip were dropped.
    let hoist = store.join("node_modules");
    tokio::fs::create_dir_all(&hoist).await.unwrap();
    symlink(
        host.join("minimist/1.2.8/node_modules/minimist"),
        hoist.join("minimist"),
    )
    .unwrap();
    stage_npm_pkg(&hoist.join("node_modules"), "hoist-decoy", "9.9.9").await;

    // Store metadata file at the top level (pnpm 4 writes lock.yaml).
    tokio::fs::write(store.join("lock.yaml"), b"lockfileVersion: 5.1\n")
        .await
        .unwrap();

    // A nested entry advertising `decoy/1.0.0` whose INNER package is
    // `wanted@1.0.0`. The filtered pass skips it (the entry name is the
    // advertisement, exactly like a flat `decoy@1.0.0` entry); the
    // unfiltered fallback pass must still find the inner package.
    stage_npm_pkg(&host.join("decoy/1.0.0/node_modules"), "wanted", "1.0.0").await;

    // Symlink cycle inside the nested store: a link back up the tree. The
    // descent must never traverse symlinks — following this one would
    // recurse forever, so the tests *terminating* is itself the guard.
    symlink(Path::new("../.."), host.join("loop")).unwrap();

    nm
}

/// pnpm 4/5 (layout captured from a real pnpm 4.14.4 tree): the `.pnpm`
/// store nests entries under a `registry.npmjs.org` child that has no
/// `node_modules`, so a walk of FLAT `name@version` entries only (one
/// level of `.pnpm/<entry>/node_modules`) would silently skip a
/// transitive-only dep and apply would exit 0 with nothing written. The
/// nested descent must find it; a target hidden behind another entry's advertised
/// name resolves via the unfiltered fallback pass; the cycle symlink must
/// not hang the walk.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_resolves_pnpm4_nested_store_transitives() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = stage_pnpm4_nested_tree(tmp.path()).await;
    let host = nm.join(".pnpm/registry.npmjs.org");

    let crawler = NpmCrawler::default();
    let purls = vec![
        "pkg:npm/mkdirp@0.5.5".to_string(),
        "pkg:npm/minimist@1.2.8".to_string(),
        "pkg:npm/@scope/leaf@2.0.0".to_string(),
        "pkg:npm/wanted@1.0.0".to_string(),
        "pkg:npm/hoist-decoy@9.9.9".to_string(),
    ];
    let result = crawler.find_by_purls(&nm, &purls).await.unwrap();

    // Root-linked direct dep still wins at the importer root.
    assert_eq!(
        result
            .get("pkg:npm/mkdirp@0.5.5")
            .map(|v| v[0].path.clone()),
        Some(nm.join("mkdirp")),
        "root-linked install must win over the store copy"
    );
    // Transitive-only dep: physically present ONLY in the nested store.
    let minimist = result
        .get("pkg:npm/minimist@1.2.8")
        .expect("transitive-only dep must resolve through the nested (pnpm 4/5) store layout");
    assert_eq!(
        minimist[0].path,
        host.join("minimist/1.2.8/node_modules/minimist")
    );
    // Scoped transitive-only dep: the deepest nesting the layout produces.
    let leaf = result
        .get("pkg:npm/@scope/leaf@2.0.0")
        .expect("scoped transitive-only dep must resolve through the nested store layout");
    assert_eq!(
        leaf[0].path,
        host.join("@scope/leaf/2.0.0/node_modules/@scope/leaf")
    );
    // The nested entry advertising a different name is skipped by the
    // filtered pass, but its inner package — the only physical home of
    // `wanted@1.0.0` — must still resolve via the unfiltered fallback.
    assert_eq!(
        result
            .get("pkg:npm/wanted@1.0.0")
            .map(|v| v[0].path.clone()),
        Some(host.join("decoy/1.0.0/node_modules/wanted")),
        "a target hidden behind a nested entry's advertised name must \
         resolve via the fallback pass"
    );
    // The hoist dir stays unreachable even in the unfiltered pass (it is
    // skipped as store plumbing, not by the pending-name filter).
    assert!(
        !result.contains_key("pkg:npm/hoist-decoy@9.9.9"),
        "`.pnpm/node_modules` (internal hoist dir) must not be probed"
    );
    assert_eq!(result.len(), 4);
}

/// Scan twin: `crawl_all` must inventory the nested-store packages exactly
/// once each. (`wanted` IS inventoried here — scan has no pending filter
/// and the package is genuinely installed; only the resolver's name filter
/// treats the advertising entry name as authoritative.)
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_inventories_pnpm4_nested_store_exactly_once() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = stage_pnpm4_nested_tree(tmp.path()).await;
    let host = nm.join(".pnpm/registry.npmjs.org");

    let crawler = NpmCrawler::default();
    let result = crawler.crawl_all(&options_at(tmp.path())).await;

    let purls: Vec<&str> = result.iter().map(|p| p.purl.as_str()).collect();
    assert_eq!(
        result.len(),
        4,
        "mkdirp + minimist + @scope/leaf + wanted, each exactly once — no \
         symlink double-hits, no hoist decoy; got {purls:?}"
    );
    let by_purl = |purl: &str| -> &socket_patch_core::crawlers::types::CrawledPackage {
        result
            .iter()
            .find(|p| p.purl == purl)
            .unwrap_or_else(|| panic!("{purl} must be inventoried; got {purls:?}"))
    };
    // Root pass wins the seen dedup for the root-linked direct dep.
    assert_eq!(by_purl("pkg:npm/mkdirp@0.5.5").path, nm.join("mkdirp"));
    // Transitive-only packages surface at their physical store homes.
    assert_eq!(
        by_purl("pkg:npm/minimist@1.2.8").path,
        host.join("minimist/1.2.8/node_modules/minimist")
    );
    assert_eq!(
        by_purl("pkg:npm/@scope/leaf@2.0.0").path,
        host.join("@scope/leaf/2.0.0/node_modules/@scope/leaf")
    );
    assert_eq!(
        by_purl("pkg:npm/wanted@1.0.0").path,
        host.join("decoy/1.0.0/node_modules/wanted")
    );
    assert!(
        !purls.contains(&"pkg:npm/hoist-decoy@9.9.9"),
        "the internal hoist dir must not be scanned"
    );
}

// ── pnpm <=3 virtual store (node_modules/.registry.npmjs.org) ──

/// Byte-accurate replica of a captured real `pnpm@3.8.1` install
/// (layoutVersion 2 — pnpm 1.x and 2.x produce the identical shape): the
/// virtual store is a hidden `.registry.npmjs.org` dir directly under
/// `node_modules`, with NO `.pnpm` anywhere:
///
/// ```text
/// node_modules/
///   .modules.yaml, .pnpm-lock.yaml           (metadata FILES)
///   mkdirp -> .registry.npmjs.org/mkdirp/0.5.5/node_modules/mkdirp
///   .registry.npmjs.org/
///     mkdirp/0.5.5/node_modules/
///       mkdirp/                              (real dir)
///       minimist -> ../../../minimist/1.2.8/node_modules/minimist
///     minimist/1.2.8/node_modules/minimist/  (real dir, TRANSITIVE-ONLY)
///     loop -> ..                             (symlink cycle bait)
///   .not-a-store/wanted3/1.0.0/node_modules/wanted3/  (hidden decoy)
/// ```
///
/// The `.not-a-store` decoy pins the recognition rule: only
/// `.registry.*`-named hidden dirs are virtual stores; other hidden dirs
/// (caches, tool state) must stay skipped.
#[cfg(unix)]
async fn stage_pnpm3_legacy_tree(root: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::symlink;

    let nm = root.join("node_modules");
    let store = nm.join(".registry.npmjs.org");

    stage_npm_pkg(&store.join("mkdirp/0.5.5/node_modules"), "mkdirp", "0.5.5").await;
    stage_npm_pkg(
        &store.join("minimist/1.2.8/node_modules"),
        "minimist",
        "1.2.8",
    )
    .await;

    // mkdirp's dependency: relative sibling symlink, exactly as captured.
    symlink(
        Path::new("../../../minimist/1.2.8/node_modules/minimist"),
        store.join("mkdirp/0.5.5/node_modules/minimist"),
    )
    .unwrap();

    // Importer root: relative symlink into the hidden store (as captured).
    symlink(
        Path::new(".registry.npmjs.org/mkdirp/0.5.5/node_modules/mkdirp"),
        nm.join("mkdirp"),
    )
    .unwrap();

    // Metadata FILES at the node_modules root, as captured.
    tokio::fs::write(nm.join(".modules.yaml"), b"layoutVersion: 2\n")
        .await
        .unwrap();
    tokio::fs::write(nm.join(".pnpm-lock.yaml"), b"shrinkwrapVersion: 4\n")
        .await
        .unwrap();

    // Symlink cycle inside the store: never traversed (see pnpm4 stager).
    symlink(Path::new(".."), store.join("loop")).unwrap();

    // Hidden dir that is NOT a `.registry.*` store: must stay invisible.
    stage_npm_pkg(
        &nm.join(".not-a-store/wanted3/1.0.0/node_modules"),
        "wanted3",
        "1.0.0",
    )
    .await;

    nm
}

/// pnpm 1–3 (layout captured from a real pnpm 3.8.1 tree): pre-`.pnpm`
/// pnpm hides the virtual store at `node_modules/.registry.npmjs.org`,
/// which must not be skipped as just-another-hidden-dir — otherwise a
/// transitive-only dep is unresolvable and apply exits 0 with nothing
/// written.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_resolves_pnpm3_legacy_registry_store_transitive() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = stage_pnpm3_legacy_tree(tmp.path()).await;
    let store = nm.join(".registry.npmjs.org");

    let crawler = NpmCrawler::default();
    let purls = vec![
        "pkg:npm/mkdirp@0.5.5".to_string(),
        "pkg:npm/minimist@1.2.8".to_string(),
        "pkg:npm/wanted3@1.0.0".to_string(),
    ];
    let result = crawler.find_by_purls(&nm, &purls).await.unwrap();

    assert_eq!(
        result
            .get("pkg:npm/mkdirp@0.5.5")
            .map(|v| v[0].path.clone()),
        Some(nm.join("mkdirp")),
        "root-linked install must win over the store copy"
    );
    let minimist = result
        .get("pkg:npm/minimist@1.2.8")
        .expect("transitive-only dep must resolve through the pnpm<=3 `.registry.*` store");
    assert_eq!(
        minimist[0].path,
        store.join("minimist/1.2.8/node_modules/minimist")
    );
    assert!(
        !result.contains_key("pkg:npm/wanted3@1.0.0"),
        "hidden dirs that are not `.registry.*` stores must stay unprobed"
    );
    assert_eq!(result.len(), 2);
}

/// Scan twin: `crawl_all` must inventory the legacy store's packages
/// exactly once each — the root pass wins for the root-linked direct dep,
/// the transitive-only dep surfaces at its physical store home, and
/// non-store hidden dirs stay out of the inventory.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_inventories_pnpm3_legacy_registry_store_exactly_once() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = stage_pnpm3_legacy_tree(tmp.path()).await;
    let store = nm.join(".registry.npmjs.org");

    let crawler = NpmCrawler::default();
    let result = crawler.crawl_all(&options_at(tmp.path())).await;

    let purls: Vec<&str> = result.iter().map(|p| p.purl.as_str()).collect();
    assert_eq!(
        result.len(),
        2,
        "exactly mkdirp + minimist, each once; got {purls:?}"
    );
    let by_purl = |purl: &str| -> &socket_patch_core::crawlers::types::CrawledPackage {
        result
            .iter()
            .find(|p| p.purl == purl)
            .unwrap_or_else(|| panic!("{purl} must be inventoried; got {purls:?}"))
    };
    assert_eq!(by_purl("pkg:npm/mkdirp@0.5.5").path, nm.join("mkdirp"));
    assert_eq!(
        by_purl("pkg:npm/minimist@1.2.8").path,
        store.join("minimist/1.2.8/node_modules/minimist"),
        "transitive-only dep must be inventoried at its physical store home"
    );
    assert!(
        !purls.contains(&"pkg:npm/wanted3@1.0.0"),
        "hidden dirs that are not `.registry.*` stores must stay unscanned"
    );
}

// ── pnpm peer-variant duplicates & bundled-only targets ────────

/// pnpm materializes one physical store copy PER PEER COMBINATION —
/// `.pnpm/foo@1.0.0(react@17…)/` and `.pnpm/foo@1.0.0(react@18…)/` are both
/// real dirs holding the same `foo@1.0.0`. The resolver hands apply ONE
/// primary path (root-linked install wins); patching only that copy would
/// exit 0 claiming the CVE fixed while the twin stays vulnerable and
/// runtime-loaded. Apply must patch EVERY physical copy, rollback must
/// restore every copy, and the copy-on-write break must protect the shared
/// content-store inode per copy.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn apply_and_rollback_reach_every_pnpm_peer_variant_copy() {
    use socket_patch_core::patch::rollback::rollback_package_patch;
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".pnpm");

    let original: &[u8] = b"module.exports = 'vulnerable';\n";
    let patched: &[u8] = b"module.exports = 'fixed';\n";
    let before_hash = compute_git_sha256_from_bytes(original);
    let after_hash = compute_git_sha256_from_bytes(patched);

    // The content-addressable "global store" inode both copies hardlink to
    // (pnpm's default layout). It must NEVER be mutated by a patch.
    let cas = tmp.path().join("cas-index.js");
    tokio::fs::write(&cas, original).await.unwrap();

    let variants = [
        store.join("foo@1.0.0(react@17.0.2)").join("node_modules"),
        store.join("foo@1.0.0(react@18.2.0)").join("node_modules"),
    ];
    for entry_nm in &variants {
        let pkg = entry_nm.join("foo");
        tokio::fs::create_dir_all(&pkg).await.unwrap();
        tokio::fs::write(
            pkg.join("package.json"),
            r#"{"name":"foo","version":"1.0.0"}"#,
        )
        .await
        .unwrap();
        std::fs::hard_link(&cas, pkg.join("index.js")).unwrap();
    }
    // Importer root: direct dep symlinks to ONE of the variants.
    symlink(variants[0].join("foo"), nm.join("foo")).unwrap();

    let blobs = tmp.path().join("blobs");
    tokio::fs::create_dir_all(&blobs).await.unwrap();
    tokio::fs::write(blobs.join(&after_hash), patched)
        .await
        .unwrap();
    tokio::fs::write(blobs.join(&before_hash), original)
        .await
        .unwrap();

    let mut files = HashMap::new();
    files.insert(
        "package/index.js".to_string(),
        PatchFileInfo {
            before_hash: before_hash.clone(),
            after_hash: after_hash.clone(),
            mode: None,
        },
    );

    // Resolve the primary exactly the way apply's dispatcher does.
    let crawler = NpmCrawler::default();
    let resolved = crawler
        .find_by_purls(&nm, &["pkg:npm/foo@1.0.0".to_string()])
        .await
        .unwrap();
    let primary = resolved
        .get("pkg:npm/foo@1.0.0")
        .expect("root-linked copy must resolve")[0]
        .path
        .clone();
    assert_eq!(primary, nm.join("foo"), "root install stays the primary");

    let sources = PatchSources {
        blobs_path: &blobs,
        mem_blobs: None,
    };
    let result = apply_package_patch(
        socket_patch_core::utils::repo_root::ReadScope::Workspace,
        "pkg:npm/foo@1.0.0",
        &primary,
        &files,
        &sources,
        false,
        MismatchPolicy::Warn,
    )
    .await;
    assert!(result.success, "apply must succeed: {:?}", result.error);

    for entry_nm in &variants {
        let bytes = tokio::fs::read(entry_nm.join("foo").join("index.js"))
            .await
            .unwrap();
        assert_eq!(
            bytes,
            patched,
            "EVERY physical peer-variant copy must be patched, not just the \
             root-linked one ({})",
            entry_nm.display()
        );
    }
    assert_eq!(
        tokio::fs::read(&cas).await.unwrap(),
        original,
        "copy-on-write: the shared content-store inode must never be mutated"
    );

    // Rollback restores every copy too.
    let rb = rollback_package_patch(
        socket_patch_core::utils::repo_root::ReadScope::Workspace,
        "pkg:npm/foo@1.0.0",
        &primary,
        &files,
        &blobs,
        false,
    )
    .await;
    assert!(rb.success, "rollback must succeed: {:?}", rb.error);
    for entry_nm in &variants {
        let bytes = tokio::fs::read(entry_nm.join("foo").join("index.js"))
            .await
            .unwrap();
        assert_eq!(
            bytes,
            original,
            "rollback must restore EVERY physical copy ({})",
            entry_nm.display()
        );
    }
    assert_eq!(
        tokio::fs::read(&cas).await.unwrap(),
        original,
        "copy-on-write must hold on the rollback write path too"
    );
}

/// Healing half of the peer-variant test: a tree whose primary copy is
/// patched and whose twin is still vulnerable. Re-running apply reports
/// the primary AlreadyPatched — and must STILL patch the lagging twin
/// instead of early-returning success.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn apply_heals_unpatched_pnpm_twin_when_primary_already_patched() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".pnpm");

    let original: &[u8] = b"module.exports = 'vulnerable';\n";
    let patched: &[u8] = b"module.exports = 'fixed';\n";
    let before_hash = compute_git_sha256_from_bytes(original);
    let after_hash = compute_git_sha256_from_bytes(patched);

    let primary_entry = store.join("foo@1.0.0(react@17.0.2)").join("node_modules");
    let twin_entry = store.join("foo@1.0.0(react@18.2.0)").join("node_modules");
    for (entry_nm, content) in [(&primary_entry, patched), (&twin_entry, original)] {
        let pkg = entry_nm.join("foo");
        tokio::fs::create_dir_all(&pkg).await.unwrap();
        tokio::fs::write(
            pkg.join("package.json"),
            r#"{"name":"foo","version":"1.0.0"}"#,
        )
        .await
        .unwrap();
        tokio::fs::write(pkg.join("index.js"), content)
            .await
            .unwrap();
    }
    symlink(primary_entry.join("foo"), nm.join("foo")).unwrap();

    let blobs = tmp.path().join("blobs");
    tokio::fs::create_dir_all(&blobs).await.unwrap();
    tokio::fs::write(blobs.join(&after_hash), patched)
        .await
        .unwrap();

    let mut files = HashMap::new();
    files.insert(
        "package/index.js".to_string(),
        PatchFileInfo {
            before_hash,
            after_hash,
            mode: None,
        },
    );
    let sources = PatchSources {
        blobs_path: &blobs,
        mem_blobs: None,
    };
    let result = apply_package_patch(
        socket_patch_core::utils::repo_root::ReadScope::Workspace,
        "pkg:npm/foo@1.0.0",
        &nm.join("foo"),
        &files,
        &sources,
        false,
        MismatchPolicy::Warn,
    )
    .await;
    assert!(result.success, "apply must succeed: {:?}", result.error);
    assert_eq!(
        tokio::fs::read(twin_entry.join("foo").join("index.js"))
            .await
            .unwrap(),
        patched,
        "an AlreadyPatched primary must not mask a still-vulnerable twin"
    );
}

/// A target that exists ONLY as a bundled dependency inside another
/// package's store entry (`.pnpm/host@1.0.0/node_modules/host/node_modules/leaf`)
/// is skipped by the resolver's pending-name filter (it drops the
/// `host@1.0.0` entry) while `crawl_all` (scan) lists it. After the filtered pass
/// leaves targets unresolved, an unfiltered fallback pass must find them.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_resolves_bundled_only_target_via_fallback_pass() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".pnpm");

    let host_nm = store.join("host@1.0.0").join("node_modules");
    stage_npm_pkg(&host_nm, "host", "1.0.0").await;
    // Bundled dep: a real dir physically present ONLY inside host's own
    // nested node_modules.
    stage_npm_pkg(&host_nm.join("host").join("node_modules"), "leaf", "2.0.0").await;

    let crawler = NpmCrawler::default();
    let result = crawler
        .find_by_purls(&nm, &["pkg:npm/leaf@2.0.0".to_string()])
        .await
        .unwrap();
    let leaf = result
        .get("pkg:npm/leaf@2.0.0")
        .expect("bundled-only target must resolve via the unfiltered fallback pass");
    assert_eq!(
        leaf[0].path,
        host_nm.join("host").join("node_modules").join("leaf")
    );
}

/// #601: a bundled copy inside ANOTHER package's store entry
/// (`.vlt/~npm~bundler@1.0.0/node_modules/bundler/node_modules/left-pad`)
/// is a physical copy the host loads, so it must be returned even when the
/// same `name@version` is also installed normally. Pass 1's store filter
/// drops the host's entry once the normal copy matched, and the unfiltered
/// pass 2 only re-probes targets with no copy at all, so apply patched only
/// the normal copy and vex attested it. Covers every pnpm-shaped store and
/// vlt's, with the normal copy reached through an importer link and as a
/// transitive-only store copy.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_returns_bundled_copy_of_an_already_found_target() {
    for (store_name, normal_entry, host_entry) in [
        (".pnpm", "left-pad@1.3.0", "bundler@1.0.0"),
        (".vlt", "~npm~left-pad@1.3.0", "~npm~bundler@1.0.0"),
        (".bun", "left-pad@1.3.0", "bundler@1.0.0"),
        (".deno", "left-pad@1.3.0", "bundler@1.0.0"),
    ] {
        for importer_link in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().canonicalize().unwrap();
            let nm = root.join("node_modules");
            let store = nm.join(store_name);

            let normal_nm = store.join(normal_entry).join("node_modules");
            stage_npm_pkg(&normal_nm, "left-pad", "1.3.0").await;
            let host_nm = store.join(host_entry).join("node_modules");
            stage_npm_pkg(&host_nm, "bundler", "1.0.0").await;
            let bundled_nm = host_nm.join("bundler").join("node_modules");
            stage_npm_pkg(&bundled_nm, "left-pad", "1.3.0").await;
            std::os::unix::fs::symlink(host_nm.join("bundler"), nm.join("bundler")).unwrap();
            let normal = if importer_link {
                std::os::unix::fs::symlink(normal_nm.join("left-pad"), nm.join("left-pad"))
                    .unwrap();
                nm.join("left-pad")
            } else {
                // Bun counts only linked entries as installed (#599); its
                // hoist dir links a transitive-only package.
                if store_name == ".bun" {
                    std::fs::create_dir_all(store.join("node_modules")).unwrap();
                    std::os::unix::fs::symlink(
                        normal_nm.join("left-pad"),
                        store.join("node_modules/left-pad"),
                    )
                    .unwrap();
                }
                normal_nm.join("left-pad")
            };

            let purl = "pkg:npm/left-pad@1.3.0".to_string();
            let result = NpmCrawler::new()
                .find_by_purls(&nm, std::slice::from_ref(&purl))
                .await
                .unwrap();
            let mut got: Vec<_> = result[&purl].iter().map(|p| p.path.clone()).collect();
            got.sort();
            let mut want = vec![normal, bundled_nm.join("left-pad")];
            want.sort();
            assert_eq!(got, want, "{store_name} importer_link={importer_link}");
        }
    }
}

/// Skipped store entries can link their bundled tree back to the importer.
/// Bound this regression in a child process: a broken walk must fail the
/// test instead of leaving a blocking-pool traversal running indefinitely.
#[cfg(unix)]
#[test]
fn find_by_purls_bounds_bundled_store_cycles_and_keeps_linked_copies() {
    const CHILD: &str = "SOCKET_TEST_BUNDLED_STORE_CYCLE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "find_by_purls_bounds_bundled_store_cycles_and_keeps_linked_copies",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let timed_out = loop {
            if child.try_wait().unwrap().is_some() {
                break false;
            }
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                break true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let output = child.wait_with_output().unwrap();
        assert!(
            !timed_out && output.status.success(),
            "cycle resolution timed_out={timed_out}: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let nm = root.join("node_modules");
        stage_npm_pkg(&nm, "target", "1.0.0").await;
        for host in ["host-a", "host-b"] {
            let entry_nm = nm.join(format!(".pnpm/{host}@1.0.0/node_modules"));
            stage_npm_pkg(&entry_nm, host, "1.0.0").await;
            std::os::unix::fs::symlink(&nm, entry_nm.join(host).join("node_modules")).unwrap();
        }
        // This link reaches another physical copy, rather than an ancestor;
        // cycle protection must not discard legitimate linked nested trees.
        let linked = root.join("linked-bundle");
        stage_npm_pkg(&linked, "target", "1.0.0").await;
        let entry_nm = nm.join(".pnpm/host-c@1.0.0/node_modules");
        stage_npm_pkg(&entry_nm, "host-c", "1.0.0").await;
        std::os::unix::fs::symlink(&linked, entry_nm.join("host-c/node_modules")).unwrap();
        let purl = "pkg:npm/target@1.0.0".to_string();
        let found = NpmCrawler::new()
            .find_by_purls(&nm, std::slice::from_ref(&purl))
            .await
            .unwrap();
        let copies = &found[&purl];
        assert_eq!(copies.len(), 2);
        assert_eq!(copies[0].path, nm.join("target"));
        assert_eq!(
            std::fs::canonicalize(&copies[1].path).unwrap(),
            linked.join("target")
        );
        assert_ne!(
            std::fs::canonicalize(&copies[0].path).unwrap(),
            std::fs::canonicalize(&copies[1].path).unwrap()
        );
    });
}

/// The same physical directory can be a store entry and an ordinary
/// nested tree. The latter may resolve a dependency link that the former
/// intentionally skips; deduplication must preserve both visit policies.
#[cfg(unix)]
#[tokio::test]
async fn find_by_purls_preserves_importer_mode_after_store_visit() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let nm = root.join("node_modules");
    let physical = root.join("physical");
    stage_npm_pkg(&physical, "only-linked", "1.0.0").await;
    let opaque_nm = nm.join(".pnpm/opaque/node_modules");
    std::fs::create_dir_all(&opaque_nm).unwrap();
    std::os::unix::fs::symlink(physical.join("only-linked"), opaque_nm.join("only-linked"))
        .unwrap();
    let host_nm = nm.join(".pnpm/host@1.0.0/node_modules");
    stage_npm_pkg(&host_nm, "host", "1.0.0").await;
    std::os::unix::fs::symlink(&opaque_nm, host_nm.join("host/node_modules")).unwrap();
    let purl = "pkg:npm/only-linked@1.0.0".to_string();
    let found = NpmCrawler::new()
        .find_by_purls(&nm, std::slice::from_ref(&purl))
        .await
        .unwrap();
    assert_eq!(found[&purl].len(), 1);
    assert_eq!(
        std::fs::canonicalize(&found[&purl][0].path).unwrap(),
        physical.join("only-linked")
    );
}

// ── vlt store (.vlt), staged from captured real layouts ────────

/// The eras with a captured `vlt install` layout under
/// `tests/fixtures/vlt-trees/<version>/listing.json`: legacy `··` (0.0.0-32),
/// legacy `·npm·` with `ṗ` peers (rc.14), and tilde with hashed peers
/// (1.0.10, 1.2.0).
#[cfg(unix)]
const VLT_TREES: [&str; 4] = ["0.0.0-32", "1.0.0-rc.14", "1.0.10", "1.2.0"];

#[cfg(unix)]
fn vlt_listing(tree: &str) -> serde_json::Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/vlt-trees")
        .join(tree)
        .join("listing.json");
    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
}

/// `(path relative to the entry's node_modules, name, version)` of every
/// real package dir in a listed `node_modules`.
#[cfg(unix)]
fn listed_packages(modules: &serde_json::Value) -> Vec<(String, String, String)> {
    modules
        .as_object()
        .unwrap()
        .iter()
        .filter_map(|(rel, desc)| {
            let pkg = desc.get("pkg")?;
            Some((
                rel.clone(),
                pkg["name"].as_str().unwrap().to_string(),
                pkg["version"].as_str().unwrap().to_string(),
            ))
        })
        .collect()
}

/// Recreate one listed `node_modules`: real package dirs (a package.json
/// with the captured identity), other real dirs, and the captured relative
/// links, byte for byte.
#[cfg(unix)]
async fn stage_listed_modules(nm: &Path, modules: &serde_json::Value) {
    tokio::fs::create_dir_all(nm).await.unwrap();
    for (rel, desc) in modules.as_object().unwrap() {
        let path = nm.join(rel);
        tokio::fs::create_dir_all(path.parent().unwrap())
            .await
            .unwrap();
        if let Some(pkg) = desc.get("pkg") {
            stage_pkg_dir(
                &path,
                pkg["name"].as_str().unwrap(),
                pkg["version"].as_str().unwrap(),
            )
            .await;
        } else if let Some(target) = desc.get("link").and_then(|t| t.as_str()) {
            std::os::unix::fs::symlink(target, &path).unwrap();
        } else if desc.get("dir").is_some() {
            tokio::fs::create_dir_all(&path).await.unwrap();
        } else {
            tokio::fs::write(&path, b"").await.unwrap();
        }
    }
}

#[cfg(unix)]
async fn stage_pkg_dir(dir: &Path, name: &str, version: &str) {
    tokio::fs::create_dir_all(dir).await.unwrap();
    tokio::fs::write(
        dir.join("package.json"),
        format!(r#"{{"name":"{name}","version":"{version}"}}"#),
    )
    .await
    .unwrap();
}

/// Stage a captured vlt layout under `root` and return its root
/// `node_modules`: the `.vlt` store (entries, hoist dir, `vlt.json`), the
/// hidden lock, the importer links, workspace members' link-only
/// `node_modules`, and the non-store dirs importer links point at.
#[cfg(unix)]
async fn stage_vlt_tree(root: &Path, listing: &serde_json::Value) -> std::path::PathBuf {
    let nm = root.join("node_modules");
    let store = nm.join(".vlt");
    tokio::fs::create_dir_all(&store).await.unwrap();
    tokio::fs::write(nm.join(".vlt-lock.json"), b"{}")
        .await
        .unwrap();
    for file in listing["storeFiles"].as_array().unwrap() {
        tokio::fs::write(store.join(file.as_str().unwrap()), b"{}")
            .await
            .unwrap();
    }
    stage_listed_modules(&store.join("node_modules"), &listing["hoist"]).await;
    for entry in listing["store"].as_array().unwrap() {
        let id = entry["id"].as_str().unwrap();
        stage_listed_modules(&store.join(id).join("node_modules"), &entry["node_modules"]).await;
    }
    stage_listed_modules(&nm, &listing["importers"]).await;
    for (member, modules) in listing["members"].as_object().unwrap() {
        stage_listed_modules(&root.join(member).join("node_modules"), modules).await;
    }
    for (dir, pkg) in listing["linkTargets"].as_object().unwrap() {
        stage_pkg_dir(
            &root.join(dir),
            pkg["name"].as_str().unwrap(),
            pkg["version"].as_str().unwrap(),
        )
        .await;
    }
    nm
}

#[cfg(unix)]
fn npm_purl(name: &str, version: &str) -> String {
    format!("pkg:npm/{name}@{version}")
}

/// Every real package dir of a staged listing, keyed by purl: the store
/// copies (`.vlt/<DepID>/node_modules/<name>`) and the non-store link
/// targets (`file:` directory deps, workspace members).
#[cfg(unix)]
fn vlt_real_copies(
    root: &Path,
    listing: &serde_json::Value,
) -> std::collections::BTreeMap<String, Vec<std::path::PathBuf>> {
    let store = root.join("node_modules/.vlt");
    let mut out: std::collections::BTreeMap<String, Vec<std::path::PathBuf>> =
        std::collections::BTreeMap::new();
    for entry in listing["store"].as_array().unwrap() {
        let entry_nm = store
            .join(entry["id"].as_str().unwrap())
            .join("node_modules");
        for (rel, name, version) in listed_packages(&entry["node_modules"]) {
            out.entry(npm_purl(&name, &version))
                .or_default()
                .push(entry_nm.join(rel));
        }
    }
    for (dir, pkg) in listing["linkTargets"].as_object().unwrap() {
        out.entry(npm_purl(
            pkg["name"].as_str().unwrap(),
            pkg["version"].as_str().unwrap(),
        ))
        .or_default()
        .push(root.join(dir));
    }
    out
}

/// The importer-root key an importer link for `purl` is installed under,
/// when its key IS the package name (aliases like `lp-alias` are not).
#[cfg(unix)]
fn vlt_importer_key(listing: &serde_json::Value, root: &Path, purl: &str) -> Option<String> {
    let nm = root.join("node_modules");
    listing["importers"]
        .as_object()
        .unwrap()
        .keys()
        .find(|key| {
            let Ok(text) = std::fs::read_to_string(nm.join(key).join("package.json")) else {
                return false;
            };
            let pkg: serde_json::Value = serde_json::from_str(&text).unwrap();
            let (name, version) = (
                pkg["name"].as_str().unwrap(),
                pkg["version"].as_str().unwrap(),
            );
            name == key.as_str() && npm_purl(name, version) == purl
        })
        .cloned()
}

#[cfg(unix)]
fn canonical(path: &Path) -> std::path::PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Every installed package of every captured era resolves: direct deps at
/// their importer-root link (BFS root-first), transitive-only packages
/// (`ms` under `debug`, the whole git dependency's dev tree) at their store
/// copy, aliases (`lp-alias` → `left-pad@1.1.3`) through the store entry
/// named after the real package, and each resolved path is a real copy of
/// exactly that `name@version`.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_resolves_vlt_store_transitives() {
    for tree in VLT_TREES {
        let tmp = tempfile::tempdir().unwrap();
        let listing = vlt_listing(tree);
        let nm = stage_vlt_tree(tmp.path(), &listing).await;
        let copies = vlt_real_copies(tmp.path(), &listing);
        let purls: Vec<String> = copies.keys().cloned().collect();
        assert!(purls.len() > 200, "{tree}: the capture is the full tree");

        let importer_links: Vec<std::path::PathBuf> = listing["importers"]
            .as_object()
            .unwrap()
            .keys()
            .map(|key| nm.join(key))
            .collect();
        let result = NpmCrawler::new().find_by_purls(&nm, &purls).await.unwrap();
        for purl in &purls {
            let found = result
                .get(purl)
                .unwrap_or_else(|| panic!("{tree}: {purl} must resolve"));
            let mut allowed: Vec<_> = copies[purl].iter().map(|p| canonical(p)).collect();
            let mut resolved = Vec::new();
            for pkg in found {
                let is_link = std::fs::symlink_metadata(&pkg.path)
                    .unwrap()
                    .file_type()
                    .is_symlink();
                assert!(
                    !is_link || importer_links.contains(&pkg.path),
                    "{tree}: {purl} resolved to the dependency link {}",
                    pkg.path.display()
                );
                assert!(
                    allowed.contains(&canonical(&pkg.path)),
                    "{tree}: {purl} resolved to {} which is no copy of it",
                    pkg.path.display()
                );
                resolved.push(canonical(&pkg.path));
            }
            resolved.sort();
            allowed.sort();
            assert_eq!(
                resolved, allowed,
                "{tree}: {purl} resolves to each real copy exactly once; got {found:?}"
            );
            if let Some(key) = vlt_importer_key(&listing, tmp.path(), purl) {
                assert_eq!(
                    found[0].path,
                    nm.join(&key),
                    "{tree}: the importer link wins for {purl}"
                );
            }
        }
        let ms = &result["pkg:npm/ms@2.1.3"];
        assert!(
            ms.iter().any(|p| p
                .path
                .strip_prefix(nm.join(".vlt"))
                .is_ok_and(|rel| rel.to_string_lossy().contains("debug"))),
            "{tree}: the modifier-extra ms entry must resolve; got {ms:?}"
        );
        let tap = &result["pkg:npm/tap@15.2.3"];
        assert_eq!(
            tap.len(),
            1,
            "{tree}: the git entry's link to tap is an edge, not a copy; got {tap:?}"
        );
        let alias = &result["pkg:npm/left-pad@1.1.3"];
        assert_eq!(
            alias[0].path.parent().unwrap().parent().unwrap().parent(),
            Some(nm.join(".vlt").as_path()),
            "{tree}: the alias resolves through its own store entry"
        );
    }
}

/// Scan twin: `crawl_all` inventories every package of every captured era
/// exactly once. Importer links win the `seen` dedup at their importer
/// path, everything else is recorded at its REAL store dir (a dependency
/// link inside another entry never double-counts), and the internal hoist
/// dir never contributes a path.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_inventories_vlt_store_exactly_once() {
    for tree in VLT_TREES {
        let tmp = tempfile::tempdir().unwrap();
        let listing = vlt_listing(tree);
        let nm = stage_vlt_tree(tmp.path(), &listing).await;
        let copies = vlt_real_copies(tmp.path(), &listing);

        let result = NpmCrawler::new().crawl_all(&options_at(tmp.path())).await;
        let mut purls: Vec<&str> = result.iter().map(|p| p.purl.as_str()).collect();
        purls.sort_unstable();
        let before = purls.len();
        purls.dedup();
        assert_eq!(before, purls.len(), "{tree}: every purl once");
        assert_eq!(
            purls,
            copies.keys().map(String::as_str).collect::<Vec<_>>(),
            "{tree}: exactly the installed packages"
        );

        let importer_links: Vec<std::path::PathBuf> = listing["importers"]
            .as_object()
            .unwrap()
            .keys()
            .map(|key| nm.join(key))
            .collect();
        for pkg in &result {
            assert!(
                !pkg.path.starts_with(nm.join(".vlt/node_modules")),
                "{tree}: the hoist dir is never scanned: {}",
                pkg.path.display()
            );
            if importer_links.contains(&pkg.path) {
                continue;
            }
            assert!(
                copies[&pkg.purl].contains(&pkg.path),
                "{tree}: {} must be recorded at a real copy, got {}",
                pkg.purl,
                pkg.path.display()
            );
        }
    }
}

/// Store entries whose DepID carries an extra (a modifier `%3Aroot…` /
/// `~_croot…`, a legacy `ṗ` peer `%E1%B9%97%3A<n>`, a hashed `~peer.<hex>`)
/// decode to their package and resolve for a transitive-only target.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_resolves_vlt_store_entry_with_peer_extra() {
    for tree in VLT_TREES {
        let tmp = tempfile::tempdir().unwrap();
        let listing = vlt_listing(tree);
        let nm = stage_vlt_tree(tmp.path(), &listing).await;
        let delimiter = if listing["lockfileVersion"] == 1 {
            '~'
        } else {
            '·'
        };

        let mut checked = 0;
        for entry in listing["store"].as_array().unwrap() {
            let id = entry["id"].as_str().unwrap();
            if !id.starts_with(delimiter) || id.split(delimiter).count() != 4 {
                continue;
            }
            for (rel, name, version) in listed_packages(&entry["node_modules"]) {
                let purl = npm_purl(&name, &version);
                if vlt_importer_key(&listing, tmp.path(), &purl).is_some() {
                    continue;
                }
                let result = NpmCrawler::new()
                    .find_by_purls(&nm, std::slice::from_ref(&purl))
                    .await
                    .unwrap();
                let want = nm.join(".vlt").join(id).join("node_modules").join(rel);
                assert!(
                    result
                        .get(&purl)
                        .is_some_and(|found| found.iter().any(|p| p.path == want)),
                    "{tree}: {purl} must resolve to {}; got {result:?}",
                    want.display()
                );
                checked += 1;
            }
        }
        assert!(
            checked > 0,
            "{tree}: the capture holds extra-bearing entries"
        );
    }
}

/// git, remote and `file:` tarball store entries (`git~…`, `remote·…`,
/// `file~vendor+ms-2.1.2.tgz`) and a registry-shaped id that does not
/// decode (`%ZZ`) reveal no identity from their names, so they stay
/// probeable and the package inside resolves by its package.json.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_probes_undecodable_vlt_store_entry() {
    for tree in VLT_TREES {
        let tmp = tempfile::tempdir().unwrap();
        let listing = vlt_listing(tree);
        let nm = stage_vlt_tree(tmp.path(), &listing).await;
        let store = nm.join(".vlt");
        let bad = store.join("·npm·wanted%ZZ@1.0.0").join("node_modules");
        stage_pkg_dir(&bad.join("wanted"), "wanted", "1.0.0").await;

        let find = |purl: &'static str| {
            let nm = nm.clone();
            async move {
                NpmCrawler::new()
                    .find_by_purls(&nm, &[purl.to_string()])
                    .await
                    .unwrap()
                    .remove(purl)
                    .unwrap_or_default()
            }
        };
        let remote = find("pkg:npm/left-pad@1.2.0").await;
        assert!(
            remote
                .iter()
                .any(|p| p.path.to_string_lossy().contains("remote")),
            "{tree}: the remote tarball entry must be probed; got {remote:?}"
        );
        let file = find("pkg:npm/ms@2.1.2").await;
        assert!(
            file.iter()
                .any(|p| p.path.to_string_lossy().contains("ms-2.1.2.tgz")),
            "{tree}: the file: tarball entry must be probed; got {file:?}"
        );
        let wanted = find("pkg:npm/wanted@1.0.0").await;
        assert_eq!(
            wanted.iter().map(|p| p.path.clone()).collect::<Vec<_>>(),
            vec![bad.join("wanted")],
            "{tree}: an undecodable id stays probeable"
        );
    }
}

/// Links inside a store entry's `node_modules` are dependency edges, never
/// copies: a git entry and a registry entry both link `tap` and `@s/p`
/// from their real entries, on either side of the real entries in readdir
/// order. An importer link into an undecodable entry already names that
/// entry's copy, so the probe of the entry adds nothing.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_skips_vlt_dependency_links_and_importer_resolved_copies() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".vlt");
    tokio::fs::create_dir_all(&store).await.unwrap();
    tokio::fs::write(nm.join(".vlt-lock.json"), b"{}")
        .await
        .unwrap();
    let tap = store.join("~npm~tap@1.0.0/node_modules/tap");
    stage_pkg_dir(&tap, "tap", "1.0.0").await;
    let scoped = store.join("~npm~@s+p@1.0.0/node_modules/@s/p");
    stage_pkg_dir(&scoped, "@s/p", "1.0.0").await;
    for (id, name) in [("git~github_cx+y~v1.0.0", "y"), ("~npm~zz@1.0.0", "zz")] {
        let entry_nm = store.join(id).join("node_modules");
        stage_pkg_dir(&entry_nm.join(name), name, "1.0.0").await;
        symlink(
            "../../~npm~tap@1.0.0/node_modules/tap",
            entry_nm.join("tap"),
        )
        .unwrap();
        tokio::fs::create_dir_all(entry_nm.join("@s"))
            .await
            .unwrap();
        symlink(
            "../../../~npm~@s+p@1.0.0/node_modules/@s/p",
            entry_nm.join("@s/p"),
        )
        .unwrap();
    }
    symlink(".vlt/git~github_cx+y~v1.0.0/node_modules/y", nm.join("y")).unwrap();
    let remote_id = "remote~https_c++r.example+left-pad-1.2.0.tgz";
    stage_pkg_dir(
        &store.join(remote_id).join("node_modules/left-pad"),
        "left-pad",
        "1.2.0",
    )
    .await;
    symlink(
        format!(".vlt/{remote_id}/node_modules/left-pad"),
        nm.join("left-pad"),
    )
    .unwrap();

    let purls: Vec<String> = [
        "pkg:npm/tap@1.0.0",
        "pkg:npm/@s/p@1.0.0",
        "pkg:npm/zz@1.0.0",
        "pkg:npm/y@1.0.0",
        "pkg:npm/left-pad@1.2.0",
    ]
    .iter()
    .map(|p| p.to_string())
    .collect();
    let result = NpmCrawler::new().find_by_purls(&nm, &purls).await.unwrap();
    let paths = |purl: &str| -> Vec<std::path::PathBuf> {
        result
            .get(purl)
            .map(|found| found.iter().map(|p| p.path.clone()).collect())
            .unwrap_or_default()
    };
    assert_eq!(paths("pkg:npm/tap@1.0.0"), vec![tap]);
    assert_eq!(paths("pkg:npm/@s/p@1.0.0"), vec![scoped]);
    assert_eq!(
        paths("pkg:npm/zz@1.0.0"),
        vec![store.join("~npm~zz@1.0.0/node_modules/zz")]
    );
    assert_eq!(paths("pkg:npm/y@1.0.0"), vec![nm.join("y")]);
    assert_eq!(paths("pkg:npm/left-pad@1.2.0"), vec![nm.join("left-pad")]);
}

/// A git (or remote, `file:`) entry holding a real copy whose package.json
/// says the same `name@version` as a registry copy is an installed copy in
/// its own right: the resolver returns it beside the importer link, while
/// the peer fan-out from the importer link never adds it (it is no peer
/// variant, and the resolver already reports it).
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_returns_same_version_git_copy_as_its_own_primary() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".vlt");
    stage_pkg_dir(
        &store.join("~npm~tap@1.0.0/node_modules/tap"),
        "tap",
        "1.0.0",
    )
    .await;
    let git_copy = store.join("git~github_cz+tap~v1.0.0/node_modules/tap");
    stage_pkg_dir(&git_copy, "tap", "1.0.0").await;
    std::os::unix::fs::symlink(".vlt/~npm~tap@1.0.0/node_modules/tap", nm.join("tap")).unwrap();

    let purl = "pkg:npm/tap@1.0.0".to_string();
    let result = NpmCrawler::new()
        .find_by_purls(&nm, std::slice::from_ref(&purl))
        .await
        .unwrap();
    assert_eq!(
        result[&purl]
            .iter()
            .map(|p| p.path.clone())
            .collect::<Vec<_>>(),
        vec![nm.join("tap"), git_copy]
    );
    assert!(find_store_peer_variant_copies(
        socket_patch_core::utils::repo_root::ReadScope::Workspace,
        &nm.join("tap")
    )
    .await
    .is_empty());
}

/// Only a REAL `node_modules/.vlt` directory is a store: one that links to
/// another tree is never followed, by the resolver or by the scan.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_and_crawl_all_never_follow_a_linked_vlt_store() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    tokio::fs::create_dir_all(&nm).await.unwrap();
    tokio::fs::write(nm.join(".vlt-lock.json"), b"{}")
        .await
        .unwrap();
    let outside = tempfile::tempdir().unwrap();
    stage_pkg_dir(
        &outside.path().join("~npm~x@1.0.0/node_modules/x"),
        "x",
        "1.0.0",
    )
    .await;
    std::os::unix::fs::symlink(outside.path(), nm.join(".vlt")).unwrap();

    let purl = "pkg:npm/x@1.0.0".to_string();
    let result = NpmCrawler::new()
        .find_by_purls(&nm, std::slice::from_ref(&purl))
        .await
        .unwrap();
    assert!(result.is_empty(), "got {result:?}");
    let scanned = NpmCrawler::new().crawl_all(&options_at(tmp.path())).await;
    assert!(!scanned.iter().any(|p| p.purl == purl), "got {scanned:?}");
}

/// What the traversal must never read inside `.vlt`: the hoist dir
/// `node_modules` (links plus real `@scope` dirs, skipped whole even when
/// it holds a `node_modules` of its own), the `vlt.json` file,
/// `.VLT.DELETE.<key>.<DepID>` rollback staging, an entry dir without its
/// own `node_modules`, an entry reached through a link, and an entry's
/// `.bin`. Decoy packages sit in each; none may resolve or be scanned.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_and_crawl_all_skip_vlt_hoist_dir_and_vlt_json_and_delete_staging() {
    let tmp = tempfile::tempdir().unwrap();
    let listing = vlt_listing("1.2.0");
    let nm = stage_vlt_tree(tmp.path(), &listing).await;
    let store = nm.join(".vlt");
    assert!(store.join("vlt.json").is_file());
    assert!(store.join("node_modules/@babel").is_dir());

    stage_pkg_dir(
        &store.join("node_modules/hoist-decoy"),
        "hoist-decoy",
        "9.9.9",
    )
    .await;
    stage_pkg_dir(
        &store.join("node_modules/@babel/scoped-decoy"),
        "@babel/scoped-decoy",
        "9.9.9",
    )
    .await;
    stage_pkg_dir(
        &store.join("node_modules/node_modules/nested-hoist-decoy"),
        "nested-hoist-decoy",
        "9.9.9",
    )
    .await;
    stage_pkg_dir(
        &store.join(".VLT.DELETE.4f2a.~npm~ghost@1.0.0/node_modules/ghost"),
        "ghost",
        "1.0.0",
    )
    .await;
    stage_pkg_dir(&store.join("~npm~bare@1.0.0/bare"), "bare", "1.0.0").await;
    let outside = tempfile::tempdir().unwrap();
    stage_pkg_dir(
        &outside.path().join("node_modules/linked"),
        "linked",
        "1.0.0",
    )
    .await;
    std::os::unix::fs::symlink(outside.path(), store.join("~npm~linked@1.0.0")).unwrap();
    stage_pkg_dir(
        &store.join("~npm~left-pad@1.3.0/node_modules/.bin/bin-decoy"),
        "bin-decoy",
        "9.9.9",
    )
    .await;

    let decoys = [
        "pkg:npm/hoist-decoy@9.9.9",
        "pkg:npm/@babel/scoped-decoy@9.9.9",
        "pkg:npm/nested-hoist-decoy@9.9.9",
        "pkg:npm/ghost@1.0.0",
        "pkg:npm/bare@1.0.0",
        "pkg:npm/linked@1.0.0",
        "pkg:npm/bin-decoy@9.9.9",
    ];
    let purls: Vec<String> = decoys.iter().map(|p| p.to_string()).collect();
    let result = NpmCrawler::new().find_by_purls(&nm, &purls).await.unwrap();
    assert!(result.is_empty(), "no decoy resolves; got {result:?}");

    let scanned = NpmCrawler::new().crawl_all(&options_at(tmp.path())).await;
    for decoy in decoys {
        assert!(
            !scanned.iter().any(|p| p.purl == decoy),
            "{decoy} must not be scanned"
        );
    }
    assert_eq!(
        scanned.len(),
        vlt_real_copies(tmp.path(), &listing).len(),
        "the real packages are still all scanned"
    );
}

/// A vlt workspace (rc.22 capture): the root store is scanned once, and
/// the members' `node_modules` (links only, found by the unchanged
/// workspace walk) add only what the root does not link: the
/// workspace-to-workspace link `@scope/b`.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_inventories_vlt_workspace_root_store_once() {
    let tmp = tempfile::tempdir().unwrap();
    let listing = vlt_listing("1.0.0-rc.22-workspace");
    let nm = stage_vlt_tree(tmp.path(), &listing).await;

    let mut roots = NpmCrawler::new()
        .get_node_modules_paths(&options_at(tmp.path()))
        .await
        .unwrap();
    roots.sort();
    assert_eq!(
        roots,
        vec![
            nm.clone(),
            tmp.path().join("packages/a/node_modules"),
            tmp.path().join("packages/b/node_modules"),
        ]
    );

    let result = NpmCrawler::new().crawl_all(&options_at(tmp.path())).await;
    let mut purls: Vec<&str> = result.iter().map(|p| p.purl.as_str()).collect();
    purls.sort_unstable();
    let copies = vlt_real_copies(tmp.path(), &listing);
    assert_eq!(purls, copies.keys().map(String::as_str).collect::<Vec<_>>());
    let b = result
        .iter()
        .find(|p| p.purl == "pkg:npm/@scope/b@1.0.0")
        .unwrap();
    assert_eq!(b.path, tmp.path().join("packages/a/node_modules/@scope/b"));
    let react17 = result
        .iter()
        .find(|p| p.purl == "pkg:npm/react@17.0.2")
        .unwrap();
    assert_eq!(
        react17.path,
        nm.join(".vlt/~npm~react@17.0.2/node_modules/react"),
        "store copies are scanned once, from the root store"
    );
}

/// The apply fixture shared by the store fan-out tests: one patched file
/// `package/index.js` (ORIGINAL -> PATCHED) and the blobs to apply and
/// roll it back.
struct IndexJsPatch {
    files: HashMap<String, PatchFileInfo>,
    blobs: PathBuf,
}

const ORIGINAL: &[u8] = b"module.exports = 'vulnerable';\n";
const PATCHED: &[u8] = b"module.exports = 'fixed';\n";

async fn index_js_patch(root: &Path) -> IndexJsPatch {
    let before_hash = compute_git_sha256_from_bytes(ORIGINAL);
    let after_hash = compute_git_sha256_from_bytes(PATCHED);
    let blobs = root.join("blobs");
    tokio::fs::create_dir_all(&blobs).await.unwrap();
    tokio::fs::write(blobs.join(&after_hash), PATCHED)
        .await
        .unwrap();
    tokio::fs::write(blobs.join(&before_hash), ORIGINAL)
        .await
        .unwrap();
    let files = HashMap::from([(
        "package/index.js".to_string(),
        PatchFileInfo {
            before_hash,
            after_hash,
            mode: None,
        },
    )]);
    IndexJsPatch { files, blobs }
}

/// Apply `patch` to `primary` and its store twins under the Warn policy.
async fn apply_index_js(
    purl: &str,
    primary: &Path,
    patch: &IndexJsPatch,
) -> socket_patch_core::patch::apply::ApplyResult {
    let sources = PatchSources {
        blobs_path: &patch.blobs,
        mem_blobs: None,
    };
    apply_package_patch(
        socket_patch_core::utils::repo_root::ReadScope::Workspace,
        purl,
        primary,
        &patch.files,
        &sources,
        false,
        MismatchPolicy::Warn,
    )
    .await
}

/// Every physical store copy of one `name@version` is patched and rolled
/// back from a single primary: the rc.22 capture's real `~peer.2` /
/// `~peer.3` entries of use-sync-external-store (primary = the member's
/// link), a legacy-era `··left-pad@1.3.0` / `·npm·left-pad@1.3.0` pair
/// (vlt #1328), and a modifier twin of `ms@2.1.3` beside the captured
/// `~_croot…` entry. Every copy hardlinks one "global store" file, which
/// must never change (copy-on-write per copy).
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn apply_and_rollback_reach_every_vlt_variant_copy() {
    use socket_patch_core::patch::rollback::rollback_package_patch;

    struct Case {
        tree: &'static str,
        purl: &'static str,
        name: &'static str,
        primary: &'static str,
        twins: &'static [&'static str],
    }
    let cases = [
        Case {
            tree: "1.0.0-rc.22-workspace",
            purl: "pkg:npm/use-sync-external-store@1.2.0",
            name: "use-sync-external-store",
            primary: "packages/a/node_modules/use-sync-external-store",
            twins: &[],
        },
        Case {
            tree: "0.0.0-32",
            purl: "pkg:npm/left-pad@1.3.0",
            name: "left-pad",
            primary: "node_modules/left-pad",
            twins: &["·npm·left-pad@1.3.0"],
        },
        Case {
            tree: "1.2.0",
            purl: "pkg:npm/ms@2.1.3",
            name: "ms",
            primary: "node_modules/.vlt/~npm~ms@2.1.3~_croot_s_g_s#debug_s_g_s#ms/node_modules/ms",
            twins: &["~npm~ms@2.1.3"],
        },
    ];
    for case in cases {
        let tmp = tempfile::tempdir().unwrap();
        let listing = vlt_listing(case.tree);
        let nm = stage_vlt_tree(tmp.path(), &listing).await;
        let version = case.purl.rsplit_once('@').unwrap().1;
        for twin in case.twins {
            stage_pkg_dir(
                &nm.join(".vlt")
                    .join(twin)
                    .join("node_modules")
                    .join(case.name),
                case.name,
                version,
            )
            .await;
        }
        let copies = vlt_real_copies(tmp.path(), &listing)[case.purl].clone();
        let mut copies: Vec<_> = copies
            .into_iter()
            .chain(
                case.twins
                    .iter()
                    .map(|t| nm.join(".vlt").join(t).join("node_modules").join(case.name)),
            )
            .collect();
        copies.retain(|c| c.starts_with(nm.join(".vlt")));
        assert!(copies.len() >= 2, "{}: several copies", case.tree);

        let cas = tmp.path().join("cas-index.js");
        tokio::fs::write(&cas, ORIGINAL).await.unwrap();
        for copy in &copies {
            std::fs::hard_link(&cas, copy.join("index.js")).unwrap();
        }
        let patch = index_js_patch(tmp.path()).await;
        let primary = tmp.path().join(case.primary);
        assert!(primary.join("package.json").is_file(), "{}", case.tree);

        let result = apply_index_js(case.purl, &primary, &patch).await;
        assert!(result.success, "{}: {:?}", case.tree, result.error);
        for copy in &copies {
            assert_eq!(
                tokio::fs::read(copy.join("index.js")).await.unwrap(),
                PATCHED,
                "{}: every store copy is patched ({})",
                case.tree,
                copy.display()
            );
        }
        assert_eq!(tokio::fs::read(&cas).await.unwrap(), ORIGINAL);

        let rb = rollback_package_patch(
            socket_patch_core::utils::repo_root::ReadScope::Workspace,
            case.purl,
            &primary,
            &patch.files,
            &patch.blobs,
            false,
        )
        .await;
        assert!(rb.success, "{}: {:?}", case.tree, rb.error);
        for copy in &copies {
            assert_eq!(
                tokio::fs::read(copy.join("index.js")).await.unwrap(),
                ORIGINAL,
                "{}: every store copy is restored ({})",
                case.tree,
                copy.display()
            );
        }
        assert_eq!(tokio::fs::read(&cas).await.unwrap(), ORIGINAL);
    }
}

/// Healing half: an earlier single-copy apply left the `~peer.2` primary
/// patched and the `~peer.3` twin vulnerable. The rerun reports the primary
/// AlreadyPatched and must still patch the twin.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn apply_heals_unpatched_vlt_twin_when_primary_already_patched() {
    let tmp = tempfile::tempdir().unwrap();
    let listing = vlt_listing("1.0.0-rc.22-workspace");
    let nm = stage_vlt_tree(tmp.path(), &listing).await;
    let store = nm.join(".vlt");
    let primary_copy = store
        .join("~npm~use-sync-external-store@1.2.0~peer.2/node_modules/use-sync-external-store");
    let twin = store
        .join("~npm~use-sync-external-store@1.2.0~peer.3/node_modules/use-sync-external-store");
    tokio::fs::write(primary_copy.join("index.js"), PATCHED)
        .await
        .unwrap();
    tokio::fs::write(twin.join("index.js"), ORIGINAL)
        .await
        .unwrap();
    let patch = index_js_patch(tmp.path()).await;

    let result = apply_index_js(
        "pkg:npm/use-sync-external-store@1.2.0",
        &tmp.path()
            .join("packages/a/node_modules/use-sync-external-store"),
        &patch,
    )
    .await;
    assert!(result.success, "{:?}", result.error);
    assert_eq!(
        tokio::fs::read(twin.join("index.js")).await.unwrap(),
        PATCHED,
        "an AlreadyPatched primary must not mask a still-vulnerable twin"
    );
}

// ── store walkers: skip and fallback regions ─────────────────────────
//
// The skip/fallback regions of the store walkers
// (`collect_nested_node_modules`, `collect_nested_store_entries`,
// `gather_scoped_packages`) and every reject/fallback gate of
// `find_store_peer_variant_copies` (pnpm and vlt stores). Each test stages
// the on-disk shape that reaches its region and asserts resolver/scan
// output.

// ── plain-FILE store markers at a node_modules root ────────────

/// A stray plain FILE named `.pnpm` or `.registry.npmjs.org` at a
/// `node_modules` root (trivially stageable; real trees carry such junk)
/// must be skipped by BOTH walks — the resolver's nested-nm BFS and the
/// scan pass — without erroring out and without being mistaken for a
/// virtual store.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_and_crawl_all_skip_plain_file_store_markers() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    stage_npm_pkg(&nm, "foo", "1.0.0").await;
    // Plain files where the store DIRS would live.
    tokio::fs::write(nm.join(".pnpm"), b"junk").await.unwrap();
    tokio::fs::write(nm.join(".registry.npmjs.org"), b"junk")
        .await
        .unwrap();

    // Resolver walk: foo resolves at the root, the marker files are
    // skipped (no error, no phantom copies).
    let crawler = NpmCrawler::new();
    let purls = vec!["pkg:npm/foo@1.0.0".to_string()];
    let result = crawler.find_by_purls(&nm, &purls).await.unwrap();
    assert_eq!(result.len(), 1, "only foo resolves; got {result:?}");
    let copies = result.get("pkg:npm/foo@1.0.0").unwrap();
    assert_eq!(copies.len(), 1, "exactly one physical copy of foo");
    assert_eq!(copies[0].path, nm.join("foo"));

    // Scan walk: exactly one package inventoried.
    let packages = crawler.crawl_all(&options_at(tmp.path())).await;
    assert_eq!(
        packages.len(),
        1,
        "marker files must not add or hide packages; got {:?}",
        packages.iter().map(|p| p.purl.as_str()).collect::<Vec<_>>()
    );
    assert_eq!(packages[0].purl, "pkg:npm/foo@1.0.0");
    assert_eq!(packages[0].path, nm.join("foo"));
}

// ── stray entries inside a `@scope` dir during the nested-nm BFS ─

/// The resolver's nested-node_modules walk descends `@scope/<pkg>` dirs
/// looking for deeper `node_modules`. Hidden entries (`.DS_Store`-style
/// junk is ubiquitous inside scope dirs on macOS) and plain files inside
/// the `@scope` dir must be skipped without breaking or polluting the
/// walk — the target below the real scoped package must still resolve.
#[tokio::test]
#[serial_test::parallel]
async fn find_by_purls_ignores_stray_entries_in_scope_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    stage_npm_pkg(&nm, "@scope/pkg", "1.0.0").await;
    // The target lives ONLY inside the scoped package's nested
    // node_modules, so resolving it forces the walk through @scope.
    stage_npm_pkg(&nm.join("@scope/pkg/node_modules"), "leaf", "2.0.0").await;
    // Stray entries inside the @scope dir itself: a hidden dir and a
    // plain file.
    tokio::fs::create_dir_all(nm.join("@scope/.cache"))
        .await
        .unwrap();
    tokio::fs::write(nm.join("@scope/notes.txt"), b"junk")
        .await
        .unwrap();

    let crawler = NpmCrawler::new();
    let purls = vec![
        "pkg:npm/leaf@2.0.0".to_string(),
        "pkg:npm/@scope/pkg@1.0.0".to_string(),
    ];
    let result = crawler.find_by_purls(&nm, &purls).await.unwrap();

    assert_eq!(result.len(), 2, "both packages resolve; got {result:?}");
    assert_eq!(
        result.get("pkg:npm/leaf@2.0.0").unwrap()[0].path,
        nm.join("@scope/pkg/node_modules/leaf"),
        "leaf resolves only by descending @scope/pkg's nested node_modules"
    );
    assert_eq!(
        result.get("pkg:npm/@scope/pkg@1.0.0").unwrap()[0].path,
        nm.join("@scope/pkg")
    );
}

// ── scoped root-linked pnpm direct dep: dedup + no symlink descend ─

/// Scoped twin of the unscoped `identity_seen` dedup: a SCOPED pnpm
/// direct dep is root-linked (`node_modules/@scope/leaf` → store copy),
/// so the importer pass inventories it first and the store pass must
/// skip the redundant re-read — while STILL descending the store copy,
/// because a bundled dep is a real dir physically present only there.
/// The importer pass must inventory the symlinked scoped package without
/// descending through the symlink (descending would surface the bundled
/// dep at its symlink-relative path instead of its physical store home).
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_dedups_scoped_root_linked_pnpm_direct_dep_and_skips_symlink_descend() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".pnpm");

    // Store copy of the scoped package…
    stage_npm_pkg(
        &store.join("@scope+leaf@2.0.0").join("node_modules"),
        "@scope/leaf",
        "2.0.0",
    )
    .await;
    let store_leaf = store.join("@scope+leaf@2.0.0/node_modules/@scope/leaf");
    // …with a bundled dep as a REAL dir below it (its only physical home).
    stage_npm_pkg(&store_leaf.join("node_modules"), "bundled", "1.0.0").await;

    // Importer root: the scoped direct dep is a symlink into the store.
    tokio::fs::create_dir_all(nm.join("@scope")).await.unwrap();
    symlink(&store_leaf, nm.join("@scope/leaf")).unwrap();

    let crawler = NpmCrawler::new();
    let result = crawler.crawl_all(&options_at(tmp.path())).await;

    let purls: Vec<&str> = result.iter().map(|p| p.purl.as_str()).collect();
    assert_eq!(
        result.len(),
        2,
        "exactly @scope/leaf (once) + bundled; got {purls:?}"
    );
    let leaf_copies: Vec<_> = result
        .iter()
        .filter(|p| p.purl == "pkg:npm/@scope/leaf@2.0.0")
        .collect();
    assert_eq!(
        leaf_copies.len(),
        1,
        "the root-linked scoped dep must be inventoried exactly once"
    );
    assert_eq!(
        leaf_copies[0].path,
        nm.join("@scope/leaf"),
        "the importer-root path wins over the store copy"
    );
    let bundled = result
        .iter()
        .find(|p| p.purl == "pkg:npm/bundled@1.0.0")
        .unwrap_or_else(|| panic!("bundled dep must be inventoried; got {purls:?}"));
    assert_eq!(
        bundled.path,
        store_leaf.join("node_modules/bundled"),
        "bundled dep surfaces at its physical store home — reached by \
         descending the store entry (dedup skip must not stop the \
         descent), never through the importer symlink"
    );
}

// ── find_store_peer_variant_copies: pnpm probe gates ────────────

/// All four reject/fallback gates of the peer-variant store probe, in one
/// staged store:
/// - an UNDECODABLE entry name stays probeable and its real matching copy
///   IS returned (a regression here silently skips a physical copy,
///   leaving a live vulnerable file after apply reports success);
/// - an entry whose candidate dir is absent is skipped;
/// - a candidate that is a SYMLINK to another entry's copy is skipped
///   (that copy is already yielded via its own entry — no double count);
/// - an imposter whose package.json disagrees with the decoded name is
///   rejected by the authority probe.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_store_peer_variant_copies_probe_gates() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".pnpm");

    // (a) The primary peer-variant copy.
    stage_npm_pkg(
        &store.join("foo@1.0.0(react@17.0.2)").join("node_modules"),
        "foo",
        "1.0.0",
    )
    .await;
    let primary = store.join("foo@1.0.0(react@17.0.2)/node_modules/foo");

    // (b) A real twin under another peer combination — must be returned.
    stage_npm_pkg(
        &store.join("foo@1.0.0(react@18.2.0)").join("node_modules"),
        "foo",
        "1.0.0",
    )
    .await;
    let twin = store.join("foo@1.0.0(react@18.2.0)/node_modules/foo");

    // (c) An UNDECODABLE entry name (`_` reads as a legacy peer suffix,
    // so decode yields None) holding a real matching copy — must be
    // returned: undecodable stays probeable.
    stage_npm_pkg(
        &store.join("foo_bar@1.0.0").join("node_modules"),
        "foo",
        "1.0.0",
    )
    .await;
    let undecodable_copy = store.join("foo_bar@1.0.0/node_modules/foo");

    // (d) A matching-decoded entry whose node_modules holds no `foo` dir.
    tokio::fs::create_dir_all(store.join("foo@1.0.0(vue@3.2.0)").join("node_modules"))
        .await
        .unwrap();

    // (e) A matching-decoded entry whose `foo` is a SYMLINK to twin (b).
    let sym_nm = store.join("foo@1.0.0(sym@1.0.0)").join("node_modules");
    tokio::fs::create_dir_all(&sym_nm).await.unwrap();
    symlink(&twin, sym_nm.join("foo")).unwrap();

    // (f) An imposter: the entry NAME decodes to foo@1.0.0 (passes the
    // advertisement filter) but the package.json inside says 1.0.1.
    stage_npm_pkg(
        &store.join("foo@1.0.0(baz@1.0.0)").join("node_modules"),
        "foo",
        "1.0.1",
    )
    .await;

    let copies = find_store_peer_variant_copies(
        socket_patch_core::utils::repo_root::ReadScope::Workspace,
        &primary,
    )
    .await;

    let got: std::collections::HashSet<_> = copies.iter().cloned().collect();
    let want: std::collections::HashSet<_> = [twin.clone(), undecodable_copy.clone()]
        .into_iter()
        .collect();
    assert_eq!(
        got, want,
        "exactly the real twin and the undecodable-entry copy — no \
         primary, no symlink duplicate, no absent candidate, no imposter"
    );
}

/// Fail-safe gate: when the PRIMARY's package.json is unreadable there is
/// no safe way to identify twins, so NONE are reported — even though a
/// perfectly probeable twin exists in the store (the primary itself is
/// still handled by the caller).
#[tokio::test]
#[serial_test::parallel]
async fn find_store_peer_variant_copies_unreadable_primary_returns_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".pnpm");

    // Primary: a bare dir with NO package.json.
    let primary = store.join("foo@1.0.0(react@17.0.2)/node_modules/foo");
    tokio::fs::create_dir_all(&primary).await.unwrap();

    // A fully-formed twin that WOULD match if the primary were readable.
    stage_npm_pkg(
        &store.join("foo@1.0.0(react@18.2.0)").join("node_modules"),
        "foo",
        "1.0.0",
    )
    .await;

    let copies = find_store_peer_variant_copies(
        socket_patch_core::utils::repo_root::ReadScope::Workspace,
        &primary,
    )
    .await;
    assert!(
        copies.is_empty(),
        "unreadable primary identity ⇒ no twins reported; got {copies:?}"
    );
}

// ── find_store_peer_variant_copies: vlt probe gates ─────────────

/// vlt's fan-out from a workspace member's link: the store lives beside
/// the ROOT `node_modules`, reachable only on the link's canonical chain.
/// Real copies whose DepID decodes to the primary's `name@version` are
/// returned (a `~peer.<n>` twin); a git dependency of the same
/// `name@version` is never a variant (the resolver reports it as a primary
/// of its own), and a store entry reached through a link is not a store
/// entry.
#[cfg(unix)]
#[tokio::test]
#[serial_test::parallel]
async fn find_store_peer_variant_copies_vlt_member_link_and_git_copy() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("node_modules").join(".vlt");
    let entry = |id: &str| store.join(id).join("node_modules");
    stage_npm_pkg(&entry("~npm~foo@1.0.0~peer.2"), "foo", "1.0.0").await;
    stage_npm_pkg(&entry("~npm~foo@1.0.0~peer.3"), "foo", "1.0.0").await;
    stage_npm_pkg(&entry("git~github_cu+foo~v1.0.0"), "foo", "1.0.0").await;
    let elsewhere = tempfile::tempdir().unwrap();
    stage_npm_pkg(&elsewhere.path().join("node_modules"), "foo", "1.0.0").await;
    symlink(elsewhere.path(), store.join("~npm~foo@1.0.0~peer.4")).unwrap();

    let member_nm = tmp.path().join("packages/a/node_modules");
    tokio::fs::create_dir_all(&member_nm).await.unwrap();
    symlink(
        "../../../node_modules/.vlt/~npm~foo@1.0.0~peer.2/node_modules/foo",
        member_nm.join("foo"),
    )
    .unwrap();

    let copies = find_store_peer_variant_copies(
        socket_patch_core::utils::repo_root::ReadScope::Workspace,
        &member_nm.join("foo"),
    )
    .await;
    assert_eq!(
        copies
            .iter()
            .map(|p| std::fs::canonicalize(p).unwrap())
            .collect::<Vec<_>>(),
        vec![std::fs::canonicalize(entry("~npm~foo@1.0.0~peer.3").join("foo")).unwrap()],
        "exactly the peer twin; got {copies:?}"
    );
}

/// Fail-safe gate on the vlt side too: an unreadable primary identity
/// reports no twins.
#[tokio::test]
#[serial_test::parallel]
async fn find_store_peer_variant_copies_vlt_unreadable_primary_returns_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("node_modules").join(".vlt");
    let primary = store.join("~npm~foo@1.0.0~peer.2/node_modules/foo");
    tokio::fs::create_dir_all(&primary).await.unwrap();
    stage_npm_pkg(
        &store.join("~npm~foo@1.0.0~peer.3").join("node_modules"),
        "foo",
        "1.0.0",
    )
    .await;
    assert!(find_store_peer_variant_copies(
        socket_patch_core::utils::repo_root::ReadScope::Workspace,
        &primary
    )
    .await
    .is_empty());
}

// ── pnpm<=3 legacy store: stray node_modules + depth-1 home ────

/// Two edge shapes of the nested legacy-store walk:
/// - a stray `node_modules` child inside the store host belongs to a
///   parent entry, never a name/version coordinate — a decoy package
///   staged below it must NOT be inventoried;
/// - a depth-1 package home (`<host>/<pkg>/node_modules/<pkg>`) has no
///   `/` in its host-relative path, so the raw component becomes an
///   undecodable-but-probed entry name and the package IS inventoried.
#[tokio::test]
#[serial_test::parallel]
async fn crawl_all_legacy_store_skips_stray_node_modules_and_probes_depth1_home() {
    let tmp = tempfile::tempdir().unwrap();
    let nm = tmp.path().join("node_modules");
    let store = nm.join(".registry.npmjs.org");

    // Normal legacy shape: <name>/<version>/node_modules/<name>.
    stage_npm_pkg(&store.join("mkdirp/0.5.5/node_modules"), "mkdirp", "0.5.5").await;
    // Depth-1 home: <name>/node_modules/<name> (no version dir).
    stage_npm_pkg(&store.join("directpkg/node_modules"), "directpkg", "3.0.0").await;
    // Stray node_modules child of the host, shaped like a package home so
    // a skip regression would surface the decoy in the inventory.
    stage_npm_pkg(
        &store.join("node_modules/decoy/9.9.9/node_modules"),
        "decoy",
        "9.9.9",
    )
    .await;

    let crawler = NpmCrawler::new();
    let result = crawler.crawl_all(&options_at(tmp.path())).await;

    let purls: Vec<&str> = result.iter().map(|p| p.purl.as_str()).collect();
    assert_eq!(
        result.len(),
        2,
        "exactly mkdirp + directpkg, decoy stays out; got {purls:?}"
    );
    let by_purl = |purl: &str| {
        result
            .iter()
            .find(|p| p.purl == purl)
            .unwrap_or_else(|| panic!("{purl} must be inventoried; got {purls:?}"))
    };
    assert_eq!(
        by_purl("pkg:npm/mkdirp@0.5.5").path,
        store.join("mkdirp/0.5.5/node_modules/mkdirp")
    );
    assert_eq!(
        by_purl("pkg:npm/directpkg@3.0.0").path,
        store.join("directpkg/node_modules/directpkg"),
        "a depth-1 package home must be probed (undecodable entry name)"
    );
    assert!(
        !purls.contains(&"pkg:npm/decoy@9.9.9"),
        "a stray node_modules child of the store host must be skipped"
    );
}

// ── peer-variant twin copy failures in apply_package_patch ───────────
//
// The fail-closed half of the twin-healing tests above: a store copy that
// cannot be patched must flip the whole result to failure with a "store
// copy ... failed to patch: ..." note, never report the CVE fixed while a
// physical twin stays divergent. Also the copy-on-write guard for
// hardlinked store files.

/// Stage one store entry `<store>/<entry>/node_modules/foo` (foo@1.0.0)
/// with, when `index_content` is `Some`, an `index.js`. Returns the
/// staged package root.
async fn stage_store_entry(store: &Path, entry: &str, index_content: Option<&[u8]>) -> PathBuf {
    let nm = store.join(entry).join("node_modules");
    stage_npm_pkg(&nm, "foo", "1.0.0").await;
    let pkg = nm.join("foo");
    if let Some(content) = index_content {
        tokio::fs::write(pkg.join("index.js"), content)
            .await
            .unwrap();
    }
    pkg
}

/// Apply the shared `package/index.js` patch to foo@1.0.0 at `primary`.
async fn apply_foo(root: &Path, primary: &Path) -> socket_patch_core::patch::apply::ApplyResult {
    apply_index_js("pkg:npm/foo@1.0.0", primary, &index_js_patch(root).await).await
}

/// Fail-closed invariant: after the primary store copy patches cleanly, a
/// peer-variant twin whose pre-existing file is MISSING (a hard error
/// under Warn) must flip the whole result to failure and surface the
/// aggregated "store copy ... failed to patch" note — never claim
/// the CVE fixed with a divergent twin left behind.
#[tokio::test]
#[serial_test::parallel]
async fn pnpm_twin_copy_failure_fails_whole_apply_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("node_modules").join(".pnpm");

    let primary = stage_store_entry(&store, "foo@1.0.0(react@17.0.2)", Some(ORIGINAL)).await;
    // Twin advertises the same foo@1.0.0 but is missing its pre-existing
    // index.js — the copy apply fails with NotFound.
    let twin = stage_store_entry(&store, "foo@1.0.0(react@18.2.0)", None).await;

    let result = apply_foo(tmp.path(), &primary).await;

    assert!(
        !result.success,
        "a failed twin copy must fail the whole apply (got success; error: {:?})",
        result.error
    );
    let err = result.error.as_deref().expect("aggregated error present");
    assert!(
        err.contains("store copy"),
        "error must carry the store-copy note: {err}"
    );
    assert!(
        err.contains("react@18.2.0"),
        "error must name the failing twin's path: {err}"
    );
    assert!(
        err.contains("File not found"),
        "error must carry the copy's underlying failure: {err}"
    );

    // Fail-closed does NOT roll back the primary: its bytes stay patched
    // and its per-file records are what the envelope carries.
    assert_eq!(
        tokio::fs::read(primary.join("index.js")).await.unwrap(),
        PATCHED,
        "primary copy stays patched"
    );
    assert_eq!(
        result.files_patched,
        vec!["package/index.js".to_string()],
        "the primary's per-file records are preserved"
    );
    // The twin is still missing its file — nothing was fabricated there.
    assert!(!twin.join("index.js").exists());
}

/// Two failing twins: the second note must be CONCATENATED onto the first
/// (`"...; store copy ..."`), naming both twin paths.
#[tokio::test]
#[serial_test::parallel]
async fn pnpm_multiple_twin_copy_failures_aggregate_with_semicolon() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("node_modules").join(".pnpm");

    let primary = stage_store_entry(&store, "foo@1.0.0(react@17.0.2)", Some(ORIGINAL)).await;
    stage_store_entry(&store, "foo@1.0.0(react@18.2.0)", None).await;
    stage_store_entry(&store, "foo@1.0.0(react@19.0.0)", None).await;

    let result = apply_foo(tmp.path(), &primary).await;

    assert!(!result.success, "two failed twins must fail the apply");
    let err = result.error.as_deref().expect("aggregated error present");
    assert!(
        err.contains("; store copy"),
        "second failure must be joined onto the first with '; ': {err}"
    );
    assert!(
        err.contains("react@18.2.0") && err.contains("react@19.0.0"),
        "error must name BOTH failing twins: {err}"
    );
    // Primary still patched; fail-closed, not rolled back.
    assert_eq!(
        tokio::fs::read(primary.join("index.js")).await.unwrap(),
        PATCHED
    );
}

/// The vlt twin of the fail-closed invariant: a `~peer.3` copy that cannot
/// be patched fails the whole apply, naming that copy.
#[tokio::test]
#[serial_test::parallel]
async fn vlt_twin_copy_failure_fails_whole_apply_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("node_modules").join(".vlt");

    let primary = stage_store_entry(&store, "~npm~foo@1.0.0~peer.2", Some(ORIGINAL)).await;
    let twin = stage_store_entry(&store, "~npm~foo@1.0.0~peer.3", None).await;

    let result = apply_foo(tmp.path(), &primary).await;

    assert!(!result.success, "error: {:?}", result.error);
    let err = result.error.as_deref().expect("aggregated error present");
    assert!(
        err.starts_with("store copy ") && err.contains("~peer.3"),
        "the note names the failing vlt copy: {err}"
    );
    assert_eq!(
        tokio::fs::read(primary.join("index.js")).await.unwrap(),
        PATCHED
    );
    assert!(!twin.join("index.js").exists());
}

/// Copy-on-write security invariant (vlt 1.2.0 hardlinks store files from
/// `<cache>/store/v1/<hex>/` on Linux): patching a target that shares its
/// inode with the machine-wide cache must replace the target's directory
/// entry and never write through the shared inode. The cache link keeps
/// its bytes and its inode; the target ends up on a private inode. Any
/// in-place write (open for write, truncate, append, chmod before the
/// rename) fails this test.
#[tokio::test]
#[serial_test::parallel]
async fn apply_breaks_hardlink_to_shared_store_file() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("node_modules").join(".vlt");
    let primary = stage_store_entry(&store, "~npm~foo@1.0.0", None).await;
    let cache = tmp.path().join("cache/store/v1/0a1b2c/index.js");
    tokio::fs::create_dir_all(cache.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&cache, ORIGINAL).await.unwrap();
    std::fs::hard_link(&cache, primary.join("index.js")).unwrap();
    #[cfg(unix)]
    let (cache_ino, cache_mode) = {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::metadata(&cache).unwrap();
        assert_eq!(meta.nlink(), 2, "precondition: the target is a hardlink");
        (meta.ino(), meta.mode())
    };

    let result = apply_foo(tmp.path(), &primary).await;
    assert!(result.success, "{:?}", result.error);

    assert_eq!(
        tokio::fs::read(primary.join("index.js")).await.unwrap(),
        PATCHED
    );
    assert_eq!(
        tokio::fs::read(&cache).await.unwrap(),
        ORIGINAL,
        "the shared store file must never be written through"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let cache_meta = std::fs::metadata(&cache).unwrap();
        let target_meta = std::fs::metadata(primary.join("index.js")).unwrap();
        assert_eq!(cache_meta.ino(), cache_ino, "the cache keeps its inode");
        assert_eq!(cache_meta.mode(), cache_mode, "the cache keeps its mode");
        assert_eq!(
            cache_meta.nlink(),
            1,
            "the target no longer links the cache"
        );
        assert_ne!(
            target_meta.ino(),
            cache_ino,
            "the target is a private inode"
        );
        assert_eq!(target_meta.nlink(), 1);
    }
}

// ── Deno's npm cache (#444) ────────────────────────────────────

/// Stage a package in Deno's npm cache layout:
/// `<registry>/<name>/<dir>/package.json`, where `<dir>` is the version
/// (or `<version>_<n>` for a peer-dependency copy). `name` may include a
/// `@scope/` prefix.
async fn stage_deno_npm_pkg(registry: &Path, name: &str, dir: &str, version: &str) -> PathBuf {
    let pkg_dir = registry.join(name).join(dir);
    tokio::fs::create_dir_all(&pkg_dir).await.unwrap();
    let pkg_json = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
    tokio::fs::write(pkg_dir.join("package.json"), pkg_json)
        .await
        .unwrap();
    tokio::fs::write(registry.join(name).join("registry.json"), "{}")
        .await
        .unwrap();
    pkg_dir
}

/// The copy each purl resolves to, as paths.
fn found_paths(
    found: &HashMap<String, Vec<socket_patch_core::crawlers::types::CrawledPackage>>,
    purl: &str,
) -> Vec<PathBuf> {
    found
        .get(purl)
        .map(|copies| copies.iter().map(|c| c.path.clone()).collect())
        .unwrap_or_default()
}

/// #444: a `--global-prefix` naming Deno's npm cache registry dir
/// (`$DENO_DIR/npm/registry.npmjs.org`) is read in Deno's
/// `<name>/<version>` layout, not as a `node_modules` tree, so the scan
/// finds the packages `deno install -g` tools run.
#[tokio::test]
#[serial_test::parallel]
async fn deno_npm_cache_prefix_crawls_name_version_layout() {
    let tmp = tempfile::tempdir().unwrap();
    let registry = tmp.path().join("npm").join("registry.npmjs.org");
    stage_deno_npm_pkg(&registry, "is-odd", "3.0.1", "3.0.1").await;
    stage_deno_npm_pkg(&registry, "is-number", "6.0.0", "6.0.0").await;
    stage_deno_npm_pkg(&registry, "@types/node", "20.0.0", "20.0.0").await;

    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: false,
        global_prefix: Some(registry.clone()),
    };
    let mut purls: Vec<String> =
        NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
            .crawl_all(&opts)
            .await
            .into_iter()
            .map(|p| p.purl)
            .collect();
    purls.sort();
    assert_eq!(
        purls,
        vec![
            "pkg:npm/@types/node@20.0.0",
            "pkg:npm/is-number@6.0.0",
            "pkg:npm/is-odd@3.0.1",
        ]
    );
}

/// #444: apply / rollback / vex resolve a purl in Deno's npm cache to its
/// `<name>/<version>` dir, plus every `<version>_<n>` peer-dependency copy
/// Deno made of it, and to nothing whose package.json says otherwise.
#[tokio::test]
#[serial_test::parallel]
async fn deno_npm_cache_find_by_purls_returns_every_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let registry = tmp.path().join("npm").join("registry.npmjs.org");
    let plain = stage_deno_npm_pkg(&registry, "is-odd", "3.0.1", "3.0.1").await;
    let copy = stage_deno_npm_pkg(&registry, "is-odd", "3.0.1_1", "3.0.1").await;
    stage_deno_npm_pkg(&registry, "is-odd", "3.0.10", "3.0.10").await;
    let scoped = stage_deno_npm_pkg(&registry, "@types/node", "20.0.0", "20.0.0").await;
    // A dir spelled like the version whose package.json disagrees is not it.
    stage_deno_npm_pkg(&registry, "left-pad", "1.3.0", "9.9.9").await;

    let purls = vec![
        "pkg:npm/is-odd@3.0.1".to_string(),
        "pkg:npm/%40types/node@20.0.0".to_string(),
        "pkg:npm/left-pad@1.3.0".to_string(),
        "pkg:npm/absent@1.0.0".to_string(),
    ];
    let found = NpmCrawler::new()
        .find_by_purls(&registry, &purls)
        .await
        .unwrap();
    assert_eq!(
        found_paths(&found, "pkg:npm/is-odd@3.0.1"),
        vec![plain, copy]
    );
    assert_eq!(
        found_paths(&found, "pkg:npm/%40types/node@20.0.0"),
        vec![scoped]
    );
    assert!(found_paths(&found, "pkg:npm/left-pad@1.3.0").is_empty());
    assert!(found_paths(&found, "pkg:npm/absent@1.0.0").is_empty());
}

/// #444: a traversal purl never escapes Deno's npm cache root.
#[tokio::test]
#[serial_test::parallel]
async fn deno_npm_cache_find_by_purls_rejects_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let registry = tmp.path().join("npm").join("registry.npmjs.org");
    stage_deno_npm_pkg(&registry, "is-odd", "3.0.1", "3.0.1").await;
    stage_deno_npm_pkg(tmp.path(), "evil", "1.0.0", "1.0.0").await;

    let purls = vec!["pkg:npm/..%2F..%2Fevil@1.0.0".to_string()];
    let found = NpmCrawler::new()
        .find_by_purls(&registry, &purls)
        .await
        .unwrap();
    assert!(found.values().all(|copies| copies.is_empty()), "{found:?}");
}

/// #444: `-g` discovers `$DENO_DIR/npm/<registry>` beside the npm, pnpm,
/// yarn and bun global roots, so `scan -g` sees the packages
/// `deno install -g` tools load.
#[tokio::test]
#[serial_test::serial]
async fn global_mode_includes_deno_npm_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let deno_dir = tmp.path().join("deno");
    let registry = deno_dir.join("npm").join("registry.npmjs.org");
    let pkg = stage_deno_npm_pkg(&registry, "is-odd", "3.0.1", "3.0.1").await;

    /// Restores `DENO_DIR` however the test ends.
    struct DenoDirGuard(Option<std::ffi::OsString>);
    impl Drop for DenoDirGuard {
        fn drop(&mut self) {
            match self.0.take() {
                Some(v) => std::env::set_var("DENO_DIR", v),
                None => std::env::remove_var("DENO_DIR"),
            }
        }
    }
    let _guard = DenoDirGuard(std::env::var_os("DENO_DIR"));
    std::env::set_var("DENO_DIR", &deno_dir);
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: None,
    };
    let roots = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
        .get_node_modules_paths(&opts)
        .await
        .unwrap();
    let crawled = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
        .crawl_all(&opts)
        .await;

    assert!(roots.contains(&registry), "{roots:?}");
    assert!(
        crawled
            .iter()
            .any(|p| p.purl == "pkg:npm/is-odd@3.0.1" && p.path == pkg),
        "{crawled:?}"
    );
}

/// #444 review: a root that merely sits under a dir named `npm` (a
/// project checked out at `~/src/npm` with a custom modules folder) has no
/// Deno packument, so it keeps the `node_modules` walk.
#[tokio::test]
#[serial_test::parallel]
async fn non_deno_root_under_npm_dir_keeps_node_modules_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let deps = tmp.path().join("npm").join("deps");
    stage_npm_pkg(&deps, "left-pad", "1.3.0").await;
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: false,
        global_prefix: Some(deps.clone()),
    };
    let purls: Vec<String> =
        NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
            .crawl_all(&opts)
            .await
            .into_iter()
            .map(|p| p.purl)
            .collect();
    assert_eq!(purls, vec!["pkg:npm/left-pad@1.3.0"]);
    let found = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
        .find_by_purls(&deps, &["pkg:npm/left-pad@1.3.0".to_string()])
        .await
        .unwrap();
    assert_eq!(found_paths(&found, "pkg:npm/left-pad@1.3.0").len(), 1);
}

/// #444 review: a purl listed twice resolves each Deno cache copy once.
#[tokio::test]
#[serial_test::parallel]
async fn deno_npm_cache_find_by_purls_records_each_copy_once() {
    let tmp = tempfile::tempdir().unwrap();
    let registry = tmp.path().join("npm").join("registry.npmjs.org");
    let plain = stage_deno_npm_pkg(&registry, "is-odd", "3.0.1", "3.0.1").await;
    let purl = "pkg:npm/is-odd@3.0.1".to_string();
    let found = NpmCrawler::new()
        .find_by_purls(&registry, &[purl.clone(), purl.clone()])
        .await
        .unwrap();
    assert_eq!(found_paths(&found, &purl), vec![plain]);
}

/// #444: Deno stores a name with capitals under an encoded `_<...>` dir;
/// the purl still resolves to it by its package.json.
#[tokio::test]
#[serial_test::parallel]
async fn deno_npm_cache_find_by_purls_resolves_encoded_capital_name() {
    let tmp = tempfile::tempdir().unwrap();
    let registry = tmp.path().join("npm").join("registry.npmjs.org");
    let pkg = registry.join("_jjjvatsuojxgc3nonu").join("1.3.5");
    tokio::fs::create_dir_all(&pkg).await.unwrap();
    tokio::fs::write(
        pkg.join("package.json"),
        r#"{"name":"JSONStream","version":"1.3.5"}"#,
    )
    .await
    .unwrap();
    tokio::fs::write(pkg.parent().unwrap().join("registry.json"), "{}")
        .await
        .unwrap();
    let purl = "pkg:npm/JSONStream@1.3.5".to_string();
    let found = NpmCrawler::new()
        .find_by_purls(&registry, std::slice::from_ref(&purl))
        .await
        .unwrap();
    assert_eq!(found_paths(&found, &purl), vec![pkg]);
}

/// #444 (Bugbot): Deno maps a registry URL with a path
/// (`https://host/api/npm/`, as Artifactory, CodeArtifact and GitLab
/// serve) to nested dirs, `$DENO_DIR/npm/<host>/api/npm/<name>/<version>/`
/// (checked against Deno 2.9.7). A `--global-prefix` naming that nested
/// registry dir is still read in Deno's layout.
#[tokio::test]
#[serial_test::parallel]
async fn deno_npm_cache_nested_registry_prefix_crawls_and_resolves() {
    let tmp = tempfile::tempdir().unwrap();
    let registry = tmp
        .path()
        .join("npm")
        .join("registry.example.com")
        .join("api")
        .join("npm");
    let pkg = stage_deno_npm_pkg(&registry, "is-odd", "3.0.1", "3.0.1").await;
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: false,
        global_prefix: Some(registry.clone()),
    };
    let purls: Vec<String> =
        NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
            .crawl_all(&opts)
            .await
            .into_iter()
            .map(|p| p.purl)
            .collect();
    assert_eq!(purls, vec!["pkg:npm/is-odd@3.0.1"]);
    let purl = "pkg:npm/is-odd@3.0.1".to_string();
    let found = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
        .find_by_purls(&registry, std::slice::from_ref(&purl))
        .await
        .unwrap();
    assert_eq!(found_paths(&found, &purl), vec![pkg]);
}

/// #444 (Bugbot): `-g` finds a nested registry dir under `$DENO_DIR/npm`
/// beside a plain one.
#[tokio::test]
#[serial_test::serial]
async fn global_mode_includes_nested_deno_npm_registry() {
    let tmp = tempfile::tempdir().unwrap();
    let deno_dir = tmp.path().join("deno");
    let plain = deno_dir.join("npm").join("registry.npmjs.org");
    let nested = deno_dir.join("npm").join("4873").join("api").join("npm");
    stage_deno_npm_pkg(&plain, "is-odd", "3.0.1", "3.0.1").await;
    stage_deno_npm_pkg(&nested, "is-number", "6.0.0", "6.0.0").await;

    struct DenoDirGuard(Option<std::ffi::OsString>);
    impl Drop for DenoDirGuard {
        fn drop(&mut self) {
            match self.0.take() {
                Some(v) => std::env::set_var("DENO_DIR", v),
                None => std::env::remove_var("DENO_DIR"),
            }
        }
    }
    let _guard = DenoDirGuard(std::env::var_os("DENO_DIR"));
    std::env::set_var("DENO_DIR", &deno_dir);
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: None,
    };
    let roots = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
        .get_node_modules_paths(&opts)
        .await
        .unwrap();
    assert!(roots.contains(&plain), "{roots:?}");
    assert!(roots.contains(&nested), "{roots:?}");
    assert!(
        !roots
            .iter()
            .any(|r| r.ends_with("4873") || r.ends_with("api")),
        "intermediate dirs are not roots: {roots:?}"
    );
}

/// #444: when a global tool's `deno.lock` already pins the tarball, Deno
/// downloads only the tarball and writes no `registry.json` (checked
/// against Deno 2.9.7). Such a registry dir is still Deno's cache, both
/// under `-g` and as a `--global-prefix`, while a `node_modules` tree
/// whose package dirs have their own `package.json` is not.
#[tokio::test]
#[serial_test::parallel]
async fn deno_npm_cache_without_packument_is_still_found() {
    let tmp = tempfile::tempdir().unwrap();
    let registry = tmp.path().join("npm").join("registry.npmjs.org");
    let pkg = registry.join("is-odd").join("3.0.1");
    tokio::fs::create_dir_all(&pkg).await.unwrap();
    tokio::fs::write(
        pkg.join("package.json"),
        r#"{"name":"is-odd","version":"3.0.1"}"#,
    )
    .await
    .unwrap();
    let purl = "pkg:npm/is-odd@3.0.1".to_string();
    let found = NpmCrawler::new()
        .find_by_purls(&registry, std::slice::from_ref(&purl))
        .await
        .unwrap();
    assert_eq!(found_paths(&found, &purl), vec![pkg]);

    // A node_modules-shaped root under a dir named npm, whose package
    // ships a version-like subdir with a package.json, keeps its walk.
    let deps = tmp.path().join("npm").join("deps");
    stage_npm_pkg(&deps, "rxjs", "7.8.1").await;
    stage_npm_pkg(&deps.join("rxjs"), "7.8.1", "0.0.0").await;
    let found = NpmCrawler::new()
        .find_by_purls(&deps, &["pkg:npm/rxjs@7.8.1".to_string()])
        .await
        .unwrap();
    assert_eq!(
        found_paths(&found, "pkg:npm/rxjs@7.8.1"),
        vec![deps.join("rxjs")]
    );
}

/// #444 (Bugbot): one host can hold a registry at its root and another
/// below a path (`npm/<host>/<pkg>/` beside `npm/<host>/api/npm/<pkg>/`);
/// `-g` finds both, without taking a package dir as a nested registry.
#[tokio::test]
#[serial_test::serial]
async fn global_mode_finds_registry_nested_under_another() {
    let tmp = tempfile::tempdir().unwrap();
    let deno_dir = tmp.path().join("deno");
    let host = deno_dir.join("npm").join("registry.example.com");
    let nested = host.join("api").join("npm");
    stage_deno_npm_pkg(&host, "is-odd", "3.0.1", "3.0.1").await;
    stage_deno_npm_pkg(&host, "@types/node", "20.0.0", "20.0.0").await;
    stage_deno_npm_pkg(&nested, "is-number", "6.0.0", "6.0.0").await;

    struct DenoDirGuard(Option<std::ffi::OsString>);
    impl Drop for DenoDirGuard {
        fn drop(&mut self) {
            match self.0.take() {
                Some(v) => std::env::set_var("DENO_DIR", v),
                None => std::env::remove_var("DENO_DIR"),
            }
        }
    }
    let _guard = DenoDirGuard(std::env::var_os("DENO_DIR"));
    std::env::set_var("DENO_DIR", &deno_dir);
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: None,
    };
    let roots = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
        .get_node_modules_paths(&opts)
        .await
        .unwrap();
    let deno_roots: Vec<&PathBuf> = roots.iter().filter(|r| r.starts_with(&deno_dir)).collect();
    assert_eq!(deno_roots, vec![&host, &nested], "{roots:?}");
}

/// #444 (Bugbot): a host-root package named like the first segment of a
/// path registry on the same host (`<host>/api/<version>/` beside
/// `<host>/api/npm/<pkg>/`) does not hide that registry from `-g`.
#[tokio::test]
#[serial_test::serial]
async fn global_mode_finds_path_registry_behind_same_named_package() {
    let tmp = tempfile::tempdir().unwrap();
    let deno_dir = tmp.path().join("deno");
    let host = deno_dir.join("npm").join("registry.example.com");
    let nested = host.join("api").join("npm");
    stage_deno_npm_pkg(&host, "api", "1.0.0", "1.0.0").await;
    stage_deno_npm_pkg(&nested, "is-number", "6.0.0", "6.0.0").await;

    struct DenoDirGuard(Option<std::ffi::OsString>);
    impl Drop for DenoDirGuard {
        fn drop(&mut self) {
            match self.0.take() {
                Some(v) => std::env::set_var("DENO_DIR", v),
                None => std::env::remove_var("DENO_DIR"),
            }
        }
    }
    let _guard = DenoDirGuard(std::env::var_os("DENO_DIR"));
    std::env::set_var("DENO_DIR", &deno_dir);
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: None,
    };
    let roots = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
        .get_node_modules_paths(&opts)
        .await
        .unwrap();
    let deno_roots: Vec<&PathBuf> = roots.iter().filter(|r| r.starts_with(&deno_dir)).collect();
    assert_eq!(deno_roots, vec![&host, &nested], "{roots:?}");
}

/// #444 (Bugbot): a registry one path segment below a root registry on the
/// same host (`https://host/npm/` → `<host>/npm/<pkg>/`) is itself a root.
#[tokio::test]
#[serial_test::serial]
async fn global_mode_finds_one_segment_registry_under_root_registry() {
    let tmp = tempfile::tempdir().unwrap();
    let deno_dir = tmp.path().join("deno");
    let host = deno_dir.join("npm").join("registry.example.com");
    let nested = host.join("npm");
    stage_deno_npm_pkg(&host, "is-odd", "3.0.1", "3.0.1").await;
    stage_deno_npm_pkg(&nested, "is-number", "6.0.0", "6.0.0").await;

    struct DenoDirGuard(Option<std::ffi::OsString>);
    impl Drop for DenoDirGuard {
        fn drop(&mut self) {
            match self.0.take() {
                Some(v) => std::env::set_var("DENO_DIR", v),
                None => std::env::remove_var("DENO_DIR"),
            }
        }
    }
    let _guard = DenoDirGuard(std::env::var_os("DENO_DIR"));
    std::env::set_var("DENO_DIR", &deno_dir);
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: true,
        global_prefix: None,
    };
    let roots = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
        .get_node_modules_paths(&opts)
        .await
        .unwrap();
    let deno_roots: Vec<&PathBuf> = roots.iter().filter(|r| r.starts_with(&deno_dir)).collect();
    assert_eq!(deno_roots, vec![&host, &nested], "{roots:?}");
}

/// #1784: a one-segment path registry (`https://host/npm/` →
/// `<host>/npm/<pkg>/`) stays a root when the host-root registry has also
/// cached a package named like that segment (`<host>/npm/<version>/`),
/// whether the nested registry's packages are plain or scoped, and the
/// scan reports each registry's packages once, from its own dir.
#[tokio::test]
#[serial_test::serial]
async fn global_mode_finds_one_segment_registry_behind_same_named_package() {
    struct DenoDirGuard(Option<std::ffi::OsString>);
    impl Drop for DenoDirGuard {
        fn drop(&mut self) {
            match self.0.take() {
                Some(v) => std::env::set_var("DENO_DIR", v),
                None => std::env::remove_var("DENO_DIR"),
            }
        }
    }
    let _guard = DenoDirGuard(std::env::var_os("DENO_DIR"));
    for nested_pkg in ["foo", "@scope/foo"] {
        let tmp = tempfile::tempdir().unwrap();
        let deno_dir = tmp.path().join("deno");
        let host = deno_dir.join("npm").join("registry.example.com");
        let nested = host.join("npm");
        let npm_pkg = stage_deno_npm_pkg(&host, "npm", "10.9.0", "10.9.0").await;
        // The outer package's own content: a nested manifest and a
        // fixture tree laid out like a registry, neither of which is a
        // package or registry of `<host>/npm`.
        stage_npm_pkg(&npm_pkg.join("node_modules"), "abbrev", "2.0.0").await;
        tokio::fs::create_dir_all(npm_pkg.join("dist"))
            .await
            .unwrap();
        tokio::fs::write(
            npm_pkg.join("dist").join("package.json"),
            r#"{"name":"npm-dist","version":"0.0.1"}"#,
        )
        .await
        .unwrap();
        stage_deno_npm_pkg(&npm_pkg.join("fixtures"), "bar", "2.0.0", "2.0.0").await;
        let foo = stage_deno_npm_pkg(&nested, nested_pkg, "1.0.0", "1.0.0").await;

        std::env::set_var("DENO_DIR", &deno_dir);
        let opts = CrawlerOptions {
            cwd: tmp.path().to_path_buf(),
            global: true,
            global_prefix: None,
        };
        let roots = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
            .get_node_modules_paths(&opts)
            .await
            .unwrap();
        let deno_roots: Vec<&PathBuf> = roots.iter().filter(|r| r.starts_with(&deno_dir)).collect();
        assert_eq!(deno_roots, vec![&host, &nested], "{nested_pkg}: {roots:?}");

        let mut crawled: Vec<(String, PathBuf)> =
            NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
                .crawl_all(&opts)
                .await
                .into_iter()
                .filter(|p| p.path.starts_with(&deno_dir))
                .map(|p| (p.purl, p.path))
                .collect();
        crawled.sort();
        let foo_purl = format!("pkg:npm/{nested_pkg}@1.0.0");
        let mut expected = vec![
            ("pkg:npm/npm@10.9.0".to_string(), npm_pkg.clone()),
            (foo_purl.clone(), foo.clone()),
        ];
        expected.sort();
        assert_eq!(crawled, expected, "{nested_pkg}");

        let found = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
            .find_by_purls(&nested, &[foo_purl.clone()])
            .await
            .unwrap();
        assert_eq!(
            found_paths(&found, &foo_purl),
            vec![foo.clone()],
            "{nested_pkg}"
        );
    }
}

/// #444: a `--global-prefix` naming `$DENO_DIR` or `$DENO_DIR/npm` (a parent
/// of Deno's npm cache registry dirs) expands to every registry dir below
/// it, the same ones `-g` finds, so the scan sees the packages
/// `deno install -g` tools load instead of nothing. Deno's `jsr.io` root
/// stays out: it is not an npm registry.
#[tokio::test]
#[serial_test::parallel]
async fn deno_dir_and_npm_dir_prefixes_expand_to_registry_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let deno_dir = tmp.path().join("deno");
    let npm = deno_dir.join("npm");
    let public = npm.join("registry.npmjs.org");
    let nested = npm.join("registry.example.com").join("api").join("npm");
    let odd = stage_deno_npm_pkg(&public, "is-odd", "3.0.1", "3.0.1").await;
    let pad = stage_deno_npm_pkg(&nested, "left-pad", "1.3.0", "1.3.0").await;
    stage_deno_npm_pkg(&npm.join("jsr.io"), "@std/path", "1.0.0", "1.0.0").await;
    tokio::fs::create_dir_all(deno_dir.join("remote"))
        .await
        .unwrap();

    for prefix in [&deno_dir, &npm] {
        let opts = CrawlerOptions {
            cwd: tmp.path().to_path_buf(),
            global: false,
            global_prefix: Some(prefix.clone()),
        };
        let roots = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
            .get_node_modules_paths(&opts)
            .await
            .unwrap();
        assert_eq!(roots, vec![nested.clone(), public.clone()], "{prefix:?}");

        let mut crawled: Vec<(String, PathBuf)> =
            NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
                .crawl_all(&opts)
                .await
                .into_iter()
                .map(|p| (p.purl, p.path))
                .collect();
        crawled.sort();
        assert_eq!(
            crawled,
            vec![
                ("pkg:npm/is-odd@3.0.1".to_string(), odd.clone()),
                ("pkg:npm/left-pad@1.3.0".to_string(), pad.clone()),
            ],
            "{prefix:?}"
        );
    }
}

/// #444: a prefix that has an `npm` child but no Deno cache under it (a
/// global `node_modules` holding the npm CLI itself, or a custom prefix)
/// keeps the `node_modules` walk it always had.
#[tokio::test]
#[serial_test::parallel]
async fn prefix_with_npm_package_child_keeps_node_modules_walk() {
    let tmp = tempfile::tempdir().unwrap();
    let prefix = tmp.path().join("lib");
    stage_npm_pkg(&prefix, "npm", "10.9.0").await;
    stage_npm_pkg(&prefix, "left-pad", "1.3.0").await;
    let opts = CrawlerOptions {
        cwd: tmp.path().to_path_buf(),
        global: false,
        global_prefix: Some(prefix.clone()),
    };
    let roots = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
        .get_node_modules_paths(&opts)
        .await
        .unwrap();
    assert_eq!(roots, vec![prefix.clone()]);
    let mut purls: Vec<String> =
        NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
            .crawl_all(&opts)
            .await
            .into_iter()
            .map(|p| p.purl)
            .collect();
    purls.sort();
    assert_eq!(purls, vec!["pkg:npm/left-pad@1.3.0", "pkg:npm/npm@10.9.0"]);
}

/// #444 review: npm's own global prefix on Windows is `%APPDATA%\npm`, a
/// dir named `npm` holding a `node_modules`. It, and its parent, keep the
/// plain walk instead of being read as Deno's npm cache, even when a
/// package's nested dir looks like a Deno package dir.
#[tokio::test]
#[serial_test::parallel]
async fn npm_global_prefix_named_npm_is_not_deno_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let npm = tmp.path().join("AppData").join("npm");
    let node_modules = npm.join("node_modules");
    stage_npm_pkg(&node_modules, "electron-builder", "24.0.0").await;
    stage_npm_pkg(
        &node_modules.join("electron-builder").join("node_modules"),
        "7zip-bin",
        "5.2.0",
    )
    .await;
    for prefix in [npm.clone(), tmp.path().join("AppData")] {
        let opts = CrawlerOptions {
            cwd: tmp.path().to_path_buf(),
            global: false,
            global_prefix: Some(prefix.clone()),
        };
        let roots = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
            .get_node_modules_paths(&opts)
            .await
            .unwrap();
        assert_eq!(roots, vec![prefix.clone()], "{prefix:?}");
    }
}

/// #444 review: a relative spelling of `$DENO_DIR/npm` (`.` from inside
/// it) expands like the absolute one.
#[tokio::test]
#[serial_test::serial]
async fn relative_deno_npm_dir_prefix_expands() {
    let tmp = tempfile::tempdir().unwrap();
    let npm = tmp.path().join("deno").join("npm");
    let registry = npm.join("registry.npmjs.org");
    stage_deno_npm_pkg(&registry, "is-odd", "3.0.1", "3.0.1").await;

    let _guard = CwdGuard::enter(&npm);
    let opts = CrawlerOptions {
        cwd: npm.clone(),
        global: false,
        global_prefix: Some(PathBuf::from(".")),
    };
    let roots = NpmCrawler::with_scope(socket_patch_core::utils::repo_root::ReadScope::Global)
        .get_node_modules_paths(&opts)
        .await
        .unwrap();
    assert_eq!(roots.len(), 1, "{roots:?}");
    assert!(roots[0].ends_with("registry.npmjs.org"), "{roots:?}");
}

fn sorted_purls(pkgs: &[socket_patch_core::crawlers::types::CrawledPackage]) -> Vec<String> {
    let mut purls: Vec<String> = pkgs.iter().map(|p| p.purl.clone()).collect();
    purls.sort();
    purls.dedup();
    purls
}

/// REGRESSION (#1902): under the default `--cwd .` the start path is the
/// relative `.`, whose lexical ancestors are only `.` and `""`, so a
/// parent `.yarnrc`'s `--modules-folder` was never read and the packages
/// installed there went unreported. Scanning with `.` must find what
/// scanning with the absolute path finds, spelled relative to `.`.
#[tokio::test]
#[serial_test::serial]
async fn parent_yarnrc_modules_folder_is_read_from_a_relative_cwd() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = std::fs::canonicalize(tmp.path()).unwrap();
    let project = repo.join("project");
    stage_npm_pkg(&project.join("deps"), "foo", "1.0.0").await;
    std::fs::write(repo.join(".yarnrc"), "--modules-folder project/deps\n").unwrap();
    let want = vec!["pkg:npm/foo@1.0.0".to_string()];

    // Control: the absolute spelling has always worked.
    let crawler = NpmCrawler::new();
    assert_eq!(
        sorted_purls(&crawler.crawl_all(&options_at(&project)).await),
        want
    );

    let _cwd = CwdGuard::enter(&project);
    let relative = options_at(Path::new("."));
    let roots = crawler.get_node_modules_paths(&relative).await.unwrap();
    assert_eq!(roots, vec![Path::new(".").join("deps")]);
    let pkgs = crawler.crawl_all(&relative).await;
    assert_eq!(sorted_purls(&pkgs), want);
    assert_eq!(pkgs[0].path, Path::new(".").join("deps").join("foo"));
}

/// REGRESSION (#1902): pnpm's `modulesDir` set in the workspace root's
/// `pnpm-workspace.yaml` applies to every member, but scanned from a
/// member under the default `--cwd .` the root file was never read.
#[tokio::test]
#[serial_test::serial]
async fn parent_pnpm_modules_dir_is_read_from_a_relative_member_cwd() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    std::fs::write(
        root.join("pnpm-workspace.yaml"),
        "packages:\n  - packages/*\nmodulesDir: deps\n",
    )
    .unwrap();
    let member = root.join("packages").join("a");
    stage_npm_pkg(&member.join("deps"), "left-pad", "1.3.0").await;
    let want = vec!["pkg:npm/left-pad@1.3.0".to_string()];

    // Control: the absolute spelling has always worked.
    let crawler = NpmCrawler::new();
    assert_eq!(
        sorted_purls(&crawler.crawl_all(&options_at(&member)).await),
        want
    );

    let _cwd = CwdGuard::enter(&member);
    let pkgs = crawler.crawl_all(&options_at(Path::new("."))).await;
    assert_eq!(sorted_purls(&pkgs), want);
    assert_eq!(pkgs[0].path, Path::new(".").join("deps").join("left-pad"));
}

/// REGRESSION (#1902): scanned from a yarn workspace member under the
/// default `--cwd .`, the member's `node_modules` is the relative
/// `node_modules`, whose lexical ancestors never reach the root's
/// `yarn.lock`. So Yarn's pnpm-linker store, relocated by
/// `pnpmStoreFolder` and the only home of the transitive packages, was
/// never walked. It is found, spelled relative to the cwd. (Unix only:
/// the store's self-links are symlinks; the unit tests cover the Windows
/// junction layout.)
#[cfg(unix)]
#[tokio::test]
#[serial_test::serial]
async fn parent_yarn_pnpm_store_is_found_from_a_relative_member_cwd() {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    std::fs::write(root.join("yarn.lock"), "").unwrap();
    std::fs::write(
        root.join(".yarnrc.yml"),
        "nodeLinker: pnpm\npnpmStoreFolder: store\n",
    )
    .unwrap();
    let entry = root.join("store").join("is-number-npm-6.0.0-9f8e7d6c5b");
    let pkg = entry.join("package");
    tokio::fs::create_dir_all(&pkg).await.unwrap();
    tokio::fs::write(
        pkg.join("package.json"),
        r#"{"name":"is-number","version":"6.0.0"}"#,
    )
    .await
    .unwrap();
    // Yarn 4 links each entry's own package into the entry's
    // `node_modules`, which is how the store walk recognizes an entry.
    tokio::fs::create_dir_all(entry.join("node_modules"))
        .await
        .unwrap();
    std::os::unix::fs::symlink("../package", entry.join("node_modules/is-number")).unwrap();
    let member = root.join("packages").join("a");
    stage_npm_pkg(&member.join("node_modules"), "is-odd", "3.0.1").await;
    let want = vec![
        "pkg:npm/is-number@6.0.0".to_string(),
        "pkg:npm/is-odd@3.0.1".to_string(),
    ];

    // Control: the absolute spelling has always worked.
    let crawler = NpmCrawler::new();
    assert_eq!(
        sorted_purls(&crawler.crawl_all(&options_at(&member)).await),
        want
    );

    let _cwd = CwdGuard::enter(&member);
    let pkgs = crawler.crawl_all(&options_at(Path::new("."))).await;
    assert_eq!(sorted_purls(&pkgs), want);
    let number = pkgs.iter().find(|p| p.name == "is-number").unwrap();
    assert_eq!(
        number.path,
        Path::new("./../..")
            .join("store")
            .join("is-number-npm-6.0.0-9f8e7d6c5b")
            .join("package")
    );
}

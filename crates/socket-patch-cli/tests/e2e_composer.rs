//! End-to-end tests for the Composer/PHP package patching lifecycle.
//!
//! These tests exercise crawling against a temporary directory with a fake
//! Composer vendor layout.  They do **not** require network access or a real
//! PHP/Composer installation: every scan's patch lookup is pinned to an
//! in-test wiremock proxy (empty no-patch result), so a live-API outage can
//! never fail them (total API failure exits non-zero) and the discovery
//! counts stay the only thing under test.
//!
//! # Running
//! ```sh
//! cargo test -p socket-patch-cli --test e2e_composer
//! ```

#[path = "common/mod.rs"]
mod common;
use common::{binary, hermetic};

use std::process::Output;

use common::scan_proxy::{assert_proxy_served_scans, start_proxy};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Run the binary as a blocking subprocess (off the async runtime so the
/// in-test proxy can service its requests concurrently), pinned to
/// `proxy_url`. The child gets the hermetic `SOCKET_*` environment (no
/// token, so the binary deterministically takes the public-proxy path
/// `--proxy-url` pins). The scans are unscoped, so an activated venv is
/// scrubbed and `HOME` points at a stand-in (`jvm_env::isolate_cli`): the
/// developer's venv, `~/.m2` or user site-packages would add packages to
/// the counts these tests assert. `Extra::Composer` keeps an ambient
/// `COMPOSER_VENDOR_DIR` or user-level Composer config from moving the
/// vendor directory the crawler reads off the fixture's.
async fn run(args: &[&str], cwd: &std::path::Path, proxy_url: &str) -> Output {
    run_with_env(args, cwd, proxy_url, &[]).await
}

/// [`run`] with `env` set on the child after the scrub.
async fn run_with_env(
    args: &[&str],
    cwd: &std::path::Path,
    proxy_url: &str,
    env: &[(&str, &str)],
) -> Output {
    let mut args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    args.extend(["--proxy-url".to_string(), proxy_url.to_string()]);
    let cwd = cwd.to_path_buf();
    let env: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut cmd = hermetic::command(&binary());
        hermetic::scrub_extra(
            &mut cmd,
            &[hermetic::Extra::Venv, hermetic::Extra::Composer],
        );
        common::jvm_env::isolate_cli(&mut cmd);
        cmd.args(&arg_refs)
            .envs(env)
            .current_dir(&cwd)
            .output()
            .expect("Failed to run socket-patch binary")
    })
    .await
    .expect("socket-patch subprocess task panicked")
}

/// Run `socket-patch scan --json ...`, assert the process succeeded, and
/// return the parsed JSON envelope from stdout.
///
/// Parsing (rather than substring matching) means a malformed or missing
/// envelope fails the test loudly instead of slipping past a `.contains()`
/// check. The package *count* is derived from the local crawl; the patch
/// lookup is served by the in-test proxy, so the exit-0 / status=success
/// assertions hold without live network access.
async fn scan_json(cwd: &std::path::Path, proxy_url: &str) -> serde_json::Value {
    let output = run(
        &["scan", "--json", "--cwd", cwd.to_str().unwrap()],
        cwd,
        proxy_url,
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "scan --json should exit 0, got {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("scan --json must emit valid JSON ({e}), got:\n{stdout}"))
}

/// Run the human-readable `socket-patch scan` and return combined stdout+stderr.
async fn scan_human(cwd: &std::path::Path, proxy_url: &str) -> String {
    let output = run(&["scan", "--cwd", cwd.to_str().unwrap()], cwd, proxy_url).await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "human scan should exit 0, got {:?}\n{stdout}{stderr}",
        output.status.code()
    );
    format!("{stdout}{stderr}")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Verify that `socket-patch scan` discovers packages via Composer 2 installed.json.
#[tokio::test]
async fn scan_discovers_composer2_packages() {
    let proxy = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let project_dir = dir.path().join("project");
    std::fs::create_dir_all(&project_dir).unwrap();

    // Create composer.json so local mode activates
    std::fs::write(
        project_dir.join("composer.json"),
        r#"{"require": {"monolog/monolog": "^3.0"}}"#,
    )
    .unwrap();

    // Set up vendor directory with installed.json (Composer 2 format)
    let vendor_dir = project_dir.join("vendor");
    let composer_dir = vendor_dir.join("composer");
    std::fs::create_dir_all(&composer_dir).unwrap();

    // Create Composer 2 installed.json with packages array
    std::fs::write(
        composer_dir.join("installed.json"),
        r#"{"packages": [
            {"name": "monolog/monolog", "version": "3.5.0"},
            {"name": "symfony/console", "version": "6.4.1"}
        ]}"#,
    )
    .unwrap();

    // Create the actual vendor directories for the packages
    std::fs::create_dir_all(vendor_dir.join("monolog").join("monolog")).unwrap();
    std::fs::create_dir_all(vendor_dir.join("symfony").join("console")).unwrap();

    // Decoy: a populated vendor directory that is NOT listed in
    // installed.json. Discovery is installed.json-driven (the crawler
    // iterates the manifest entries and confirms each one on disk), so this
    // package must NOT be counted. If it ever is, the crawler has regressed
    // to blindly walking vendor/ subdirectories — which the exact-count
    // assertions below would then catch (3 != 2).
    std::fs::create_dir_all(vendor_dir.join("decoy").join("unlisted")).unwrap();

    // --- JSON path: assert the EXACT discovered count, not just "non-zero" and
    // not merely the presence of a `scannedPackages` key (which the envelope
    // always carries, even when zero packages are found). The Composer 2
    // `{"packages": [...]}` parser must surface both packages.
    let json = scan_json(&project_dir, &proxy.uri()).await;
    assert_eq!(
        json["status"], "success",
        "scan envelope must report success; got:\n{json:#}"
    );
    assert_eq!(
        json["scannedPackages"], 2,
        "scan must discover exactly the two Composer 2 packages \
         (monolog/monolog + symfony/console); got:\n{json:#}"
    );

    // --- Human path: the count must be attributed *entirely* to the php
    // ecosystem. Assert the contiguous `Found 2 packages (2 php)` string
    // rather than two independent substrings (`"Found 2 packages"` AND
    // `"php"`): the latter would also accept a regression that splits the
    // count across ecosystems (e.g. `Found 2 packages (1 php, 1 npm)`) or
    // attributes it to the wrong crawler entirely while "php" leaks in from
    // an unrelated line. The closing paren after `php` pins the breakdown to
    // php-only.
    let combined = scan_human(&project_dir, &proxy.uri()).await;
    assert!(
        combined.contains("Found 2 packages (2 php)"),
        "Expected human scan to report exactly 'Found 2 packages (2 php)', got:\n{combined}"
    );
    assert!(
        !combined.contains("No packages found"),
        "scan reported no packages despite a populated Composer vendor dir:\n{combined}"
    );
    assert_proxy_served_scans(&proxy, 2).await;
}

/// Verify that `socket-patch scan` discovers packages via Composer 1 installed.json (flat array).
#[tokio::test]
async fn scan_discovers_composer1_packages() {
    let proxy = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let project_dir = dir.path().join("project");
    std::fs::create_dir_all(&project_dir).unwrap();

    // Create composer.lock so local mode activates
    std::fs::write(project_dir.join("composer.lock"), r#"{"packages": []}"#).unwrap();

    // Set up vendor directory with Composer 1 installed.json (flat array)
    let vendor_dir = project_dir.join("vendor");
    let composer_dir = vendor_dir.join("composer");
    std::fs::create_dir_all(&composer_dir).unwrap();

    std::fs::write(
        composer_dir.join("installed.json"),
        r#"[
            {"name": "guzzlehttp/guzzle", "version": "7.8.1"}
        ]"#,
    )
    .unwrap();

    // Create the actual vendor directory for the package
    std::fs::create_dir_all(vendor_dir.join("guzzlehttp").join("guzzle")).unwrap();

    // --- JSON path: exactly one package must be discovered via the Composer 1
    // flat-array (top-level `[...]`) form. Asserting the exact count guards
    // against a regression where only the Composer 2 object form is parsed
    // (which would silently yield 0 here while the envelope still validates).
    let json = scan_json(&project_dir, &proxy.uri()).await;
    assert_eq!(
        json["status"], "success",
        "scan envelope must report success; got:\n{json:#}"
    );
    assert_eq!(
        json["scannedPackages"], 1,
        "scan must discover exactly the one Composer 1 package \
         (guzzlehttp/guzzle) from the flat-array installed.json; got:\n{json:#}"
    );

    // --- Human path: the single package must be attributed *entirely* to the
    // php ecosystem. Assert the contiguous `Found 1 package (1 php)` string
    // (see the Composer 2 test for why two independent substrings are too
    // weak).
    let combined = scan_human(&project_dir, &proxy.uri()).await;
    assert!(
        combined.contains("Found 1 package (1 php)"),
        "Expected human scan to report exactly 'Found 1 package (1 php)', got:\n{combined}"
    );
    assert!(
        !combined.contains("No packages found"),
        "scan reported no packages despite a populated Composer vendor dir:\n{combined}"
    );
    assert_proxy_served_scans(&proxy, 2).await;
}

/// #463: on Composer 1, installed.json has no `install-path`, so a package
/// composer/installers placed outside `vendor/` (here a WordPress plugin
/// under `extra.installer-paths`) was skipped as "not installed". scan must
/// find it where the installer put it and send it to the patch lookup.
#[tokio::test]
async fn scan_discovers_composer1_installer_paths_package() {
    let proxy = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let project_dir = dir.path().join("project");
    std::fs::create_dir_all(&project_dir).unwrap();
    std::fs::write(
        project_dir.join("composer.json"),
        r#"{"require": {"acme/tool": "1.0.0", "composer/installers": "*"},
            "extra": {"installer-paths":
                {"wp-content/plugins/{$name}/": ["type:wordpress-plugin"]}}}"#,
    )
    .unwrap();

    // What composer-1.10.28 writes: a bare array, no install-path.
    let vendor_dir = project_dir.join("vendor");
    let composer_dir = vendor_dir.join("composer");
    std::fs::create_dir_all(&composer_dir).unwrap();
    std::fs::write(
        composer_dir.join("installed.json"),
        r#"[
            {"name": "composer/installers", "version": "v1.12.0", "type": "composer-plugin"},
            {"name": "acme/tool", "version": "1.0.0", "type": "wordpress-plugin"}
        ]"#,
    )
    .unwrap();
    std::fs::create_dir_all(vendor_dir.join("composer").join("installers")).unwrap();
    std::fs::create_dir_all(project_dir.join("wp-content").join("plugins").join("tool")).unwrap();

    let json = scan_json(&project_dir, &proxy.uri()).await;
    assert_eq!(
        json["scannedPackages"], 2,
        "scan must discover composer/installers and the relocated plugin; got:\n{json:#}"
    );
    let requests = proxy.received_requests().await.unwrap_or_default();
    assert!(
        requests
            .iter()
            .any(|r| String::from_utf8_lossy(&r.body).contains("pkg:composer/acme/tool@1.0.0")),
        "the relocated plugin must be sent to the patch lookup"
    );
}

/// #2796: a `--cwd` that starts with `..` (a CI step in a subdirectory
/// running `socket-patch apply --cwd ..`, `--cwd ../app` from a sibling
/// checkout, `SOCKET_CWD=..`) names the same project as any other
/// spelling. Every package with an `install-path` (Composer 2 writes one
/// for each) used to read as not installed there: `apply --check` said
/// "in sync" and exited 0 over an unpatched file, `apply` exited 0 with
/// nothing patched, and `rollback` removed the record of a file it left
/// patched.
#[tokio::test]
async fn a_cwd_that_starts_with_dotdot_reads_the_same_install() {
    const PURL: &str = "pkg:composer/psr/log@3.0.2";
    const FILE: &str = "src/LoggerInterface.php";
    const ORIGINAL: &[u8] = b"<?php\nnamespace Psr\\Log;\ninterface LoggerInterface {}\n";
    const PATCHED: &[u8] =
        b"<?php\nnamespace Psr\\Log;\ninterface LoggerInterface {}\n// patched\n";

    let proxy = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let app = dir.path().join("app");
    let (scripts, sibling) = (app.join("scripts"), dir.path().join("sibling"));
    std::fs::create_dir_all(&scripts).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    std::fs::write(
        app.join("composer.json"),
        r#"{"require": {"psr/log": "^3.0"}}"#,
    )
    .unwrap();
    // What Composer 2 writes: `install-path`, relative to vendor/composer.
    let vendor = app.join("vendor");
    std::fs::create_dir_all(vendor.join("composer")).unwrap();
    std::fs::write(
        vendor.join("composer/installed.json"),
        r#"{"packages": [{"name": "psr/log", "version": "3.0.2",
            "version_normalized": "3.0.2.0", "type": "library",
            "install-path": "../psr/log"}], "dev": true, "dev-package-names": []}"#,
    )
    .unwrap();
    let installed = vendor.join("psr/log").join(FILE);
    std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
    std::fs::write(&installed, ORIGINAL).unwrap();
    common::write_in_place_patch_record(
        &app.join(".socket"),
        PURL,
        "6a7b8c9d-0e1f-4a2b-8c3d-4e5f6a7b8c96",
        FILE,
        ORIGINAL,
        PATCHED,
    );

    // The three spellings: where the command runs, its `--cwd`, its env.
    type Spelling<'a> = (
        &'a std::path::Path,
        &'a [&'static str],
        &'a [(&'a str, &'a str)],
    );
    let spellings: [Spelling; 3] = [
        (&scripts, &["--cwd", ".."], &[]),
        (&sibling, &["--cwd", "../app"], &[]),
        (&scripts, &[], &[("SOCKET_CWD", "..")]),
    ];
    let text = |out: &Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    let with = |head: &[&'static str], cwd_args: &[&'static str]| -> Vec<&'static str> {
        head.iter().chain(cwd_args).copied().collect()
    };

    // The audit sees the unpatched copy under each spelling.
    for (from, cwd_args, env) in spellings {
        let args = with(&["apply", "--check", "--offline"], cwd_args);
        let out = run_with_env(&args, from, &proxy.uri(), env).await;
        let said = text(&out);
        assert_eq!(
            out.status.code(),
            Some(1),
            "`{}` over an unpatched install must fail the audit:\n{said}",
            args.join(" ")
        );
        assert!(said.contains("patch not applied"), "{said}");
    }

    // The scan finds the installed package.
    let out = run(&["scan", "--json", "--cwd", ".."], &scripts, &proxy.uri()).await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("scan --json must emit JSON ({e}):\n{}", text(&out)));
    assert_eq!(json["scannedPackages"], 1, "{json:#}");

    // `apply` patches it, and the audit then passes from the sibling.
    let out = run(
        &["apply", "--offline", "--cwd", ".."],
        &scripts,
        &proxy.uri(),
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(
        std::fs::read(&installed).unwrap(),
        PATCHED,
        "{}",
        text(&out)
    );
    let out = run(
        &["apply", "--check", "--offline", "--cwd", "../app"],
        &sibling,
        &proxy.uri(),
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    // `rollback` restores the file it drops the record of.
    let out = run(
        &["rollback", "--yes", "--offline", "--cwd", ".."],
        &scripts,
        &proxy.uri(),
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(
        std::fs::read(&installed).unwrap(),
        ORIGINAL,
        "{}",
        text(&out)
    );
    // The one scan above; `--offline` keeps the others off the network.
    assert_proxy_served_scans(&proxy, 1).await;
}

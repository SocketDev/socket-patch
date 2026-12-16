//! End-to-end tests for the Cargo/Rust crate patching lifecycle.
//!
//! These tests exercise crawling against a temporary directory with a fake
//! Cargo registry layout.  They do **not** require network access or a real
//! Cargo installation: the scan's patch lookup is pinned to an in-test
//! [`wiremock`] public-proxy stand-in via `--proxy-url`. That pinning is
//! load-bearing, not cosmetic — an unreachable API is a hard scan failure (exit 1, `status: "error"`), so an
//! unpinned scan would phone home to the live proxy on every test run and go
//! red whenever the network (or an ambient `SOCKET_*` variable) misbehaved.
//!
//! # Running
//! ```sh
//! cargo test -p socket-patch-cli --test e2e_cargo
//! ```

#[path = "common/mod.rs"]
mod common;
use common::{binary, git_sha256, hermetic};

use std::path::{Path, PathBuf};
use std::process::Output;

use common::scan_proxy::{assert_proxy_served_scans, start_proxy};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Run the binary as a blocking subprocess (off the async runtime so the
/// in-test proxy can service its requests concurrently), pinned to `proxy_url`.
///
/// The child gets the hermetic `SOCKET_*` environment (no token, so the
/// binary deterministically takes the public-proxy path `--proxy-url`
/// pins). The scans are unscoped, so an activated venv is scrubbed and
/// `HOME` points at a stand-in (`jvm_env::isolate_cli`): the developer's
/// venv, `~/.m2` or user site-packages would add packages to the counts
/// these tests assert. `CARGO_HOME` is the fixture's own `.cargo`.
async fn run(args: &[&str], cwd: &Path, proxy_url: &str) -> Output {
    let mut args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    args.extend(["--proxy-url".to_string(), proxy_url.to_string()]);
    let cwd = cwd.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut cmd = hermetic::command(&binary());
        hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv]);
        common::jvm_env::isolate_cli(&mut cmd);
        cmd.args(&arg_refs)
            .current_dir(&cwd)
            .env("CARGO_HOME", cwd.join(".cargo"))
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
async fn scan_json(cwd: &Path, proxy_url: &str) -> serde_json::Value {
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
    let value: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("scan --json must emit valid JSON ({e}), got:\n{stdout}"));
    // The discovery contract is "success" — guard the envelope shape so a
    // regression that swaps the status (or drops the field, yielding Null)
    // is caught here rather than slipping past the count assertion below.
    assert_eq!(
        value["status"], "success",
        "scan --json envelope must report status=success; got:\n{value:#}"
    );
    value
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Verify that `socket-patch scan` discovers crates in a registry-cache layout
/// (`$CARGO_HOME/registry/src/index.crates.io-*/<name>-<version>/`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_discovers_fake_registry_crates() {
    let server = start_proxy().await;
    let proxy_url = server.uri();
    let dir = tempfile::tempdir().unwrap();

    // The crawler only falls back to scanning the global `$CARGO_HOME`
    // registry when the cwd actually looks like a Rust project (has a
    // `Cargo.toml` / `Cargo.lock`). Without this manifest the registry path
    // is never exercised and discovery silently returns zero (whose
    // "No packages found" message a loose `contains("packages")` check would
    // accept). Provide the manifest so the registry branch is genuinely taken.
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"myapp\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    // And the lock: it names the registry crates the project builds, the
    // ones the crawl looks up in the cache. A scan given no `--mode` leaves
    // the cache of a project with no lock alone (#2577).
    std::fs::write(
        dir.path().join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"myapp\"\nversion = \"0.1.0\"\n\
         dependencies = [\n \"serde\",\n \"tokio\",\n]\n\n\
         [[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
         checksum = \"aa\"\n\n\
         [[package]]\nname = \"tokio\"\nversion = \"1.38.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
         checksum = \"bb\"\n",
    )
    .unwrap();

    // Set up a fake CARGO_HOME/registry/src/index.crates.io-xxx/ structure
    let index_dir = dir
        .path()
        .join(".cargo")
        .join("registry")
        .join("src")
        .join("index.crates.io-test");

    // Create serde-1.0.200
    let serde_dir = index_dir.join("serde-1.0.200");
    std::fs::create_dir_all(&serde_dir).unwrap();
    std::fs::write(
        serde_dir.join("Cargo.toml"),
        "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n",
    )
    .unwrap();

    // Create tokio-1.38.0
    let tokio_dir = index_dir.join("tokio-1.38.0");
    std::fs::create_dir_all(&tokio_dir).unwrap();
    std::fs::write(
        tokio_dir.join("Cargo.toml"),
        "[package]\nname = \"tokio\"\nversion = \"1.38.0\"\n",
    )
    .unwrap();

    // --- JSON path: assert the exact discovered count, not just "non-zero".
    let json = scan_json(dir.path(), &proxy_url).await;
    assert_eq!(
        json["scannedPackages"], 2,
        "scan must discover exactly the two registry crates (serde + tokio); got:\n{json:#}"
    );

    // --- Human path: the count must be attributed to the *cargo* ecosystem,
    // proving the registry crawler (not some accidental npm/pypi pickup) is
    // what found them (a bare `contains("packages")` would also match the
    // "No packages found" failure message).
    let output = run(
        &["scan", "--cwd", dir.path().to_str().unwrap()],
        dir.path(),
        &proxy_url,
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined = format!("{stdout}{stderr}");
    // Match the exact ecosystem summary, not two loose substrings. The old
    // `contains("Found 2 packages") && contains("cargo")` was satisfied by an
    // incidental "cargo" anywhere (the proxy banner, the
    // "npm/yarn/pnpm/pip/cargo" install hint, a PURL) and would NOT have
    // caught a stray non-cargo pickup, e.g. `Found 2 packages (1 cargo, 1
    // npm)`. Requiring `(2 cargo)` proves all of the count is attributed to
    // the registry crawler.
    assert!(
        combined.contains("Found 2 packages (2 cargo)"),
        "Expected human scan to report exactly 'Found 2 packages (2 cargo)', got:\n{combined}"
    );
    assert!(
        !combined.contains("No packages found") && !combined.contains("No packages found"),
        "scan reported no packages despite a populated registry:\n{combined}"
    );

    assert_proxy_served_scans(&server, 2).await;
}

/// Verify that `socket-patch scan` discovers crates in a vendor layout
/// (`<cwd>/vendor/<name>/`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_discovers_vendor_crates() {
    let server = start_proxy().await;
    let proxy_url = server.uri();
    let dir = tempfile::tempdir().unwrap();

    // A bare `vendor/` dir is not cargo-specific; the crawler only treats it as
    // a crate source once the root is identified as a Cargo project. A vendored
    // project always carries a lockfile, so stage one as the project marker.
    std::fs::write(dir.path().join("Cargo.lock"), "version = 3\n").unwrap();
    // `cargo vendor`'s source replacement: only a wired tree is where
    // cargo builds from (#338).
    std::fs::create_dir_all(dir.path().join(".cargo")).unwrap();
    std::fs::write(
        dir.path().join(".cargo/config.toml"),
        "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"vendor\"\n",
    )
    .unwrap();

    // Set up vendor directory
    let vendor_dir = dir.path().join("vendor");

    let serde_dir = vendor_dir.join("serde");
    std::fs::create_dir_all(&serde_dir).unwrap();
    std::fs::write(
        serde_dir.join("Cargo.toml"),
        "[package]\nname = \"serde\"\nversion = \"1.0.200\"\n",
    )
    .unwrap();

    // --- JSON path: exactly one vendored crate must be discovered.
    let json = scan_json(dir.path(), &proxy_url).await;
    assert_eq!(
        json["scannedPackages"], 1,
        "scan must discover exactly the one vendored crate (serde); got:\n{json:#}"
    );

    // --- Human path: the discovery must be attributed to the cargo ecosystem,
    // and must NOT report "No packages found".
    let output = run(
        &["scan", "--cwd", dir.path().to_str().unwrap()],
        dir.path(),
        &proxy_url,
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}{stderr}");
    // Exact ecosystem summary — see the registry test for why the two-loose-
    // substring form was a loophole. `(1 cargo)` proves the single discovered
    // package is the vendored crate and not an accidental npm/pypi pickup.
    assert!(
        combined.contains("Found 1 package (1 cargo)"),
        "Expected human scan to report exactly 'Found 1 package (1 cargo)', got:\n{combined}"
    );
    assert!(
        !combined.contains("No packages found") && !combined.contains("No packages found"),
        "scan reported no packages despite a populated vendor dir:\n{combined}"
    );

    assert_proxy_served_scans(&server, 2).await;
}

/// Write `<registry>/<name>-<version>/` with a `Cargo.toml` and a
/// `src/lib.rs` holding `lib`.
fn fake_registry_crate(registry: &Path, name: &str, version: &str, lib: &[u8]) -> PathBuf {
    let dir = registry.join(format!("{name}-{version}"));
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("Cargo.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\n"),
    )
    .unwrap();
    std::fs::write(dir.join("src/lib.rs"), lib).unwrap();
    dir
}

/// One agent-mode manifest record patching `src/lib.rs` from `before` to
/// `after`, with both blobs staged under `.socket/blobs`.
fn manifest_record(socket: &Path, uuid: &str, before: &[u8], after: &[u8]) -> serde_json::Value {
    let blobs = socket.join("blobs");
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::write(blobs.join(git_sha256(before)), before).unwrap();
    std::fs::write(blobs.join(git_sha256(after)), after).unwrap();
    serde_json::json!({
        "uuid": uuid,
        "exportedAt": "2026-01-01T00:00:00Z",
        "files": { "src/lib.rs": {
            "beforeHash": git_sha256(before),
            "afterHash": git_sha256(after),
        }},
        "vulnerabilities": {},
        "description": "shared-cache fixture",
        "license": "MIT",
        "tier": "free",
    })
}

/// The purls a `scan --json --sync` run pruned (or, on `--dry-run`, would
/// prune) from the manifest: its `details.manifest: true` events.
fn manifest_pruned(json: &serde_json::Value) -> Vec<serde_json::Value> {
    json["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["details"]["manifest"] == true)
        .map(|e| e["purl"].clone())
        .collect()
}

/// #1278: the project crawl only looks up the crates `Cargo.lock`
/// resolves, so a patched crate the lock bumped away from is "not
/// crawled". `scan --sync` must not prune its manifest entry (and GC its
/// blobs) while its copy in the SHARED registry cache still carries the
/// agent-mode patch — that record is the only way to restore the copy,
/// which every other project on the machine builds. The entry is kept with
/// a `cargo_cache_patch_kept` warning; a dropped crate whose cache copy is
/// pristine is still pruned; and `rollback <purl>` then restores the
/// unlocked copy and drops the entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_keeps_entry_whose_shared_cache_copy_is_still_patched() {
    let server = start_proxy().await;
    let proxy_url = server.uri();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cwd = root.to_str().unwrap();

    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"myapp\"\nversion = \"0.1.0\"\n\n[dependencies]\nitoa = \"=1.0.17\"\n",
    )
    .unwrap();
    // The lock after `cargo update` bumped itoa 1.0.11 -> 1.0.17 and
    // dropped ryu.
    std::fs::write(
        root.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"itoa\"\nversion = \"1.0.17\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
         [[package]]\nname = \"myapp\"\nversion = \"0.1.0\"\ndependencies = [\n \"itoa\",\n]\n",
    )
    .unwrap();

    let registry = root.join(".cargo/registry/src/index.crates.io-test");
    let orig: &[u8] = b"pub fn fmt() {}\n";
    let patched: &[u8] = b"pub fn fmt() {}\npub fn socket_patched() {}\n";
    // Still patched in the shared cache, no longer locked.
    let itoa_old = fake_registry_crate(&registry, "itoa", "1.0.11", patched);
    fake_registry_crate(&registry, "itoa", "1.0.17", orig);
    // No longer locked, cache copy pristine (rolled back or re-extracted).
    fake_registry_crate(&registry, "ryu", "1.0.0", orig);

    let socket = root.join(".socket");
    let itoa = "pkg:cargo/itoa@1.0.11";
    let ryu = "pkg:cargo/ryu@1.0.0";
    let manifest = serde_json::json!({ "patches": {
        itoa: manifest_record(&socket, "12780000-0000-4000-8000-000000000001", orig, patched),
        ryu: manifest_record(&socket, "12780000-0000-4000-8000-000000000002", orig, patched),
    }});
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    let read_manifest = || -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(socket.join("manifest.json")).unwrap())
            .unwrap()
    };

    // The preview prunes only the pristine one (v5.0 one GC shape: a dry
    // run reports would-be prunes under the wet pass's key).
    let out = run(
        &[
            "scan",
            "--json",
            "--sync",
            "--dry-run",
            "--yes",
            "--cwd",
            cwd,
        ],
        root,
        &proxy_url,
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("scan --dry-run --sync JSON ({e}):\n{stdout}"));
    assert_eq!(
        manifest_pruned(&json),
        vec![serde_json::json!(ryu)],
        "the preview must keep the still-patched cargo entry: {json:#}"
    );

    let out = run(
        &["scan", "--json", "--sync", "--yes", "--cwd", cwd],
        root,
        &proxy_url,
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "scan --sync must exit 0\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        manifest_pruned(&json),
        vec![serde_json::json!(ryu)],
        "only the pristine dropped crate is pruned: {json:#}"
    );
    let warnings = json["warnings"].as_array().cloned().unwrap_or_default();
    assert!(
        warnings
            .iter()
            .any(|w| w["code"] == "cargo_cache_patch_kept"
                && w["detail"].as_str().is_some_and(|d| d.contains(itoa))),
        "the kept entry must be explained: {json:#}"
    );
    let m = read_manifest();
    assert!(
        m["patches"].get(itoa).is_some(),
        "itoa entry dropped: {m:#}"
    );
    assert!(m["patches"].get(ryu).is_none(), "ryu entry kept: {m:#}");
    assert!(
        socket.join("blobs").join(git_sha256(patched)).exists(),
        "a kept entry's afterHash blob was swept"
    );
    assert_eq!(std::fs::read(itoa_old.join("src/lib.rs")).unwrap(), patched);

    // The prune sweep keeps afterHash blobs only (an online rollback
    // downloads originals on demand); stage the original as `repair` would
    // so the rollback below can run offline.
    std::fs::write(socket.join("blobs").join(git_sha256(orig)), orig).unwrap();

    // The kept record still restores the unlocked shared copy.
    let out = run(
        &["rollback", itoa, "--json", "--offline", "--cwd", cwd],
        root,
        &proxy_url,
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "rollback must exit 0\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(
        std::fs::read(itoa_old.join("src/lib.rs")).unwrap(),
        orig,
        "rollback must restore the shared cache copy"
    );
    let m = read_manifest();
    assert!(
        m["patches"].get(itoa).is_none(),
        "rolled-back entry kept: {m:#}"
    );
}

/// #1278 with a `cargo vendor` dir: the crawl then searches only
/// `vendor/`, but an apply from before `cargo vendor` patched the shared
/// registry copy, which must still keep its record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_keeps_shared_cache_entry_behind_a_cargo_vendor_dir() {
    let server = start_proxy().await;
    let proxy_url = server.uri();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cwd = root.to_str().unwrap();

    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"myapp\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let orig: &[u8] = b"pub fn fmt() {}\n";
    let patched: &[u8] = b"pub fn fmt() {}\npub fn socket_patched() {}\n";
    // The vendored (crawled) crate keeps the crawl non-empty.
    let vendored = root.join("vendor/itoa");
    std::fs::create_dir_all(&vendored).unwrap();
    std::fs::write(
        vendored.join("Cargo.toml"),
        "[package]\nname = \"itoa\"\nversion = \"1.0.17\"\n",
    )
    .unwrap();
    let registry = root.join(".cargo/registry/src/index.crates.io-test");
    let itoa_old = fake_registry_crate(&registry, "itoa", "1.0.11", patched);
    // The source replacement that makes `vendor/` cargo's source (#338).
    std::fs::write(
        root.join(".cargo/config.toml"),
        "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"vendor\"\n",
    )
    .unwrap();

    let socket = root.join(".socket");
    let itoa = "pkg:cargo/itoa@1.0.11";
    let manifest = serde_json::json!({ "patches": {
        itoa: manifest_record(&socket, "12780000-0000-4000-8000-000000000003", orig, patched),
    }});
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let out = run(
        &["scan", "--json", "--sync", "--yes", "--cwd", cwd],
        root,
        &proxy_url,
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "scan --sync must exit 0:\n{stdout}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        manifest_pruned(&json),
        Vec::<serde_json::Value>::new(),
        "{json:#}"
    );
    let m: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(socket.join("manifest.json")).unwrap())
            .unwrap();
    assert!(
        m["patches"].get(itoa).is_some(),
        "itoa entry dropped: {m:#}"
    );
    assert_eq!(std::fs::read(itoa_old.join("src/lib.rs")).unwrap(), patched);

    // The warning's remedy: `rollback --global` reaches the hidden copy.
    std::fs::write(socket.join("blobs").join(git_sha256(orig)), orig).unwrap();
    let out = run(
        &[
            "rollback",
            itoa,
            "--global",
            "--json",
            "--offline",
            "--cwd",
            cwd,
        ],
        root,
        &proxy_url,
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "rollback --global must exit 0:\n{stdout}"
    );
    assert_eq!(std::fs::read(itoa_old.join("src/lib.rs")).unwrap(), orig);
}

/// #339: `$CARGO_HOME/registry/src` holds one extracted copy of a crate
/// per registry index dir (`index.crates.io-6f17d22bba15001f` for cargo
/// 1.70–1.84, `index.crates.io-1949cf8c6b5b557f` for cargo ≥ 1.85), so
/// two toolchains sharing a `CARGO_HOME` each build their own copy. Agent
/// mode must patch, check, attest and restore EVERY copy, not just the
/// first index dir in listing order: otherwise the project built by the
/// other cargo compiles the unpatched crate while `apply` reports success
/// and `vex` attests `not_affected`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_mode_covers_every_registry_index_copy() {
    let server = start_proxy().await;
    let proxy_url = server.uri();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cwd = root.to_str().unwrap();

    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"myapp\"\nversion = \"0.1.0\"\n\n[dependencies]\ncfg-if = \"=1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
         [[package]]\nname = \"myapp\"\nversion = \"0.1.0\"\ndependencies = [\n \"cfg-if\",\n]\n",
    )
    .unwrap();

    let orig: &[u8] = b"pub fn cfg() {}\n";
    let patched: &[u8] = b"pub fn cfg() {}\npub fn socket_patched() {}\n";
    let src = root.join(".cargo/registry/src");
    let copies = [
        fake_registry_crate(
            &src.join("index.crates.io-1949cf8c6b5b557f"),
            "cfg-if",
            "1.0.0",
            orig,
        ),
        fake_registry_crate(
            &src.join("index.crates.io-6f17d22bba15001f"),
            "cfg-if",
            "1.0.0",
            orig,
        ),
    ];
    // A private registry's crate of the same name@version is another
    // crate: agent mode must leave it alone.
    let corp = fake_registry_crate(
        &src.join("corp.example-0123456789abcdef"),
        "cfg-if",
        "1.0.0",
        b"pub fn corp() {}\n",
    );
    let lib = |copy: &PathBuf| std::fs::read(copy.join("src/lib.rs")).unwrap();

    let socket = root.join(".socket");
    let purl = "pkg:cargo/cfg-if@1.0.0";
    // vex attests only patches that carry vulnerability metadata.
    let mut record = manifest_record(
        &socket,
        "33900000-0000-4000-8000-000000000001",
        orig,
        patched,
    );
    record["vulnerabilities"] = serde_json::json!({ "GHSA-xxxx-xxxx-xxxx": {
        "cves": ["CVE-2024-0001"],
        "summary": "s",
        "severity": "high",
        "description": "d",
    }});
    let manifest = serde_json::json!({ "patches": { purl: record } });
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    // apply patches both copies.
    let out = run(
        &["apply", "--json", "--offline", "--cwd", cwd],
        root,
        &proxy_url,
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "apply must exit 0\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for copy in &copies {
        assert_eq!(
            lib(copy),
            patched,
            "apply left {} unpatched\nstdout:\n{stdout}",
            copy.display()
        );
    }
    assert_eq!(
        lib(&corp),
        b"pub fn corp() {}\n",
        "apply patched another registry's crate"
    );

    // Baselines: with every copy patched the check passes and vex attests.
    let out = run(
        &["apply", "--check", "--json", "--offline", "--cwd", cwd],
        root,
        &proxy_url,
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "apply --check must pass with every copy patched\nstdout:\n{stdout}"
    );
    let vex_args = [
        "vex",
        "--offline",
        "--product",
        "pkg:cargo/myapp@0.1.0",
        "--cwd",
        cwd,
    ];
    let out = run(&vex_args, root, &proxy_url).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("not_affected"),
        "vex must attest with every copy patched\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // A copy re-extracted pristine (another cargo fetched it again) must
    // fail the CI gate instead of reading as in sync.
    std::fs::write(copies[1].join("src/lib.rs"), orig).unwrap();
    let out = run(
        &["apply", "--check", "--json", "--offline", "--cwd", cwd],
        root,
        &proxy_url,
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "apply --check must fail while {} is unpatched\nstdout:\n{stdout}",
        copies[1].display()
    );

    // ... and must keep vex from attesting the patch.
    let out = run(&vex_args, root, &proxy_url).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("not_affected"),
        "vex attested a patch one built copy lacks\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // Re-apply fixes the pristine copy; rollback then restores both.
    let out = run(
        &["apply", "--json", "--offline", "--cwd", cwd],
        root,
        &proxy_url,
    )
    .await;
    assert!(out.status.success(), "re-apply must exit 0");
    for copy in &copies {
        assert_eq!(lib(copy), patched, "re-apply left {}", copy.display());
    }
    let out = run(
        &["rollback", purl, "--json", "--offline", "--cwd", cwd],
        root,
        &proxy_url,
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "rollback must exit 0\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for copy in &copies {
        assert_eq!(
            lib(copy),
            orig,
            "rollback left {} patched\nstdout:\n{stdout}",
            copy.display()
        );
    }
    assert_eq!(
        lib(&corp),
        b"pub fn corp() {}\n",
        "rollback touched another registry's crate"
    );
}

// ---------------------------------------------------------------------------
// #2909: a project whose cargo config replaces crates.io with a registry
// mirror or a local registry builds the copy in that source's directory of
// the cache, and a crates.io copy of the same release is often beside it.
// ---------------------------------------------------------------------------

const MIRROR_PURL: &str = "pkg:cargo/cfg-if@1.0.0";
const MIRROR_ORIG: &[u8] = b"pub fn cfg() {}\n";
const MIRROR_PATCHED: &[u8] = b"pub fn cfg() {}\npub fn socket_patched() {}\n";
/// Stands in for the `.crate` archive crates.io publishes for the release:
/// a mirror serves the same bytes, and `Cargo.lock` records their SHA-256.
const MIRROR_ARCHIVE: &[u8] = b"cfg-if 1.0.0, the archive crates.io publishes";
/// The directory names cargo 1.93.1 gave a sparse mirror and crates.io.
const MIRROR_DIR: &str = "mirror.corp.example-0123456789abcdef";
const CRATES_IO_DIR: &str = "index.crates.io-1949cf8c6b5b557f";

/// Write `<cargo home>/registry/cache/<index>/cfg-if-1.0.0.crate`, where
/// cargo keeps the archive it unpacked a registry's copy from.
fn fake_registry_archive(cargo_home: &Path, index: &str, bytes: &[u8]) {
    let dir = cargo_home.join("registry/cache").join(index);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("cfg-if-1.0.0.crate"), bytes).unwrap();
}

/// `<root>/proj` locks `cfg-if` 1.0.0 from crates.io (source replacement
/// keeps the crates.io source and checksum in the lock) and holds an
/// agent-mode record for it. `config` is its `.cargo/config.toml`. Returns
/// the project and the cargo home's `registry/src`.
fn replaced_project(root: &Path, config: &str) -> (PathBuf, PathBuf) {
    let proj = root.join("proj");
    std::fs::create_dir_all(proj.join(".cargo")).unwrap();
    std::fs::write(
        proj.join("Cargo.toml"),
        "[package]\nname = \"myapp\"\nversion = \"0.1.0\"\n\n[dependencies]\ncfg-if = \"=1.0.0\"\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("Cargo.lock"),
        format!(
            "version = 3\n\n[[package]]\nname = \"cfg-if\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
             checksum = \"{}\"\n\n\
             [[package]]\nname = \"myapp\"\nversion = \"0.1.0\"\ndependencies = [\n \"cfg-if\",\n]\n",
            common::sha256_hex(MIRROR_ARCHIVE)
        ),
    )
    .unwrap();
    std::fs::write(proj.join(".cargo/config.toml"), config).unwrap();
    let socket = proj.join(".socket");
    let mut record = manifest_record(
        &socket,
        "33900000-0000-4000-8000-000000000002",
        MIRROR_ORIG,
        MIRROR_PATCHED,
    );
    record["vulnerabilities"] = serde_json::json!({ "GHSA-xxxx-xxxx-xxxx": {
        "cves": ["CVE-2024-0001"],
        "summary": "s",
        "severity": "high",
        "description": "d",
    }});
    let manifest = serde_json::json!({ "patches": { MIRROR_PURL: record } });
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    (proj, root.join(".cargo/registry/src"))
}

/// [`replaced_project`] behind a sparse registry mirror, with the copy the
/// project builds (the mirror's) and a crates.io copy of the same release
/// in the cache, each beside the archive cargo unpacked it from. Returns
/// the project, the mirror's copy and the crates.io copy.
fn mirrored_project(root: &Path, mirror_lib: &[u8], crates_io_lib: &[u8]) -> [PathBuf; 3] {
    let (proj, src) = replaced_project(
        root,
        "[source.crates-io]\nreplace-with = \"corp\"\n\n[source.corp]\n\
         registry = \"sparse+https://mirror.corp.example/index/\"\n",
    );
    let mirror = fake_registry_crate(&src.join(MIRROR_DIR), "cfg-if", "1.0.0", mirror_lib);
    let crates_io = fake_registry_crate(&src.join(CRATES_IO_DIR), "cfg-if", "1.0.0", crates_io_lib);
    for index in [MIRROR_DIR, CRATES_IO_DIR] {
        fake_registry_archive(&root.join(".cargo"), index, MIRROR_ARCHIVE);
    }
    [proj, mirror, crates_io]
}

fn lib_of(copy: &Path) -> Vec<u8> {
    std::fs::read(copy.join("src/lib.rs")).unwrap()
}

/// The control: with the mirror's copy alone in the cache, agent mode
/// patches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_behind_a_mirror_patches_the_only_copy() {
    let server = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, mirror, crates_io] = mirrored_project(root, MIRROR_ORIG, MIRROR_ORIG);
    std::fs::remove_dir_all(crates_io.parent().unwrap()).unwrap();
    let cwd = proj.to_str().unwrap();

    let out = run(
        &["apply", "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "apply must exit 0\n{stdout}");
    assert_eq!(
        lib_of(&mirror),
        MIRROR_PATCHED,
        "apply left the mirror's copy unpatched\n{stdout}"
    );
}

/// With a crates.io copy of the same release beside the mirror's, `apply`
/// must still patch the copy this project's cargo compiles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_behind_a_mirror_patches_the_copy_the_project_builds() {
    let server = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, mirror, _crates_io] = mirrored_project(root, MIRROR_ORIG, MIRROR_ORIG);
    let cwd = proj.to_str().unwrap();

    let out = run(
        &["apply", "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success() || lib_of(&mirror) == MIRROR_PATCHED,
        "apply exited 0 and left the copy this project builds ({}) unpatched\n{stdout}",
        mirror.display()
    );
}

/// The copy this project builds is unpatched and the crates.io copy holds
/// the patch: the check must fail and `vex` must not attest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn check_and_vex_behind_a_mirror_judge_the_copy_the_project_builds() {
    let server = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, _mirror, _crates_io] = mirrored_project(root, MIRROR_ORIG, MIRROR_PATCHED);
    let cwd = proj.to_str().unwrap();

    let out = run(
        &[
            "vex",
            "--offline",
            "--product",
            "pkg:cargo/myapp@0.1.0",
            "--cwd",
            cwd,
        ],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("not_affected"),
        "vex attested a patch the copy this project builds lacks\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let out = run(
        &["apply", "--check", "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "apply --check passed while the copy this project builds is unpatched\n{stdout}"
    );
}

/// The copy this project builds holds the patch (applied while it was the
/// only copy) and a crates.io copy arrived later: an undo must not drop the
/// record and leave that copy patched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_behind_a_mirror_never_strands_the_copy_the_project_builds() {
    let server = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, mirror, _crates_io] = mirrored_project(root, MIRROR_PATCHED, MIRROR_ORIG);
    let cwd = proj.to_str().unwrap();

    let out = run(
        &["rollback", MIRROR_PURL, "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let record_kept = std::fs::read_to_string(proj.join(".socket/manifest.json"))
        .unwrap()
        .contains(MIRROR_PURL);
    assert!(
        record_kept || lib_of(&mirror) == MIRROR_ORIG,
        "rollback (exit {:?}) dropped the record and left the copy this project builds patched\n{stdout}",
        out.status.code()
    );
}

/// `rollback <purl> <extra>` in `proj`, then: the record is still there,
/// or the mirror's copy is back on its original file. Returns whether the
/// record is still there.
async fn assert_rollback_never_strands(
    root: &Path,
    proj: &Path,
    mirror: &Path,
    extra: &[&str],
) -> bool {
    let server = start_proxy().await;
    let mut args = vec!["rollback", MIRROR_PURL, "--json", "--offline", "--cwd"];
    args.push(proj.to_str().unwrap());
    args.extend(extra);
    let out = run(&args, root, &server.uri()).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let record_kept = std::fs::read_to_string(proj.join(".socket/manifest.json"))
        .unwrap()
        .contains(MIRROR_PURL);
    assert!(
        record_kept || lib_of(mirror) == MIRROR_ORIG,
        "rollback {extra:?} (exit {:?}) dropped the record and left the mirror's copy patched\n{stdout}",
        out.status.code()
    );
    record_kept
}

/// `apply` patched the mirror's copy and the crates.io one, and the
/// project dropped the mirror from its cargo config before the undo. The
/// lock still pins the archive, and the undo still finds every copy that
/// `apply` reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_finds_the_mirrors_copy_after_the_mirror_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, mirror, _crates_io] = mirrored_project(root, MIRROR_PATCHED, MIRROR_PATCHED);
    std::fs::remove_file(proj.join(".cargo/config.toml")).unwrap();
    assert_rollback_never_strands(root, &proj, &mirror, &[]).await;
}

/// The same after `cargo vendor`: the project crawl reads `vendor/`, the
/// undo keeps the record over the cache copies and names `rollback -g`,
/// and that global lookup has no lock to ask. The crates.io archive in the
/// cache still says which copies are the crate's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_finds_the_mirrors_copy_after_cargo_vendor() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, mirror, crates_io] = mirrored_project(root, MIRROR_PATCHED, MIRROR_PATCHED);
    fake_registry_crate(&proj.join("vendor"), "cfg-if", "1.0.0", MIRROR_ORIG);
    std::fs::rename(proj.join("vendor/cfg-if-1.0.0"), proj.join("vendor/cfg-if")).unwrap();
    std::fs::write(
        proj.join(".cargo/config.toml"),
        "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"vendor\"\n",
    )
    .unwrap();
    assert!(
        assert_rollback_never_strands(root, &proj, &mirror, &[]).await,
        "the project's own undo keeps the record of the patched cache copies"
    );
    assert_rollback_never_strands(root, &proj, &mirror, &["--global"]).await;
    assert_eq!(
        lib_of(&crates_io),
        MIRROR_ORIG,
        "rollback -g left the crates.io copy patched"
    );
}

/// A trimmed cache keeps the unpacked crates and no archive, so nothing
/// says which registry's crate the mirror's copy is. Behind a mirror it
/// may be the copy the build reads, so it still counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_mode_behind_a_mirror_covers_a_copy_whose_archive_is_gone() {
    let server = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, mirror, _crates_io] = mirrored_project(root, MIRROR_ORIG, MIRROR_ORIG);
    std::fs::remove_dir_all(root.join(".cargo/registry/cache")).unwrap();
    let cwd = proj.to_str().unwrap();

    let out = run(
        &["apply", "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success() || lib_of(&mirror) == MIRROR_PATCHED,
        "apply exited 0 and left the copy this project builds unpatched\n{stdout}"
    );
    assert_rollback_never_strands(root, &proj, &mirror, &[]).await;
}

/// An archive that is there and cannot be read says nothing about the
/// copy beside it. The copy still counts: the check fails while it is
/// unpatched, and an undo does not drop its record over it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mirrors_unreadable_archive_never_hides_its_copy() {
    // A directory where the archive should be reads as an error for every
    // user, root included.
    let unreadable = |root: &Path| {
        let archive = root
            .join(".cargo/registry/cache")
            .join(MIRROR_DIR)
            .join("cfg-if-1.0.0.crate");
        std::fs::remove_file(&archive).unwrap();
        std::fs::create_dir(&archive).unwrap();
    };

    let server = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, _mirror, _crates_io] = mirrored_project(root, MIRROR_ORIG, MIRROR_PATCHED);
    unreadable(root);
    let out = run(
        &[
            "apply",
            "--check",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "apply --check passed while the mirror's copy is unpatched\n{stdout}"
    );

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, mirror, _crates_io] = mirrored_project(root, MIRROR_PATCHED, MIRROR_ORIG);
    unreadable(root);
    assert_rollback_never_strands(root, &proj, &mirror, &[]).await;
}

/// The same undo once `cargo update` moved the lock off the release
/// (#1278's state): the lock no longer says which archive the crate's is,
/// and the crates.io archive in the cache still does. `scan --sync` must
/// keep the record while the mirror's copy holds the patch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_behind_a_mirror_keeps_the_record_of_a_copy_the_lock_left() {
    let server = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, mirror, _crates_io] = mirrored_project(root, MIRROR_PATCHED, MIRROR_ORIG);
    let lock = std::fs::read_to_string(proj.join("Cargo.lock")).unwrap();
    std::fs::write(proj.join("Cargo.lock"), lock.replace("1.0.0", "1.0.4")).unwrap();
    let cwd = proj.to_str().unwrap();

    let out = run(
        &["scan", "--json", "--sync", "--yes", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let record_kept = std::fs::read_to_string(proj.join(".socket/manifest.json"))
        .unwrap()
        .contains(MIRROR_PURL);
    assert!(
        record_kept || lib_of(&mirror) == MIRROR_ORIG,
        "scan --sync (exit {:?}) dropped the record and left the mirror's copy patched\n{stdout}",
        out.status.code()
    );
}

/// A registry on the mirror's host that is not the mirror (a private
/// repository of the same Artifactory, a hosted Socket patch registry) can
/// unpack another crate under the same name and version. Its archive is
/// not the one the lock pins, so agent mode leaves it alone (#339) while
/// it patches and restores the mirror's copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_mode_behind_a_mirror_leaves_another_registrys_crate_alone() {
    let server = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, mirror, crates_io] = mirrored_project(root, MIRROR_ORIG, MIRROR_ORIG);
    let private = "mirror.corp.example-fedcba9876543210";
    // The very bytes the record patches, from another archive.
    let other = fake_registry_crate(
        &root.join(".cargo/registry/src").join(private),
        "cfg-if",
        "1.0.0",
        MIRROR_ORIG,
    );
    fake_registry_archive(&root.join(".cargo"), private, b"another crate's archive");
    let cwd = proj.to_str().unwrap();

    let out = run(
        &["apply", "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "apply must exit 0\n{stdout}");
    for copy in [&mirror, &crates_io] {
        assert_eq!(
            lib_of(copy),
            MIRROR_PATCHED,
            "apply left {} unpatched\n{stdout}",
            copy.display()
        );
    }
    assert_eq!(
        lib_of(&other),
        MIRROR_ORIG,
        "apply patched another registry's crate\n{stdout}"
    );

    std::fs::write(other.join("src/lib.rs"), MIRROR_PATCHED).unwrap();
    let out = run(
        &["rollback", MIRROR_PURL, "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "rollback must exit 0\n{stdout}");
    for copy in [&mirror, &crates_io] {
        assert_eq!(
            lib_of(copy),
            MIRROR_ORIG,
            "rollback left {} patched\n{stdout}",
            copy.display()
        );
    }
    assert_eq!(
        lib_of(&other),
        MIRROR_PATCHED,
        "rollback wrote another registry's crate\n{stdout}"
    );
}

/// A project behind a mirror moved the crate from its agent-mode patch to
/// a hosted pin: the lock now takes the release from the patch registry,
/// whose copy holds the record's patched bytes. In a trimmed cache nothing
/// but the lock says whose copy that is, and the lock holds no crates.io
/// package of the release, so the build reads no mirror's copy of it. An
/// undo of the old record must never put the pinned copy back on unpatched
/// files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_behind_a_mirror_never_writes_a_hosted_pins_copy_whose_archive_is_gone() {
    let server = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, _mirror, crates_io] = mirrored_project(root, MIRROR_ORIG, MIRROR_PATCHED);
    let hosted = fake_registry_crate(
        &root.join(".cargo/registry/src/patch.registry.example-1111111111111111"),
        "cfg-if",
        "1.0.0",
        MIRROR_PATCHED,
    );
    let lock = std::fs::read_to_string(proj.join("Cargo.lock")).unwrap();
    let pinned = lock
        .replace(
            "registry+https://github.com/rust-lang/crates.io-index",
            "sparse+https://patch.registry.example/cargo/index/",
        )
        .replace(
            &common::sha256_hex(MIRROR_ARCHIVE),
            &common::sha256_hex(b"the patched crate's archive"),
        );
    assert_ne!(pinned, lock);
    std::fs::write(proj.join("Cargo.lock"), pinned).unwrap();
    std::fs::remove_dir_all(root.join(".cargo/registry/cache")).unwrap();
    let cwd = proj.to_str().unwrap();

    let out = run(
        &["rollback", MIRROR_PURL, "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        lib_of(&hosted),
        MIRROR_PATCHED,
        "rollback (exit {:?}) wrote the copy the lock pins to another registry\n{stdout}",
        out.status.code()
    );
    assert_eq!(
        lib_of(&crates_io),
        MIRROR_ORIG,
        "rollback left the crates.io copy patched\n{stdout}"
    );
}

/// A link under the crate's name in another registry's directory is
/// nothing cargo unpacked there, and it has no archive. Behind a mirror a
/// copy without an archive counts only when it is a crate directory, so
/// agent mode never writes through such a link, as it never did beside a
/// crates.io copy.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_mode_behind_a_mirror_never_follows_a_link_with_no_archive() {
    let server = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let [proj, mirror, crates_io] = mirrored_project(root, MIRROR_ORIG, MIRROR_ORIG);
    let outside = fake_registry_crate(&root.join("elsewhere"), "cfg-if", "1.0.0", MIRROR_ORIG);
    let other = root.join(".cargo/registry/src/other.example-0000000000000000");
    std::fs::create_dir_all(&other).unwrap();
    std::os::unix::fs::symlink(&outside, other.join("cfg-if-1.0.0")).unwrap();
    let cwd = proj.to_str().unwrap();

    let out = run(
        &["apply", "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        lib_of(&outside),
        MIRROR_ORIG,
        "apply (exit {:?}) wrote through a link in another registry's directory\n{stdout}",
        out.status.code()
    );
    assert!(out.status.success(), "apply must exit 0\n{stdout}");
    for copy in [&mirror, &crates_io] {
        assert_eq!(
            lib_of(copy),
            MIRROR_PATCHED,
            "apply left {} unpatched\n{stdout}",
            copy.display()
        );
    }

    // The same for the undo: a link that holds the patched bytes is not
    // a copy the record's patch went to.
    std::fs::write(outside.join("src/lib.rs"), MIRROR_PATCHED).unwrap();
    let out = run(
        &["rollback", MIRROR_PURL, "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        lib_of(&outside),
        MIRROR_PATCHED,
        "rollback (exit {:?}) wrote through a link in another registry's directory\n{stdout}",
        out.status.code()
    );
    assert!(out.status.success(), "rollback must exit 0\n{stdout}");
    for copy in [&mirror, &crates_io] {
        assert_eq!(
            lib_of(copy),
            MIRROR_ORIG,
            "rollback left {} patched\n{stdout}",
            copy.display()
        );
    }
}

/// A local registry (`cargo local-registry`) keeps its archives in its own
/// directory and cargo unpacks them under `registry/src/-<hash>`. That
/// copy is the one the project builds, with or without a crates.io copy
/// beside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_mode_covers_the_copy_a_local_registry_project_builds() {
    let server = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (proj, src) = replaced_project(
        root,
        "[source.crates-io]\nreplace-with = \"lr\"\n\n[source.lr]\nlocal-registry = \"registry\"\n",
    );
    std::fs::create_dir_all(proj.join("registry/index")).unwrap();
    std::fs::write(proj.join("registry/cfg-if-1.0.0.crate"), MIRROR_ARCHIVE).unwrap();
    let local = fake_registry_crate(
        &src.join("-340bac2c30504f9e"),
        "cfg-if",
        "1.0.0",
        MIRROR_ORIG,
    );
    let crates_io = fake_registry_crate(&src.join(CRATES_IO_DIR), "cfg-if", "1.0.0", MIRROR_ORIG);
    let cwd = proj.to_str().unwrap();

    let out = run(
        &["apply", "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "apply must exit 0\n{stdout}");
    assert_eq!(
        lib_of(&local),
        MIRROR_PATCHED,
        "apply exited 0 and left the copy this project builds ({}) unpatched\n{stdout}",
        local.display()
    );

    // Re-extracted pristine, the copy the project builds fails the check
    // while the crates.io copy still holds the patch.
    std::fs::write(local.join("src/lib.rs"), MIRROR_ORIG).unwrap();
    std::fs::write(crates_io.join("src/lib.rs"), MIRROR_PATCHED).unwrap();
    let out = run(
        &["apply", "--check", "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success(),
        "apply --check passed while the copy this project builds is unpatched\n{stdout}"
    );
}

/// cargo 1.85+ on the git protocol (`registries.crates-io.protocol =
/// "git"`) names the crates.io index directory `github.com-25cdd57fae9f0462`
/// (cargo 1.93.1 creates `registry/index/github.com-25cdd57fae9f0462`).
/// It is a crates.io copy like the two sparse ones of #339.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_mode_covers_the_git_protocol_copy_of_cargo_1_85() {
    let server = start_proxy().await;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // No mirror here: both copies are crates.io's own.
    let (proj, src) = replaced_project(root, "");
    let copies = [CRATES_IO_DIR, "github.com-25cdd57fae9f0462"]
        .map(|index| fake_registry_crate(&src.join(index), "cfg-if", "1.0.0", MIRROR_ORIG));
    let cwd = proj.to_str().unwrap();

    let out = run(
        &["apply", "--json", "--offline", "--cwd", cwd],
        root,
        &server.uri(),
    )
    .await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "apply must exit 0\n{stdout}");
    for copy in &copies {
        assert_eq!(
            lib_of(copy),
            MIRROR_PATCHED,
            "apply exited 0 and left {} unpatched\n{stdout}",
            copy.display()
        );
    }
}

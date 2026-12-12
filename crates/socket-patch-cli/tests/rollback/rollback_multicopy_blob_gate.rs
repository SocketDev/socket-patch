//! Regression: the before-blob gate's download decision must probe EVERY
//! physical copy of a duplicated package, not just the first-discovered
//! (root) copy.
//!
//! Copies drift independently: `npm install` can restore the hoisted root
//! copy to original bytes while a nested duplicate stays patched. Before-
//! blobs are downloaded on demand (the cleanup sweep retains only afterHash
//! blobs), so the gate is the ONLY place an online rollback fetches them.
//! When the gate verified only the representative first copy — which was
//! already original — it concluded no blob was needed, skipped the download,
//! and the rollback loop then failed the still-patched nested copy with
//! `MissingBlob` ("Re-download the patch to enable rollback") on a run that
//! was online and could have fetched the blob. Every retry failed the same
//! way.
//!
//! The stub server plays the authenticated API so the test is hermetic.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use crate::common::{binary, git_sha256, hermetic_command};

/// Minimal HTTP stub playing the authenticated API: serves blobs at
/// paths ending in `/patches/blob/<hash>`, 404 otherwise, and records
/// every request path. The accept thread is detached; it dies with the test
/// process. Same shape as `remove_rollback_api_overrides.rs`.
fn spawn_blob_server(blobs: Vec<Vec<u8>>) -> (u16, Arc<Mutex<Vec<String>>>) {
    let entries: Vec<_> = blobs
        .into_iter()
        .map(|bytes| (format!("/patches/blob/{}", git_sha256(&bytes)), bytes))
        .collect();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub server");
    let port = listener.local_addr().unwrap().port();
    let paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&paths);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        head.extend_from_slice(&buf[..n]);
                        if head.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let head = String::from_utf8_lossy(&head).to_string();
            let path = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            seen.lock().unwrap().push(path.clone());
            let response = if let Some((_, blob)) =
                entries.iter().find(|(suffix, _)| path.ends_with(suffix))
            {
                let mut r = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    blob.len()
                )
                .into_bytes();
                r.extend_from_slice(blob);
                r
            } else {
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            };
            let _ = stream.write_all(&response);
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    });
    (port, paths)
}

fn write_copy(pkg_dir: &Path, name: &str, version: &str, index_bytes: &[u8]) -> PathBuf {
    std::fs::create_dir_all(pkg_dir).unwrap();
    std::fs::write(
        pkg_dir.join("package.json"),
        format!(r#"{{ "name": "{name}", "version": "{version}" }}"#),
    )
    .unwrap();
    let index = pkg_dir.join("index.js");
    std::fs::write(&index, index_bytes).unwrap();
    index
}

/// Lay down a root project with TWO real copies of `gatedup@1.0.0` whose
/// bytes DIVERGE: the hoisted root copy (discovered first — root-copy-first
/// is pinned at the dispatch layer) is already at its ORIGINAL bytes, while
/// the nested copy under `parent` is still PATCHED. The before-blob is
/// deliberately absent (before-blobs are on-demand and never retained), so
/// only the gate's download can make the nested copy's restore possible.
/// Returns `(index_a, index_b, before_hash, original, patched)`.
fn build_diverged_two_copy_tree(root: &Path) -> (PathBuf, PathBuf, String, Vec<u8>, Vec<u8>) {
    let name = "gatedup";
    let version = "1.0.0";
    let purl = "pkg:npm/gatedup@1.0.0";
    let original = b"module.exports = function(){ return 'VULNERABLE'; };\n".to_vec();
    let mut patched = original.clone();
    patched.extend_from_slice(b"// SOCKET-PATCHED-GATE\n");
    let before_hash = git_sha256(&original);
    let after_hash = git_sha256(&patched);
    assert_ne!(before_hash, after_hash, "fixture must be non-degenerate");

    std::fs::write(
        root.join("package.json"),
        r#"{ "name": "gate-root", "version": "0.0.0" }"#,
    )
    .unwrap();

    // Copy A — hoisted at the root node_modules, ALREADY ORIGINAL.
    let index_a = write_copy(
        &root.join("node_modules").join(name),
        name,
        version,
        &original,
    );
    // Copy B — a genuine second physical copy nested under `parent`,
    // STILL PATCHED.
    let index_b = write_copy(
        &root
            .join("node_modules")
            .join("parent")
            .join("node_modules")
            .join(name),
        name,
        version,
        &patched,
    );
    write_copy(
        &root.join("node_modules").join("parent"),
        "parent",
        "1.0.0",
        b"module.exports = require('gatedup');\n",
    );

    let socket = root.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    // The before-blob is deliberately ABSENT from .socket/blobs.
    std::fs::write(
        socket.join("manifest.json"),
        format!(
            r#"{{ "patches": {{
                "{purl}": {{
                    "uuid": "55555555-5555-4555-8555-555555555555",
                    "exportedAt": "2024-01-01T00:00:00Z",
                    "files": {{ "package/index.js": {{
                        "beforeHash": "{before_hash}", "afterHash": "{after_hash}"
                    }}}},
                    "vulnerabilities": {{}}, "description": "gate multi-copy fixture",
                    "license": "MIT", "tier": "free"
                }}
            }}}}"#
        ),
    )
    .unwrap();

    (index_a, index_b, before_hash, original, patched)
}

/// A `rollback` command through the shared hermetic builder, so behavior is
/// driven only by the flags under test.
fn rollback_cmd(cwd: &Path) -> Command {
    let mut cmd = hermetic_command(&binary());
    cmd.arg("rollback").current_dir(cwd);
    cmd
}

/// An online rollback must download a before-blob that only a NESTED
/// duplicate copy needs. A gate that verified the root copy alone (already
/// original, so "no blob needed") would skip the download and fail the
/// nested copy with `MissingBlob` while it stayed patched, forever.
#[test]
fn rollback_downloads_blob_needed_only_by_nested_duplicate_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (index_a, index_b, before_hash, original, patched) = build_diverged_two_copy_tree(root);

    // Pre-check the divergence the gate must see through.
    assert_eq!(std::fs::read(&index_a).unwrap(), original);
    assert_eq!(std::fs::read(&index_b).unwrap(), patched);

    let (port, seen_paths) = spawn_blob_server(vec![original.clone()]);

    let out = rollback_cmd(root)
        .args([
            "--json",
            "--ecosystems",
            "npm",
            "--api-url",
            &format!("http://127.0.0.1:{port}"),
            "--api-token",
            "test-token",
            "--org",
            "testorg",
        ])
        .output()
        .expect("run socket-patch rollback");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    // The gate must have fetched the blob the nested copy needs.
    let blob_requests: Vec<String> = seen_paths
        .lock()
        .unwrap()
        .iter()
        .filter(|p| p.contains("/patches/blob/"))
        .cloned()
        .collect();
    assert_eq!(
        blob_requests,
        vec![format!("/v0/orgs/testorg/patches/blob/{before_hash}")],
        "the gate must download the before-blob the still-patched nested \
         copy needs, even though the root copy is already original.\n\
         stdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "online rollback must succeed once the blob is fetched.\n\
         stdout: {stdout}\nstderr: {stderr}"
    );
    // Both copies end at original bytes: A untouched, B restored.
    assert_eq!(
        std::fs::read(&index_a).unwrap(),
        original,
        "root copy must stay at its original bytes"
    );
    assert_eq!(
        std::fs::read(&index_b).unwrap(),
        original,
        "nested copy must be RESTORED (it was left patched when the gate \
         only probed the root copy)"
    );
    let v: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("rollback must emit JSON: {e}; stdout={stdout}"));
    assert_eq!(v["status"], "success", "envelope={v}");
    assert_eq!(v["summary"]["failed"], 0, "envelope={v}");
}

/// Anti-overshoot guard: when EVERY copy is already original, the absent
/// before-blob is needed by nothing — the gate must not fetch it or abort,
/// even offline. Pins that probing every copy doesn't turn a fully
/// rolled-back tree into a gate failure.
#[test]
fn rollback_offline_succeeds_when_every_copy_already_original() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (index_a, index_b, _before_hash, original, _patched) = build_diverged_two_copy_tree(root);
    // Rewrite the nested copy to original: no copy needs the blob now.
    std::fs::write(&index_b, &original).unwrap();

    let out = rollback_cmd(root)
        .args(["--json", "--offline", "--ecosystems", "npm"])
        .output()
        .expect("run socket-patch rollback");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "an all-already-original offline rollback must succeed.\n\
         stdout: {stdout}\nstderr: {stderr}"
    );
    let v: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("rollback must emit JSON: {e}; stdout={stdout}"));
    assert_eq!(v["status"], "success", "envelope={v}");
    assert_eq!(v["summary"]["failed"], 0, "envelope={v}");
    assert_eq!(std::fs::read(&index_a).unwrap(), original);
    assert_eq!(std::fs::read(&index_b).unwrap(), original);
}

/// Only the peer needs the original index.js. Only the importer needs
/// the original second.js. The gate must fetch both, once each.
fn store_peer_variant_rollback(
    store_dir: &str,
    plain_id: &str,
    variant_id: &str,
    lock: Option<(&str, &str)>,
) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (index_a, index_b, before_hash, original, patched) = build_diverged_two_copy_tree(root);
    std::fs::remove_dir_all(root.join("node_modules")).unwrap();
    let store = |id: &str| {
        root.join("node_modules")
            .join(store_dir)
            .join(id)
            .join("node_modules/gatedup")
    };
    let plain = write_copy(&store(plain_id), "gatedup", "1.0.0", &original);
    let variant = write_copy(&store(variant_id), "gatedup", "1.0.0", &patched);
    let importer = write_copy(
        &root.join("node_modules/gatedup"),
        "gatedup",
        "1.0.0",
        &original,
    );
    if let Some((name, text)) = lock {
        std::fs::write(root.join(name), text).unwrap();
    }
    let _ = (index_a, index_b);

    let second = b"original second file\n";
    let edited = b"patched second file\n";
    for index in [&plain, &variant] {
        std::fs::write(index.with_file_name("second.js"), second).unwrap();
    }
    std::fs::write(importer.with_file_name("second.js"), edited).unwrap();
    let manifest = root.join(".socket/manifest.json");
    let mut data: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    let second_hash = git_sha256(second);
    data["patches"]["pkg:npm/gatedup@1.0.0"]["files"]["package/second.js"] =
        serde_json::json!({"beforeHash": second_hash, "afterHash": git_sha256(edited)});
    std::fs::write(manifest, serde_json::to_vec(&data).unwrap()).unwrap();

    let (port, seen_paths) = spawn_blob_server(vec![original.clone(), second.to_vec()]);
    let out = rollback_cmd(root)
        .args([
            "--json",
            "--ecosystems",
            "npm",
            "--api-url",
            &format!("http://127.0.0.1:{port}"),
            "--api-token",
            "test-token",
            "--org",
            "testorg",
        ])
        .output()
        .expect("run socket-patch rollback");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let mut requests: Vec<_> = seen_paths
        .lock()
        .unwrap()
        .iter()
        .filter_map(|p| {
            p.strip_prefix("/v0/orgs/testorg/patches/blob/")
                .map(str::to_owned)
        })
        .collect();
    requests.sort();
    let mut expected = [before_hash, second_hash];
    expected.sort();
    assert_eq!(requests, expected, "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    for index in [&plain, &variant, &importer] {
        assert_eq!(
            std::fs::read(index.with_file_name("second.js")).unwrap(),
            second
        );
        assert_eq!(
            std::fs::read(index).unwrap(),
            original,
            "{}",
            index.display()
        );
    }
}

#[test]
fn rollback_downloads_blob_needed_only_by_a_vlt_store_peer_variant() {
    store_peer_variant_rollback(
        ".vlt",
        "~npm~gatedup@1.0.0",
        "~npm~gatedup@1.0.0~peer.0df72515a50372ba",
        Some((
            "vlt-lock.json",
            "{\n  \"lockfileVersion\": 1,\n  \"options\": {},\n  \"nodes\": {\n    \
             \"~npm~gatedup@1.0.0\": [0,\"gatedup\",\"sha512-G==\"],\n    \
             \"~npm~gatedup@1.0.0~peer.0df72515a50372ba\": [0,\"gatedup\",\"sha512-G==\"]\n  \
             },\n  \"edges\": {\n    \"file~_d gatedup\": \"prod 1.0.0 ~npm~gatedup@1.0.0\"\n  \
             }\n}\n",
        )),
    );
}

#[test]
fn rollback_downloads_blob_needed_only_by_a_pnpm_store_peer_variant() {
    store_peer_variant_rollback(".pnpm", "gatedup@1.0.0", "gatedup@1.0.0_react@18.2.0", None);
}

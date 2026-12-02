//! End-to-end: assert the typed JSON envelope `sidecars[]` shape
//! for every ecosystem's post-apply advisory path.
//!
//! These tests drive the `socket-patch apply` binary as a subprocess
//! against handcrafted package layouts (the same layouts the crawlers
//! find on real installs). For each ecosystem we:
//!
//!   1. Stage the package directory the crawler expects.
//!   2. Write `.socket/manifest.json` referencing a synthetic PURL.
//!   3. Drop the `after_hash` blob under `.socket/blobs/<hash>` so
//!      apply runs fully offline.
//!   4. Invoke `socket-patch apply --json` with `--global-prefix`
//!      pointed at the package root, plus any per-ecosystem env
//!      overrides (e.g. `NUGET_PACKAGES=<path>`, `GOMODCACHE=<path>`).
//!   5. Parse the JSON envelope and assert the structured
//!      `envelope.sidecars[]` record matches the ecosystem's
//!      expected `code` / `severity` / `files[]` contract.
//!
//! These are the load-bearing tests that lock the **typed** sidecar
//! JSON contract (codes are stable snake_case enum tags, severity is
//! a stable bucket) that downstream consumers — CI bots, the Socket
//! dashboard, jq pipelines, telemetry — branch on. A future refactor
//! that renames a code, flips a severity, or moves the data
//! elsewhere fires here loudly.
//!
//! Network: no. Toolchain: none. These run on every PR.

use std::path::Path;

use crate::common;

use common::{
    git_sha256, parse_json_envelope, run_with_env, write_blob, write_minimal_manifest, PatchEntry,
};
// The cargo sidecar test needs the bare (un-framed) digest used in
// `.cargo-checksum.json`.
use common::sha256_hex;

/// Helper: stage a package layout + manifest + blob, run apply, and
/// return the parsed JSON envelope.
///
/// `package_root` is the directory the crawler will be pointed at via
/// `--global-prefix`; the manifest lives in `cwd/.socket/`. The two
/// are separated because `--global-prefix` semantics expect the
/// ecosystem's root (e.g. `$GOMODCACHE`, `$NUGET_PACKAGES`, site-
/// packages) which is not the same as the `--cwd` where `.socket/`
/// lives.
///
/// `extra_env` adds env vars only to the child process (the parent's
/// env is untouched so tests stay parallel-safe).
fn apply_and_parse(
    cwd: &Path,
    package_root: &Path,
    extra_env: &[(&str, &str)],
) -> serde_json::Value {
    let (code, stdout, stderr) = run_with_env(
        cwd,
        &[
            "apply",
            "--json",
            "--cwd",
            cwd.to_str().unwrap(),
            "--global-prefix",
            package_root.to_str().unwrap(),
        ],
        extra_env,
    );
    if stdout.trim().is_empty() {
        panic!("socket-patch apply emitted no JSON.\nstderr:\n{stderr}");
    }
    let env = parse_json_envelope(&stdout);

    // Run-level contract: a sidecar record is meaningless unless the
    // underlying patch actually landed *and the run reported success*.
    // Every test in this file stages exactly one offline patch that
    // must apply cleanly, so lock the whole-run shape here once. This
    // closes the loophole where a regression that flips the run to
    // partialFailure / non-zero exit, mis-records the patch event, or
    // drops the summary count would still slip past the per-ecosystem
    // `sidecars[]` assertions below.
    assert_eq!(
        code, 0,
        "apply must exit 0 on a clean offline apply.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(
        env["command"], "apply",
        "envelope.command must be `apply`.\nenv: {env}"
    );
    assert_eq!(
        env["status"], "success",
        "apply must report status=success (not partialFailure/error).\nenv: {env}"
    );
    assert_eq!(
        env["dryRun"], false,
        "these applies are NOT dry runs — bytes must hit disk.\nenv: {env}"
    );
    assert_eq!(
        env.get("error"),
        None,
        "a successful apply must carry no top-level error.\nenv: {env}"
    );
    let summary = &env["summary"];
    assert_eq!(
        summary["applied"], 1,
        "exactly one package must be applied.\nenv: {env}"
    );
    assert_eq!(
        summary["failed"], 0,
        "no patch event may be `failed`.\nenv: {env}"
    );
    // The real apply path must have recorded an `applied` patch event —
    // proves the sidecar rode on an actual on-disk patch rather than a
    // fabricated / short-circuited record.
    let events = env["events"]
        .as_array()
        .unwrap_or_else(|| panic!("envelope.events must be an array.\nenv: {env}"));
    assert!(
        events.iter().any(|e| e["action"] == "applied"),
        "apply must record at least one `applied` event.\nenv: {env}"
    );

    env
}

/// Assert the per-ecosystem contract that a `sidecars[]` record JOINs
/// to an `applied` `events[]` record by `purl` (the documented schema
/// invariant downstream consumers rely on), and that the run produced
/// exactly the one sidecar record this test staged. Both the sidecar
/// `purl` and the event `purl` derive from the same `package_key`, so a
/// mismatch here means the wiring between the apply loop and the
/// sidecar emitter regressed.
fn assert_sidecar_joins_applied_event(env: &serde_json::Value, record: &serde_json::Value) {
    let sidecars = env["sidecars"].as_array().expect("sidecars array");
    assert_eq!(
        sidecars.len(),
        1,
        "exactly one sidecar record expected for a single staged package.\nenv: {env}"
    );
    let purl = record["purl"]
        .as_str()
        .unwrap_or_else(|| panic!("sidecar record.purl must be a string.\nrecord: {record}"));
    assert!(!purl.is_empty(), "sidecar record.purl must be non-empty");
    let events = env["events"].as_array().expect("events array");
    assert!(
        events
            .iter()
            .any(|e| e["purl"] == record["purl"] && e["action"] == "applied"),
        "sidecar record (purl={purl}) must JOIN to an `applied` event of the same purl.\nenv: {env}"
    );
}

/// Locate the first `envelope.sidecars[]` record matching the given
/// ecosystem tag, or panic with the full envelope on miss. Tests use
/// this to drill into the per-ecosystem record without re-implementing
/// the lookup five times.
fn find_sidecar_record<'a>(env: &'a serde_json::Value, ecosystem: &str) -> &'a serde_json::Value {
    let sidecars = env["sidecars"]
        .as_array()
        .unwrap_or_else(|| panic!("envelope.sidecars must be an array.\nenv: {env}"));
    sidecars
        .iter()
        .find(|s| s["ecosystem"] == ecosystem)
        .unwrap_or_else(|| {
            panic!(
                "envelope.sidecars must contain a record with ecosystem={ecosystem}.\nenv: {env}"
            )
        })
}

// ─────────────────────────────────────────────────────────────────────
// PyPI — `.dist-info/RECORD` rows rewritten; code = pypi_record_stale
// when they cannot be
// ─────────────────────────────────────────────────────────────────────

/// Without `--json` a sidecar advisory is a `Warning:` line on stderr.
/// Packages that are told the same thing share one line, which names them:
/// four distributions with no `RECORD` are one warning that names the first
/// three and counts the fourth. `--silent` mutes it, and a run that writes
/// nothing has none to print.
#[test]
fn sidecar_advisory_is_printed_in_human_output() {
    const NAMES: [&str; 4] = ["certifi", "idna", "requests", "urllib3"];
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let site_packages = cwd.join("site-packages");
    let (original, patched) = (b"# original\n", b"# patched\n");
    let (before, after) = (git_sha256(original), git_sha256(patched));
    let socket_dir = cwd.join(".socket");
    let mut patches = serde_json::Map::new();
    for name in NAMES {
        let dist_info = site_packages.join(format!("{name}-2.28.0.dist-info"));
        std::fs::create_dir_all(&dist_info).unwrap();
        std::fs::write(
            dist_info.join("METADATA"),
            format!("Metadata-Version: 2.1\nName: {name}\nVersion: 2.28.0\n"),
        )
        .unwrap();
        std::fs::write(site_packages.join(format!("{name}.py")), original).unwrap();
        patches.insert(
            format!("pkg:pypi/{name}@2.28.0"),
            serde_json::json!({
                "uuid": format!("20000001-0000-4001-8001-0000000000{:02}", patches.len()),
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": { format!("package/{name}.py"): { "beforeHash": before, "afterHash": after } },
                "vulnerabilities": {},
                "description": "advisory fixture",
                "license": "MIT",
                "tier": "free"
            }),
        );
    }
    std::fs::create_dir_all(&socket_dir).unwrap();
    std::fs::write(
        socket_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!({ "patches": patches })).unwrap(),
    )
    .unwrap();
    write_blob(&socket_dir, &after, patched);
    let apply = |extra: &[&str]| {
        let mut args = vec![
            "apply",
            "--cwd",
            cwd.to_str().unwrap(),
            "--global-prefix",
            site_packages.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        run_with_env(cwd, &args, &[])
    };
    let advisories = |stderr: &str| {
        stderr
            .matches("RECORD was not rewritten: the distribution has no .dist-info/RECORD.")
            .count()
    };

    let (code, stdout, stderr) = apply(&[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(
        advisories(&stderr),
        1,
        "one advisory for the four packages.\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains(
            "Warning: 4 packages (pkg:pypi/certifi@2.28.0, pkg:pypi/idna@2.28.0, \
             pkg:pypi/requests@2.28.0 and 1 more): PyPI: `pip install --force-reinstall` or `uv \
             pip install --reinstall` will revert these patches. RECORD was not rewritten: the \
             distribution has no .dist-info/RECORD.\n"
        ),
        "the line names the packages.\nstderr:\n{stderr}"
    );

    // Everything is already patched: nothing written, nothing to advise.
    let (code, _, stderr) = apply(&[]);
    assert_eq!(code, 0, "stderr:\n{stderr}");
    assert_eq!(advisories(&stderr), 0, "stderr:\n{stderr}");

    for name in NAMES {
        std::fs::write(site_packages.join(format!("{name}.py")), original).unwrap();
    }
    let (code, _, stderr) = apply(&["--silent"]);
    assert_eq!(code, 0, "stderr:\n{stderr}");
    assert_eq!(advisories(&stderr), 0, "--silent mutes warnings:\n{stderr}");
}

/// PyPI: patching a file of a distribution that has no
/// `.dist-info/RECORD` to rewrite emits a `pypi_record_stale` advisory at
/// severity `warning`.
///
/// Locks in the contract of the fallback: `files[]` is present but
/// empty, the advisory carries the stable `pypi_record_stale` enum tag,
/// and its message says why nothing was rewritten.
#[test]
fn pypi_apply_emits_pypi_record_stale_advisory() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let site_packages = cwd.join("site-packages");

    // Stage a synthetic dist-info that the python crawler will
    // recognize (`Name:` + `Version:` headers in METADATA).
    let dist_info = site_packages.join("requests-2.28.0.dist-info");
    std::fs::create_dir_all(&dist_info).unwrap();
    std::fs::write(
        dist_info.join("METADATA"),
        "Metadata-Version: 2.1\nName: requests\nVersion: 2.28.0\n",
    )
    .unwrap();

    // The file we'll "patch". The Python crawler returns the
    // site-packages dir itself as `pkg_path`, so the manifest
    // file_name is resolved relative to site-packages.
    let target = site_packages.join("payload.py");
    let original = b"# original\n";
    std::fs::write(&target, original).unwrap();

    let patched = b"# patched\n";
    let before = git_sha256(original);
    let after = git_sha256(patched);

    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        "pkg:pypi/requests@2.28.0",
        "20000001-0000-4001-8001-000000000001",
        &[PatchEntry {
            file_name: "package/payload.py",
            before_hash: &before,
            after_hash: &after,
        }],
    );
    write_blob(&socket_dir, &after, patched);

    let env = apply_and_parse(cwd, &site_packages, &[]);

    // The patch landed on disk before the sidecar fired.
    assert_eq!(std::fs::read(&target).unwrap(), patched);

    let record = find_sidecar_record(&env, "pypi");
    assert_sidecar_joins_applied_event(&env, record);
    assert_eq!(
        record["purl"], "pkg:pypi/requests@2.28.0",
        "record must denormalize the PURL.\nrecord: {record}"
    );
    // Advisory-only: files[] is present but empty.
    let files = record["files"].as_array().expect("files array");
    assert!(
        files.is_empty(),
        "pypi advisory-only path must report no files[]; got {record}"
    );
    let advisory = record
        .get("advisory")
        .unwrap_or_else(|| panic!("advisory missing.\nrecord: {record}"));
    assert_eq!(
        advisory["code"], "pypi_record_stale",
        "code contract: pypi must emit pypi_record_stale"
    );
    assert_eq!(
        advisory["severity"], "warning",
        "severity contract: pypi advisory is severity=warning"
    );
    // The advisory message is the operator-facing guidance: what undoes
    // the patch, and why `RECORD` was not rewritten. It names no tool for
    // checking `RECORD` (`pip check` compares requirements, not hashes).
    let msg = advisory["message"].as_str().unwrap_or("");
    assert_eq!(
        msg,
        "PyPI: `pip install --force-reinstall` or `uv pip install --reinstall` will revert \
         these patches. RECORD was not rewritten: the distribution has no .dist-info/RECORD."
    );
    assert!(
        !dist_info.join("RECORD").exists(),
        "a RECORD the installer did not write is not created"
    );
}

/// The urlsafe, unpadded base64 sha256 a `RECORD` row carries.
fn record_digest(bytes: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(bytes))
}

/// The row an installer writes for `path` holding `bytes`.
fn record_row(path: &str, bytes: &[u8]) -> String {
    format!("{path},sha256={},{}", record_digest(bytes), bytes.len())
}

const RECORD_ORIGINAL: &[u8] = b"def get(url):\n    return fetch(url)\n";
const RECORD_PATCHED: &[u8] = b"def get(url):\n    return fetch(checked(url))\n";
const RECORD_ADDED: &[u8] = b"def checked(url):\n    return url\n";
const RECORD_PURL: &str = "pkg:pypi/requests@2.28.0";
const RECORD_REL: &str = "requests-2.28.0.dist-info/RECORD";

/// `requests` 2.28.0 as pip installs it into `site_packages` (a `RECORD`
/// with CRLF rows, `rows` being the row of `requests/api.py`), and a
/// manifest in `cwd/.socket` whose patch replaces `requests/api.py` and
/// adds `requests/_checked.py`, with every blob an offline apply and
/// rollback read. Returns the `RECORD` text.
fn pip_install_with_record_and_patch(cwd: &Path, site_packages: &Path, api_row: &str) -> String {
    let dist_info = site_packages.join("requests-2.28.0.dist-info");
    std::fs::create_dir_all(&dist_info).unwrap();
    std::fs::create_dir_all(site_packages.join("requests")).unwrap();
    let metadata = "Metadata-Version: 2.1\nName: requests\nVersion: 2.28.0\n";
    std::fs::write(dist_info.join("METADATA"), metadata).unwrap();
    std::fs::write(dist_info.join("INSTALLER"), "pip\n").unwrap();
    std::fs::write(site_packages.join("requests").join("__init__.py"), b"").unwrap();
    std::fs::write(
        site_packages.join("requests").join("api.py"),
        RECORD_ORIGINAL,
    )
    .unwrap();
    let record = [
        "requests/__pycache__/api.cpython-312.pyc,,".to_string(),
        record_row("requests-2.28.0.dist-info/INSTALLER", b"pip\n"),
        record_row("requests-2.28.0.dist-info/METADATA", metadata.as_bytes()),
        format!("{RECORD_REL},,"),
        record_row("requests/__init__.py", b""),
        api_row.to_string(),
    ]
    .map(|row| format!("{row}\r\n"))
    .concat();
    std::fs::write(dist_info.join("RECORD"), &record).unwrap();

    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        RECORD_PURL,
        "20000001-0000-4001-8001-000000000009",
        &[
            PatchEntry {
                file_name: "package/requests/api.py",
                before_hash: &git_sha256(RECORD_ORIGINAL),
                after_hash: &git_sha256(RECORD_PATCHED),
            },
            PatchEntry {
                file_name: "package/requests/_checked.py",
                before_hash: "",
                after_hash: &git_sha256(RECORD_ADDED),
            },
        ],
    );
    for blob in [RECORD_ORIGINAL, RECORD_PATCHED, RECORD_ADDED] {
        write_blob(&socket_dir, &git_sha256(blob), blob);
    }
    record
}

/// `socket-patch <command> --json` on the fixture above, with `extra`
/// flags and child-only `env`; the exit code and the parsed envelope.
fn record_run(
    cwd: &Path,
    site_packages: &Path,
    command: &str,
    extra: &[&str],
    env: &[(&str, &str)],
) -> (i32, serde_json::Value) {
    let mut args = vec![
        command,
        "--json",
        "--offline",
        "--cwd",
        cwd.to_str().unwrap(),
        "--global-prefix",
        site_packages.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    let (code, stdout, stderr) = run_with_env(cwd, &args, env);
    assert!(
        !stdout.trim().is_empty(),
        "`{command}` emitted no JSON.\nstderr:\n{stderr}"
    );
    (code, parse_json_envelope(&stdout))
}

/// `socket-patch <command> --json --yes` on the fixture above with
/// child-only `env`, for a run that may be killed before it prints its
/// envelope: the exit code and whatever it wrote to stdout.
fn record_like_run(
    cwd: &Path,
    site_packages: &Path,
    command: &str,
    env: &[(&str, &str)],
) -> (i32, String) {
    let mut args = vec![
        command,
        "--json",
        "--offline",
        "--cwd",
        cwd.to_str().unwrap(),
        "--global-prefix",
        site_packages.to_str().unwrap(),
    ];
    if command != "apply" {
        args.push("--yes");
    }
    let (code, stdout, _) = run_with_env(cwd, &args, env);
    (code, stdout)
}

/// The sorted names in the `.dist-info` of the fixture above.
fn dist_info_names(site_packages: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(site_packages.join("requests-2.28.0.dist-info"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// A stub of the Socket API that serves `blob` at any path ending in
/// `/patches/blob/<hash>` and 404 otherwise: what `rollback` downloads a
/// before-blob from. The accept thread dies with the test process.
fn serve_blob(hash: String, blob: Vec<u8>) -> u16 {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stub server");
    let port = listener.local_addr().unwrap().port();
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
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("");
            let response = if path.ends_with(&format!("/patches/blob/{hash}")) {
                let mut found = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    blob.len()
                )
                .into_bytes();
                found.extend_from_slice(&blob);
                found
            } else {
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
            };
            let _ = stream.write_all(&response);
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    });
    port
}

/// The `sidecars[]` of an envelope (`[]` when the key is absent).
fn sidecars(env: &serde_json::Value) -> Vec<serde_json::Value> {
    env.get("sidecars")
        .and_then(|sidecars| sidecars.as_array())
        .cloned()
        .unwrap_or_default()
}

/// PyPI: an apply rewrites the `RECORD` row of the file it patched and
/// lists the file it added, reported like cargo's checksum rewrite
/// (`files: [{path, action: rewritten}]`, no advisory); a dry run and a
/// second apply change nothing; and a rollback gives `RECORD` back byte
/// for byte, CRLF rows included.
#[test]
fn pypi_apply_rewrites_record_rows_and_rollback_restores_them() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let site_packages = cwd.join("site-packages");
    let original = pip_install_with_record_and_patch(
        cwd,
        &site_packages,
        &record_row("requests/api.py", RECORD_ORIGINAL),
    );
    let record_path = site_packages.join(RECORD_REL);
    let read_record = || String::from_utf8(std::fs::read(&record_path).unwrap()).unwrap();
    let api = site_packages.join("requests").join("api.py");
    let added = site_packages.join("requests").join("_checked.py");

    // A dry run writes nothing, `RECORD` included.
    let (code, env) = record_run(cwd, &site_packages, "apply", &["--dry-run"], &[]);
    assert_eq!(code, 0, "{env}");
    assert_eq!(read_record(), original);
    assert_eq!(std::fs::read(&api).unwrap(), RECORD_ORIGINAL);
    assert!(sidecars(&env).is_empty(), "{env}");

    let env = apply_and_parse(cwd, &site_packages, &[]);
    assert_eq!(std::fs::read(&api).unwrap(), RECORD_PATCHED);
    assert_eq!(std::fs::read(&added).unwrap(), RECORD_ADDED);
    let record = find_sidecar_record(&env, "pypi");
    assert_sidecar_joins_applied_event(&env, record);
    assert_eq!(record["purl"], RECORD_PURL);
    assert_eq!(
        record["files"],
        serde_json::json!([{ "path": RECORD_REL, "action": "rewritten" }]),
        "the RECORD rewrite is reported like cargo's checksum rewrite; got {record}"
    );
    assert!(
        record.get("advisory").is_none(),
        "a RECORD brought in line carries no advisory; got {record}"
    );
    // Only the row of the patched file changed, in place; the added file
    // is listed after the installer's rows; every row keeps its CRLF.
    let patched = original.replace(
        &record_row("requests/api.py", RECORD_ORIGINAL),
        &record_row("requests/api.py", RECORD_PATCHED),
    ) + &format!("{}\r\n", record_row("requests/_checked.py", RECORD_ADDED));
    assert_eq!(read_record(), patched);

    // Already patched: no write, no record, and nothing for a person to
    // read either.
    let (code, env) = record_run(cwd, &site_packages, "apply", &[], &[]);
    assert_eq!(code, 0, "{env}");
    assert!(sidecars(&env).is_empty(), "{env}");
    assert_eq!(read_record(), patched);
    let (code, _, stderr) = run_with_env(
        cwd,
        &[
            "apply",
            "--cwd",
            cwd.to_str().unwrap(),
            "--global-prefix",
            site_packages.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(code, 0, "stderr:\n{stderr}");
    // No advisory, under any label or package name.
    assert!(!stderr.contains("PyPI:"), "stderr:\n{stderr}");

    // The read-only audit finds the patch in place and leaves RECORD be.
    let (code, env) = record_run(cwd, &site_packages, "apply", &["--check"], &[]);
    assert_eq!(code, 0, "{env}");
    assert_eq!(read_record(), patched);

    // Rollback: the restored file's row is put back, the added file's row
    // goes with the file.
    let (code, env) = record_run(cwd, &site_packages, "rollback", &["--yes"], &[]);
    assert_eq!(code, 0, "{env}");
    assert_eq!(env["status"], "success", "{env}");
    assert_eq!(std::fs::read(&api).unwrap(), RECORD_ORIGINAL);
    assert!(!added.exists());
    assert_eq!(
        read_record(),
        original,
        "apply then rollback leaves RECORD byte for byte what pip wrote"
    );
    let records = sidecars(&env);
    assert_eq!(records.len(), 1, "{env}");
    assert_eq!(records[0]["ecosystem"], "pypi");
    assert_eq!(
        records[0]["files"],
        serde_json::json!([{ "path": RECORD_REL, "action": "rewritten" }])
    );
    assert!(records[0].get("advisory").is_none(), "{env}");

    // `remove` rolls back the same way: apply the patch again, then remove
    // it, and RECORD is what pip wrote once more.
    pip_install_with_record_and_patch(
        cwd,
        &site_packages,
        &record_row("requests/api.py", RECORD_ORIGINAL),
    );
    apply_and_parse(cwd, &site_packages, &[]);
    assert_eq!(read_record(), patched);
    let (code, env) = record_run(cwd, &site_packages, "remove", &[RECORD_PURL, "--yes"], &[]);
    assert_eq!(code, 0, "{env}");
    assert_eq!(std::fs::read(&api).unwrap(), RECORD_ORIGINAL);
    assert!(!added.exists());
    assert_eq!(read_record(), original);
}

/// PyPI: a row that does not describe the file as it was before the patch
/// (here: somebody re-hashed it to other bytes) is not this tool's to
/// rewrite. The patch still applies; `RECORD` keeps that row, lists the
/// added file, and the advisory rides beside the rewrite.
#[test]
fn pypi_apply_leaves_a_record_row_it_does_not_recognise_and_advises() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let site_packages = cwd.join("site-packages");
    let foreign = record_row("requests/api.py", b"somebody else's bytes\n");
    let original = pip_install_with_record_and_patch(cwd, &site_packages, &foreign);
    let record_path = site_packages.join(RECORD_REL);

    let env = apply_and_parse(cwd, &site_packages, &[]);
    assert_eq!(
        std::fs::read(site_packages.join("requests").join("api.py")).unwrap(),
        RECORD_PATCHED
    );
    let record = find_sidecar_record(&env, "pypi");
    assert_eq!(
        record["files"],
        serde_json::json!([{ "path": RECORD_REL, "action": "rewritten" }])
    );
    assert_eq!(record["advisory"]["code"], "pypi_record_stale");
    assert_eq!(record["advisory"]["severity"], "warning");
    let message = record["advisory"]["message"].as_str().unwrap();
    assert!(
        message.contains("were left as they are"),
        "the advisory says rows were left alone; got {message:?}"
    );
    assert_eq!(
        String::from_utf8(std::fs::read(&record_path).unwrap()).unwrap(),
        original.clone() + &format!("{}\r\n", record_row("requests/_checked.py", RECORD_ADDED)),
        "the foreign row is kept as it was"
    );

    // The rollback takes back only what the apply wrote.
    let (code, env) = record_run(cwd, &site_packages, "rollback", &["--yes"], &[]);
    assert_eq!(code, 0, "{env}");
    assert_eq!(
        String::from_utf8(std::fs::read(&record_path).unwrap()).unwrap(),
        original
    );
}

/// PyPI: a `RECORD` that cannot be written never fails or undoes the
/// patch (apply), nor the restore (rollback). The run succeeds, the files
/// are in their target state, `RECORD` holds every byte it held, and the
/// advisory says what happened. The second commit of each run is the
/// `RECORD` write (the first is the one patched file).
#[test]
fn pypi_record_that_cannot_be_written_fails_neither_apply_nor_rollback() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let site_packages = cwd.join("site-packages");
    let original = pip_install_with_record_and_patch(
        cwd,
        &site_packages,
        &record_row("requests/api.py", RECORD_ORIGINAL),
    );
    // One patched file, so the commits are countable: drop the added one.
    write_minimal_manifest(
        &cwd.join(".socket"),
        RECORD_PURL,
        "20000001-0000-4001-8001-000000000009",
        &[PatchEntry {
            file_name: "package/requests/api.py",
            before_hash: &git_sha256(RECORD_ORIGINAL),
            after_hash: &git_sha256(RECORD_PATCHED),
        }],
    );
    let record_path = site_packages.join(RECORD_REL);
    let read_record = || String::from_utf8(std::fs::read(&record_path).unwrap()).unwrap();
    let api = site_packages.join("requests").join("api.py");
    let fail_record_write = [("SOCKET_PATCH_FAILPOINT", "patch_file_commit@2~fail")];

    let env = apply_and_parse(cwd, &site_packages, &fail_record_write);
    assert_eq!(std::fs::read(&api).unwrap(), RECORD_PATCHED);
    assert_eq!(read_record(), original);
    let record = find_sidecar_record(&env, "pypi");
    assert_eq!(record["files"], serde_json::json!([]));
    assert_eq!(record["advisory"]["code"], "pypi_record_stale");
    assert_eq!(record["advisory"]["severity"], "warning");
    let message = record["advisory"]["message"].as_str().unwrap();
    assert!(
        message.contains("RECORD was not rewritten: it could not be written"),
        "{message:?}"
    );

    // Bring RECORD in line (rollback, then a clean apply), then fail the
    // write on the way back.
    let (code, env) = record_run(cwd, &site_packages, "rollback", &["--yes"], &[]);
    assert_eq!(code, 0, "{env}");
    assert_eq!(read_record(), original);
    // `rollback` dropped the manifest record with the patch: put it back.
    write_minimal_manifest(
        &cwd.join(".socket"),
        RECORD_PURL,
        "20000001-0000-4001-8001-000000000009",
        &[PatchEntry {
            file_name: "package/requests/api.py",
            before_hash: &git_sha256(RECORD_ORIGINAL),
            after_hash: &git_sha256(RECORD_PATCHED),
        }],
    );
    for blob in [RECORD_ORIGINAL, RECORD_PATCHED] {
        write_blob(&cwd.join(".socket"), &git_sha256(blob), blob);
    }
    let env = apply_and_parse(cwd, &site_packages, &[]);
    assert!(find_sidecar_record(&env, "pypi").get("advisory").is_none());
    let patched = read_record();
    assert_ne!(patched, original);

    let (code, env) = record_run(
        cwd,
        &site_packages,
        "rollback",
        &["--yes"],
        &fail_record_write,
    );
    assert_eq!(code, 0, "{env}");
    assert_eq!(env["status"], "success", "{env}");
    assert_eq!(std::fs::read(&api).unwrap(), RECORD_ORIGINAL);
    assert_eq!(read_record(), patched);
    let records = sidecars(&env);
    assert_eq!(records.len(), 1, "{env}");
    assert_eq!(records[0]["files"], serde_json::json!([]));
    assert_eq!(records[0]["advisory"]["code"], "pypi_record_stale");
    assert_eq!(records[0]["advisory"]["severity"], "warning");
    assert!(
        records[0]["advisory"]["message"]
            .as_str()
            .unwrap()
            .contains("could not be put back"),
        "{env}"
    );

    // A person is told the same, once, on stderr: apply again (cleanly),
    // then roll back without `--json`.
    write_minimal_manifest(
        &cwd.join(".socket"),
        RECORD_PURL,
        "20000001-0000-4001-8001-000000000009",
        &[PatchEntry {
            file_name: "package/requests/api.py",
            before_hash: &git_sha256(RECORD_ORIGINAL),
            after_hash: &git_sha256(RECORD_PATCHED),
        }],
    );
    for blob in [RECORD_ORIGINAL, RECORD_PATCHED] {
        write_blob(&cwd.join(".socket"), &git_sha256(blob), blob);
    }
    // RECORD still describes the patched file (the failed write left it),
    // which is what this apply writes: nothing to rewrite, nothing said.
    let env = apply_and_parse(cwd, &site_packages, &[]);
    assert!(sidecars(&env).is_empty(), "{env}");
    assert_eq!(read_record(), patched);
    let (code, stdout, stderr) = run_with_env(
        cwd,
        &[
            "rollback",
            "--offline",
            "--yes",
            "--cwd",
            cwd.to_str().unwrap(),
            "--global-prefix",
            site_packages.to_str().unwrap(),
        ],
        &fail_record_write,
    );
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(
        stderr
            .matches(
                "Warning: pkg:pypi/requests@2.28.0: PyPI: .dist-info/RECORD could not be put back"
            )
            .count(),
        1,
        "stderr:\n{stderr}"
    );
}

/// PyPI: a patch whose own file list includes the distribution's
/// `RECORD`. The patch's `RECORD` is written like any of its files; the
/// rows are not rewritten on top of it, which the advisory says; and the
/// rollback puts the installer's file back. Neither run fails.
#[test]
fn pypi_patch_that_lists_record_itself_applies_and_rolls_back() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let site_packages = cwd.join("site-packages");
    let original = pip_install_with_record_and_patch(
        cwd,
        &site_packages,
        &record_row("requests/api.py", RECORD_ORIGINAL),
    );
    let shipped = original.replace(
        &record_row("requests/api.py", RECORD_ORIGINAL),
        &record_row("requests/api.py", RECORD_PATCHED),
    );
    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        RECORD_PURL,
        "20000001-0000-4001-8001-000000000009",
        &[
            PatchEntry {
                file_name: "package/requests/api.py",
                before_hash: &git_sha256(RECORD_ORIGINAL),
                after_hash: &git_sha256(RECORD_PATCHED),
            },
            PatchEntry {
                file_name: "package/requests-2.28.0.dist-info/RECORD",
                before_hash: &git_sha256(original.as_bytes()),
                after_hash: &git_sha256(shipped.as_bytes()),
            },
        ],
    );
    for blob in [original.as_bytes(), shipped.as_bytes()] {
        write_blob(&socket_dir, &git_sha256(blob), blob);
    }
    let record_path = site_packages.join(RECORD_REL);
    let read_record = || String::from_utf8(std::fs::read(&record_path).unwrap()).unwrap();
    let api = site_packages.join("requests").join("api.py");

    let env = apply_and_parse(cwd, &site_packages, &[]);
    assert_eq!(std::fs::read(&api).unwrap(), RECORD_PATCHED);
    assert_eq!(read_record(), shipped);
    let record = find_sidecar_record(&env, "pypi");
    assert_eq!(record["files"], serde_json::json!([]));
    assert_eq!(record["advisory"]["code"], "pypi_record_stale");
    assert!(
        record["advisory"]["message"]
            .as_str()
            .unwrap()
            .contains("the patch replaces .dist-info/RECORD itself"),
        "{record}"
    );
    assert_eq!(
        dist_info_names(&site_packages),
        ["INSTALLER", "METADATA", "RECORD"]
    );

    let (code, env) = record_run(cwd, &site_packages, "rollback", &["--yes"], &[]);
    assert_eq!(code, 0, "{env}");
    assert_eq!(env["status"], "success", "{env}");
    assert_eq!(std::fs::read(&api).unwrap(), RECORD_ORIGINAL);
    assert_eq!(read_record(), original);
    assert!(sidecars(&env).is_empty(), "{env}");
}

/// `remove` rolls back through the same engine, and says the same on
/// stderr when `RECORD` could not be put back. Its JSON envelope carries
/// no `sidecars[]`, so there the advisory is a warning of the run, under
/// the advisory's code and naming the package.
#[test]
fn pypi_remove_says_when_record_could_not_be_put_back() {
    let fail_record_write = [("SOCKET_PATCH_FAILPOINT", "patch_file_commit@2~fail")];
    for json in [false, true] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cwd = tmp.path();
        let site_packages = cwd.join("site-packages");
        pip_install_with_record_and_patch(
            cwd,
            &site_packages,
            &record_row("requests/api.py", RECORD_ORIGINAL),
        );
        // One patched file, so the second commit is the `RECORD` write.
        write_minimal_manifest(
            &cwd.join(".socket"),
            RECORD_PURL,
            "20000001-0000-4001-8001-000000000009",
            &[PatchEntry {
                file_name: "package/requests/api.py",
                before_hash: &git_sha256(RECORD_ORIGINAL),
                after_hash: &git_sha256(RECORD_PATCHED),
            }],
        );
        apply_and_parse(cwd, &site_packages, &[]);
        let patched = std::fs::read(site_packages.join(RECORD_REL)).unwrap();

        let mut args = vec![
            "remove",
            RECORD_PURL,
            "--offline",
            "--yes",
            "--cwd",
            cwd.to_str().unwrap(),
            "--global-prefix",
            site_packages.to_str().unwrap(),
        ];
        if json {
            args.push("--json");
        }
        let (code, stdout, stderr) = run_with_env(cwd, &args, &fail_record_write);
        assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert_eq!(
            std::fs::read(site_packages.join("requests").join("api.py")).unwrap(),
            RECORD_ORIGINAL
        );
        assert_eq!(
            std::fs::read(site_packages.join(RECORD_REL)).unwrap(),
            patched
        );
        let warning =
            "Warning: pkg:pypi/requests@2.28.0: PyPI: .dist-info/RECORD could not be put back";
        if json {
            let env = parse_json_envelope(&stdout);
            assert!(env.get("sidecars").is_none(), "{env}");
            assert!(!stderr.contains(warning), "stderr:\n{stderr}");
            let stale: Vec<&serde_json::Value> = env["warnings"]
                .as_array()
                .map(|warnings| {
                    warnings
                        .iter()
                        .filter(|w| w["code"] == "pypi_record_stale")
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(stale.len(), 1, "{env}");
            let detail = stale[0]["detail"].as_str().unwrap_or_default();
            assert!(
                detail.starts_with(
                    "pkg:pypi/requests@2.28.0: PyPI: .dist-info/RECORD could not be put back ("
                ),
                "{env}"
            );
            assert_eq!(env["status"], "success", "{env}");
        } else {
            assert_eq!(stderr.matches(warning).count(), 1, "stderr:\n{stderr}");
        }
    }
}

/// `apply`, `rollback` and `remove` name the package of a `RECORD`
/// warning the same way: by its purl in display form. The manifest key of
/// a release with a local version carries the `+` percent-encoded
/// (`1.0%2Bcpu`); all three print `1.0+cpu`.
#[test]
fn pypi_record_warnings_name_the_package_alike_in_apply_rollback_and_remove() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let site_packages = cwd.join("site-packages");
    let dist_info = site_packages.join("foo-1.0+cpu.dist-info");
    std::fs::create_dir_all(&dist_info).unwrap();
    std::fs::create_dir_all(site_packages.join("foo")).unwrap();
    std::fs::write(
        dist_info.join("METADATA"),
        "Metadata-Version: 2.1\nName: foo\nVersion: 1.0+cpu\n",
    )
    .unwrap();
    std::fs::write(dist_info.join("INSTALLER"), "pip\n").unwrap();
    // A row somebody else wrote: left by the apply, and still wrong about
    // the file once the rollback restored it. Both warn.
    std::fs::write(
        dist_info.join("RECORD"),
        format!("{}\r\n", record_row("foo/mod.py", b"other bytes\n")),
    )
    .unwrap();
    let module = site_packages.join("foo").join("mod.py");
    let purl = "pkg:pypi/foo@1.0%2Bcpu";
    let socket_dir = cwd.join(".socket");
    let stage = || {
        std::fs::write(&module, RECORD_ORIGINAL).unwrap();
        write_minimal_manifest(
            &socket_dir,
            purl,
            "20000001-0000-4001-8001-00000000000b",
            &[PatchEntry {
                file_name: "package/foo/mod.py",
                before_hash: &git_sha256(RECORD_ORIGINAL),
                after_hash: &git_sha256(RECORD_PATCHED),
            }],
        );
        for blob in [RECORD_ORIGINAL, RECORD_PATCHED] {
            write_blob(&socket_dir, &git_sha256(blob), blob);
        }
    };
    let run = |args: &[&str]| {
        let mut all = args.to_vec();
        all.extend([
            "--offline",
            "--cwd",
            cwd.to_str().unwrap(),
            "--global-prefix",
            site_packages.to_str().unwrap(),
        ]);
        let (code, stdout, stderr) = run_with_env(cwd, &all, &[]);
        assert_eq!(code, 0, "{args:?}\nstdout:\n{stdout}\nstderr:\n{stderr}");
        stderr
    };
    let named = "Warning: pkg:pypi/foo@1.0+cpu: PyPI: ";

    stage();
    let stderr = run(&["apply"]);
    assert_eq!(stderr.matches(named).count(), 1, "apply:\n{stderr}");
    let stderr = run(&["rollback", "--yes"]);
    assert_eq!(stderr.matches(named).count(), 1, "rollback:\n{stderr}");
    assert!(!stderr.contains("%2B"), "rollback:\n{stderr}");

    stage();
    run(&["apply", "--silent"]);
    let stderr = run(&["remove", purl, "--yes"]);
    assert_eq!(stderr.matches(named).count(), 1, "remove:\n{stderr}");
    assert!(
        !stderr.contains("Warning: pkg:pypi/foo@1.0%2Bcpu"),
        "remove:\n{stderr}"
    );
}

/// The exit status of a run a crash failpoint stopped.
const KILLED: i32 = 86;

/// An apply killed partway through a package is finished by the next
/// apply, as far as `RECORD` can be: after its first file (the added
/// module is there, with no row, and `api.py` is still the release's), and
/// after its last (both files patched, `RECORD` still the installer's).
///
/// The added file is listed in every case: the patch record says it is
/// new. The row of `api.py` depends on who replaces the file. When the
/// second run does (the first case), it reads the file before it writes
/// it. When the killed run already had (the other two), the row can only
/// be told from somebody else's by the file's original bytes, the
/// before-blob, which an apply never downloads. The second case stores
/// that blob, as a machine that rolled the patch back once holds it, and
/// the run leaves exactly what an uninterrupted apply leaves. The third
/// does not, which is what a machine that has only ever applied holds:
/// the row stays, and every run warns and names the remedy.
#[test]
fn pypi_apply_killed_partway_is_finished_by_the_next_apply() {
    for (kill_after, killed_before_api, before_blob_stored) in [
        ("patch_file_committed", true, false),
        ("patch_file_committed@2", false, true),
        ("patch_file_committed@2", false, false),
    ] {
        let case = format!("{kill_after}, before-blob stored: {before_blob_stored}");
        let tmp = tempfile::tempdir().expect("tempdir");
        let cwd = tmp.path();
        let site_packages = cwd.join("site-packages");
        // The fixture stores every blob, the before-blob of `api.py`
        // among them.
        let original = pip_install_with_record_and_patch(
            cwd,
            &site_packages,
            &record_row("requests/api.py", RECORD_ORIGINAL),
        );
        if !before_blob_stored {
            std::fs::remove_file(
                cwd.join(".socket")
                    .join("blobs")
                    .join(git_sha256(RECORD_ORIGINAL)),
            )
            .unwrap();
        }
        let record_path = site_packages.join(RECORD_REL);
        let read_record = || String::from_utf8(std::fs::read(&record_path).unwrap()).unwrap();
        let api = site_packages.join("requests").join("api.py");
        let added = site_packages.join("requests").join("_checked.py");

        let (code, _) = record_like_run(
            cwd,
            &site_packages,
            "apply",
            &[("SOCKET_PATCH_FAILPOINT", kill_after)],
        );
        assert_eq!(code, KILLED, "{case}");
        assert_eq!(std::fs::read(&added).unwrap(), RECORD_ADDED, "{case}");
        assert_eq!(
            std::fs::read(&api).unwrap(),
            if killed_before_api {
                RECORD_ORIGINAL
            } else {
                RECORD_PATCHED
            },
            "{case}"
        );
        assert_eq!(read_record(), original, "{case}: RECORD was not reached");

        let (code, env) = record_run(cwd, &site_packages, "apply", &[], &[]);
        assert_eq!(code, 0, "{case}: {env}");
        assert_eq!(env["status"], "success", "{case}: {env}");
        assert_eq!(std::fs::read(&api).unwrap(), RECORD_PATCHED, "{case}");
        let records = sidecars(&env);
        assert_eq!(records.len(), 1, "{case}: {env}");
        assert_eq!(
            records[0]["files"],
            serde_json::json!([{ "path": RECORD_REL, "action": "rewritten" }]),
            "{case}"
        );
        let added_row = format!("{}\r\n", record_row("requests/_checked.py", RECORD_ADDED));
        // Whether the row of `api.py` could be shown to be the patch's.
        let repaired = killed_before_api || before_blob_stored;
        if repaired {
            assert!(records[0].get("advisory").is_none(), "{case}: {env}");
            assert_eq!(
                read_record(),
                original.replace(
                    &record_row("requests/api.py", RECORD_ORIGINAL),
                    &record_row("requests/api.py", RECORD_PATCHED),
                ) + &added_row,
                "{case}"
            );
        } else {
            assert_eq!(
                records[0]["advisory"]["code"], "pypi_record_stale",
                "{case}"
            );
            assert!(
                records[0]["advisory"]["message"]
                    .as_str()
                    .unwrap()
                    .contains(
                        "`socket-patch rollback --preserve-state` followed by `socket-patch apply`"
                    ),
                "{case}: {env}"
            );
            assert_eq!(read_record(), original.clone() + &added_row, "{case}");
        }

        // The killed run's `RECORD` stage and set-aside copy are gone
        // with it: an uninstall would leave them, and the `.dist-info`.
        assert_eq!(
            dist_info_names(&site_packages),
            ["INSTALLER", "METADATA", "RECORD"],
            "{case}"
        );

        // The next run: nothing more to do, or the same warning again.
        let (code, env) = record_run(cwd, &site_packages, "apply", &[], &[]);
        assert_eq!(code, 0, "{case}: {env}");
        let records = sidecars(&env);
        if repaired {
            assert!(records.is_empty(), "{case}: {env}");
        } else {
            assert_eq!(records.len(), 1, "{case}: {env}");
            assert_eq!(records[0]["files"], serde_json::json!([]), "{case}");
            assert_eq!(
                records[0]["advisory"]["code"], "pypi_record_stale",
                "{case}"
            );
        }
    }
}

/// A rollback killed partway through a package is finished by the next
/// rollback, `RECORD` included: after its first file (the added module is
/// gone, `api.py` is still patched), and after its last (both restored,
/// `RECORD` still describing the patched files). Either way the second run
/// gives back the `RECORD` pip wrote, byte for byte, and then drops the
/// patch from the manifest: no later run could have repaired it.
#[test]
fn pypi_rollback_killed_partway_is_finished_by_the_next_rollback() {
    for (kill_after, killed_before_api) in [
        ("patch_file_committed", true),
        ("patch_file_committed@2", false),
    ] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cwd = tmp.path();
        let site_packages = cwd.join("site-packages");
        let original = pip_install_with_record_and_patch(
            cwd,
            &site_packages,
            &record_row("requests/api.py", RECORD_ORIGINAL),
        );
        let record_path = site_packages.join(RECORD_REL);
        let read_record = || String::from_utf8(std::fs::read(&record_path).unwrap()).unwrap();
        let api = site_packages.join("requests").join("api.py");
        let added = site_packages.join("requests").join("_checked.py");
        apply_and_parse(cwd, &site_packages, &[]);
        let patched = read_record();

        let (code, _) = record_like_run(
            cwd,
            &site_packages,
            "rollback",
            &[("SOCKET_PATCH_FAILPOINT", kill_after)],
        );
        assert_eq!(code, KILLED, "{kill_after}");
        assert!(!added.exists(), "{kill_after}");
        assert_eq!(
            std::fs::read(&api).unwrap(),
            if killed_before_api {
                RECORD_PATCHED
            } else {
                RECORD_ORIGINAL
            },
            "{kill_after}"
        );
        assert_eq!(
            read_record(),
            patched,
            "{kill_after}: RECORD was not reached"
        );

        let (code, env) = record_run(cwd, &site_packages, "rollback", &["--yes"], &[]);
        assert_eq!(code, 0, "{kill_after}: {env}");
        assert_eq!(env["status"], "success", "{kill_after}: {env}");
        assert_eq!(
            std::fs::read(&api).unwrap(),
            RECORD_ORIGINAL,
            "{kill_after}"
        );
        let records = sidecars(&env);
        assert_eq!(records.len(), 1, "{kill_after}: {env}");
        assert_eq!(
            records[0]["files"],
            serde_json::json!([{ "path": RECORD_REL, "action": "rewritten" }]),
            "{kill_after}"
        );
        assert!(records[0].get("advisory").is_none(), "{kill_after}: {env}");
        assert_eq!(read_record(), original, "{kill_after}");
        // This run drops the patch's record, so no later one would look
        // here again: nothing of the killed run's `RECORD` write is left.
        assert_eq!(
            dist_info_names(&site_packages),
            ["INSTALLER", "METADATA", "RECORD"],
            "{kill_after}"
        );
    }
}

/// A rollback rerun that cannot tell whose a row is says so. The rollback
/// was killed after restoring `api.py`; the blob of the patched bytes is
/// then gone from `.socket/blobs`, so the row of `api.py` (which carries
/// the patched hash) cannot be shown to be the patch's. It is left, and
/// the run that finishes the rollback warns that `RECORD` does not
/// describe the restored file, in `sidecars[]` and on stderr.
#[test]
fn pypi_rollback_rerun_that_cannot_repair_record_says_so() {
    for json in [true, false] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cwd = tmp.path();
        let site_packages = cwd.join("site-packages");
        pip_install_with_record_and_patch(
            cwd,
            &site_packages,
            &record_row("requests/api.py", RECORD_ORIGINAL),
        );
        let record_path = site_packages.join(RECORD_REL);
        apply_and_parse(cwd, &site_packages, &[]);
        let patched = std::fs::read(&record_path).unwrap();
        let (code, _) = record_like_run(
            cwd,
            &site_packages,
            "rollback",
            &[("SOCKET_PATCH_FAILPOINT", "patch_file_committed@2")],
        );
        assert_eq!(code, KILLED);
        for blob in [RECORD_PATCHED, RECORD_ADDED] {
            std::fs::remove_file(cwd.join(".socket").join("blobs").join(git_sha256(blob))).unwrap();
        }

        let mut args = vec![
            "rollback",
            "--offline",
            "--yes",
            "--cwd",
            cwd.to_str().unwrap(),
            "--global-prefix",
            site_packages.to_str().unwrap(),
        ];
        if json {
            args.push("--json");
        }
        let (code, stdout, stderr) = run_with_env(cwd, &args, &[]);
        assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert_eq!(
            std::fs::read(&record_path).unwrap(),
            patched,
            "rows that cannot be shown to be the patch's are left"
        );
        if json {
            let env = parse_json_envelope(&stdout);
            let records = sidecars(&env);
            assert_eq!(records.len(), 1, "{env}");
            assert_eq!(records[0]["files"], serde_json::json!([]));
            assert_eq!(records[0]["advisory"]["code"], "pypi_record_stale");
            assert_eq!(records[0]["advisory"]["severity"], "warning");
        } else {
            assert_eq!(
                stderr
                    .matches(
                        "Warning: pkg:pypi/requests@2.28.0: PyPI: .dist-info/RECORD rows of \
                         restored files do not describe them"
                    )
                    .count(),
                1,
                "stderr:\n{stderr}"
            );
        }
    }
}

/// An environment a release without the `RECORD` rewrite patched: the
/// file is patched, `RECORD` still describes the release's file, and the
/// machine holds only the patched blob (an apply downloads no other). An
/// `apply` there cannot tell that row from one somebody else wrote, so it
/// warns on every run and names the remedy. Followed exactly as worded,
/// the remedy works: `rollback --preserve-state` downloads the
/// before-blob, restores the file and keeps the patch's record, and the
/// `apply` after it brings `RECORD` in line.
#[test]
fn pypi_record_an_older_release_left_stale_is_repaired_by_the_remedy_the_warning_names() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let site_packages = cwd.join("site-packages");
    let original = pip_install_with_record_and_patch(
        cwd,
        &site_packages,
        &record_row("requests/api.py", RECORD_ORIGINAL),
    );
    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        RECORD_PURL,
        "20000001-0000-4001-8001-000000000009",
        &[PatchEntry {
            file_name: "package/requests/api.py",
            before_hash: &git_sha256(RECORD_ORIGINAL),
            after_hash: &git_sha256(RECORD_PATCHED),
        }],
    );
    let api = site_packages.join("requests").join("api.py");
    std::fs::write(&api, RECORD_PATCHED).unwrap();
    for blob in [RECORD_ORIGINAL, RECORD_ADDED] {
        std::fs::remove_file(socket_dir.join("blobs").join(git_sha256(blob))).unwrap();
    }
    let record_path = site_packages.join(RECORD_REL);
    let read_record = || String::from_utf8(std::fs::read(&record_path).unwrap()).unwrap();
    let at = [
        "--cwd",
        cwd.to_str().unwrap(),
        "--global-prefix",
        site_packages.to_str().unwrap(),
    ];
    let remedy = "`socket-patch rollback --preserve-state` followed by `socket-patch apply`";

    for run in 0..2 {
        let (code, stdout, stderr) =
            run_with_env(cwd, &[&["apply", "--offline"][..], &at[..]].concat(), &[]);
        assert_eq!(code, 0, "run {run}\nstdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(
            stderr.contains("Warning: pkg:pypi/requests@2.28.0: PyPI:") && stderr.contains(remedy),
            "run {run}: the warning names the remedy.\nstderr:\n{stderr}"
        );
        assert_eq!(read_record(), original, "run {run}");
    }

    // The remedy. The first command needs the file's original bytes, which
    // it downloads.
    let port = serve_blob(git_sha256(RECORD_ORIGINAL), RECORD_ORIGINAL.to_vec());
    let url = format!("http://127.0.0.1:{port}");
    let api_at = [
        "--api-url",
        &url,
        "--api-token",
        "test-token",
        "--org",
        "testorg",
    ];
    let (code, stdout, stderr) = run_with_env(
        cwd,
        &[&["rollback", "--preserve-state"][..], &at[..], &api_at[..]].concat(),
        &[],
    );
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(std::fs::read(&api).unwrap(), RECORD_ORIGINAL);
    assert_eq!(read_record(), original, "the rows are right again");
    assert!(
        std::fs::read_to_string(socket_dir.join("manifest.json"))
            .unwrap()
            .contains(RECORD_PURL),
        "the patch is still recorded"
    );

    let (code, stdout, stderr) =
        run_with_env(cwd, &[&["apply", "--offline"][..], &at[..]].concat(), &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(std::fs::read(&api).unwrap(), RECORD_PATCHED);
    assert_eq!(
        read_record(),
        original.replace(
            &record_row("requests/api.py", RECORD_ORIGINAL),
            &record_row("requests/api.py", RECORD_PATCHED),
        )
    );
    assert!(!stderr.contains("Warning:"), "stderr:\n{stderr}");
}

/// A wheel uv installed into a pixi environment has a `RECORD`, which is
/// rewritten; what is left to say is that pixi can undo the patch. That
/// stays, as an `info` note under its own code (`Note:` on stderr), in the
/// words the warning used there, without the part about the records. A
/// run that writes nothing has no note.
#[test]
fn pixi_wheel_with_a_rewritten_record_keeps_the_reinstall_note() {
    let release = b"# PIL/TarIO.py as PyPI ships it\n";
    let note = "PyPI: pixi installed these packages. `pixi reinstall`, or an environment pixi \
                rebuilds, will revert these patches; run `socket-patch apply` after it.";
    for json in [false, true] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let target = stage_conda_copy(
            tmp.path(),
            &CondaCopy {
                name: "pillow",
                version: "12.3.0",
                purl: "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl",
                installer: Some("uv-pixi"),
                purelib: false,
                file: "PIL/TarIO.py",
                installed: release,
                release,
            },
        );
        let record = target
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("pillow-12.3.0.dist-info")
            .join("RECORD");
        std::fs::write(
            &record,
            format!("{}\n", record_row("PIL/TarIO.py", release)),
        )
        .unwrap();

        let (code, stdout, stderr) = apply_in(tmp.path(), if json { &["--json"] } else { &[] });
        assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert_eq!(std::fs::read(&target).unwrap(), CONDA_PATCHED);
        assert_eq!(
            std::fs::read_to_string(&record).unwrap(),
            format!("{}\n", record_row("PIL/TarIO.py", CONDA_PATCHED))
        );
        if json {
            let env = parse_json_envelope(&stdout);
            let record = find_sidecar_record(&env, "pypi");
            assert_eq!(
                record["files"],
                serde_json::json!([{
                    "path": "pillow-12.3.0.dist-info/RECORD",
                    "action": "rewritten"
                }])
            );
            assert_eq!(record["advisory"]["code"], "pypi_reinstall_reverts");
            assert_eq!(record["advisory"]["severity"], "info");
            assert_eq!(record["advisory"]["message"], note);
        } else {
            // Like every advisory but a `RECORD` warning: the message
            // alone, with no package named.
            let said: Vec<&str> = stderr.lines().filter(|l| l.contains(note)).collect();
            assert_eq!(said, [format!("Note: {note}")], "stderr:\n{stderr}");
            assert!(!stderr.contains("Warning:"), "stderr:\n{stderr}");
        }

        let (code, stdout, stderr) = apply_in(tmp.path(), &[]);
        assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(!stderr.contains("pixi reinstall"), "stderr:\n{stderr}");
    }
}

/// A pixi project as `pixi install` leaves it: `pixi.toml`, `pixi.lock`
/// and one package (`certifi`, a single data file) in the `default`
/// environment under `.pixi/envs`, a conda prefix. The manifest holds a
/// patch for that file under the release-qualified purl the patch service
/// records. Returns the installed file.
fn pixi_project_with_patch(cwd: &Path, installed: &[u8]) -> std::path::PathBuf {
    std::fs::write(
        cwd.join("pixi.toml"),
        "[workspace]\nname = \"analysis\"\nchannels = [\"conda-forge\"]\nplatforms = [\"linux-64\"]\n",
    )
    .unwrap();
    std::fs::write(cwd.join("pixi.lock"), "version: 6\n").unwrap();
    let prefix = cwd.join(".pixi").join("envs").join("default");
    std::fs::create_dir_all(prefix.join("conda-meta")).unwrap();
    std::fs::write(prefix.join("conda-meta").join("pixi"), "{}").unwrap();
    let site_packages = if cfg!(windows) {
        prefix.join("Lib").join("site-packages")
    } else {
        prefix.join("lib").join("python3.13").join("site-packages")
    };
    let dist_info = site_packages.join("certifi-2026.7.22.dist-info");
    std::fs::create_dir_all(&dist_info).unwrap();
    std::fs::write(
        dist_info.join("METADATA"),
        "Metadata-Version: 2.4\nName: certifi\nVersion: 2026.7.22\n",
    )
    .unwrap();
    std::fs::write(dist_info.join("INSTALLER"), "conda\n").unwrap();
    std::fs::create_dir_all(site_packages.join("certifi")).unwrap();
    let target = site_packages.join("certifi").join("cacert.pem");
    std::fs::write(&target, installed).unwrap();

    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        "pkg:pypi/certifi@2026.7.22?artifact_id=py3-none-any-whl",
        "20000001-0000-4001-8001-000000000077",
        &[PatchEntry {
            file_name: "certifi/cacert.pem",
            before_hash: &git_sha256(PIXI_UPSTREAM),
            after_hash: &git_sha256(PIXI_PATCHED),
        }],
    );
    write_blob(&socket_dir, &git_sha256(PIXI_PATCHED), PIXI_PATCHED);
    target
}

const PIXI_UPSTREAM: &[u8] = b"# the PyPI release's bundle\n";
const PIXI_PATCHED: &[u8] = b"# the patched bundle\n";

/// `socket-patch apply` after `pixi install` runs with nothing activated
/// (no `pixi run`, no `CONDA_PREFIX`): it finds the package in
/// `.pixi/envs/default`, patches it, and its advisory names what reverts a
/// pixi install, not `pip`, which a pixi environment has none of.
#[test]
fn pixi_project_apply_needs_no_activation_and_names_pixi() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let target = pixi_project_with_patch(cwd, PIXI_UPSTREAM);

    let (code, stdout, stderr) = run_with_env(cwd, &["apply", "--cwd", cwd.to_str().unwrap()], &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(std::fs::read(&target).unwrap(), PIXI_PATCHED);
    assert!(
        stderr.contains("pixi installed these packages")
            && stderr.contains("`pixi reinstall`")
            && stderr.contains("`socket-patch apply`"),
        "stderr:\n{stderr}"
    );

    // The second run finds the same copy, already patched.
    let (code, stdout, stderr) = run_with_env(cwd, &["apply", "--cwd", cwd.to_str().unwrap()], &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("already patched"), "stdout:\n{stdout}");
}

/// Two copies conda built, both patched, in one pixi environment. Their
/// advisory says the same of both: pixi's records still describe the
/// unpatched files, and what undoes the patch. It is one line for the run,
/// which names the two packages; a pixi project with fifteen such packages
/// reads one line, not fifteen.
#[test]
fn pixi_project_with_two_conda_built_copies_prints_one_advisory() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    std::fs::write(cwd.join("pixi.toml"), "[workspace]\nname = \"a\"\n").unwrap();
    let prefix = cwd.join(".pixi").join("envs").join("default");
    std::fs::create_dir_all(prefix.join("conda-meta")).unwrap();
    std::fs::write(prefix.join("conda-meta").join("pixi"), "{}").unwrap();
    let site_packages = if cfg!(windows) {
        prefix.join("Lib").join("site-packages")
    } else {
        prefix.join("lib").join("python3.13").join("site-packages")
    };
    let (release, patched) = (b"# as PyPI ships it\n", b"# patched\n");
    let socket_dir = cwd.join(".socket");
    let mut patches = serde_json::Map::new();
    for name in ["certifi", "idna"] {
        let dist_info = site_packages.join(format!("{name}-1.0.dist-info"));
        std::fs::create_dir_all(&dist_info).unwrap();
        std::fs::create_dir_all(site_packages.join(name)).unwrap();
        std::fs::write(
            dist_info.join("METADATA"),
            format!("Metadata-Version: 2.4\nName: {name}\nVersion: 1.0\n"),
        )
        .unwrap();
        std::fs::write(dist_info.join("INSTALLER"), "conda\n").unwrap();
        std::fs::write(
            dist_info.join("WHEEL"),
            "Wheel-Version: 1.0\nRoot-Is-Purelib: true\n",
        )
        .unwrap();
        // conda keeps the `RECORD` the wheel was built with.
        std::fs::write(
            dist_info.join("RECORD"),
            format!("{}\n", record_row(&format!("{name}/core.py"), release)),
        )
        .unwrap();
        std::fs::write(site_packages.join(name).join("core.py"), release).unwrap();
        patches.insert(
            format!("pkg:pypi/{name}@1.0"),
            serde_json::json!({
                "uuid": format!("20000001-0000-4001-8001-0000000001{:02}", patches.len()),
                "exportedAt": "2024-01-01T00:00:00Z",
                "files": { format!("{name}/core.py"): {
                    "beforeHash": git_sha256(release), "afterHash": git_sha256(patched)
                } },
                "vulnerabilities": {},
                "description": "advisory fixture",
                "license": "MIT",
                "tier": "free"
            }),
        );
    }
    std::fs::create_dir_all(&socket_dir).unwrap();
    std::fs::write(
        socket_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!({ "patches": patches })).unwrap(),
    )
    .unwrap();
    write_blob(&socket_dir, &git_sha256(patched), patched);

    let (code, stdout, stderr) = apply_in(cwd, &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    for name in ["certifi", "idna"] {
        assert_eq!(
            std::fs::read(site_packages.join(name).join("core.py")).unwrap(),
            patched
        );
        // A copy conda built keeps its `RECORD`.
        assert_eq!(
            std::fs::read_to_string(
                site_packages
                    .join(format!("{name}-1.0.dist-info"))
                    .join("RECORD")
            )
            .unwrap(),
            format!("{}\n", record_row(&format!("{name}/core.py"), release))
        );
    }
    let line = "Warning: 2 packages (pkg:pypi/certifi@1.0, pkg:pypi/idna@1.0): PyPI: pixi \
                installed these packages, and its records of them (conda-meta, \
                .dist-info/RECORD) still describe the unpatched files. `pixi reinstall`, or an \
                environment pixi rebuilds, will revert these patches; run `socket-patch apply` \
                after it.\n";
    assert_eq!(stderr.matches(line).count(), 1, "stderr:\n{stderr}");
    assert_eq!(
        stderr.matches("Warning:").count(),
        1,
        "one line for the two copies.\nstderr:\n{stderr}"
    );
}

/// A conda build is not always the PyPI release byte for byte. A copy whose
/// file is neither side of the patch is left exactly as it is, and the
/// failure says why: the copy is installed, in a conda environment, and
/// its bytes are not the release's.
#[test]
fn pixi_project_apply_refuses_a_conda_build_that_differs_from_the_release() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let conda_build = b"# the PyPI release's bundle, changed by the conda recipe\n";
    let target = pixi_project_with_patch(cwd, conda_build);

    let (code, stdout, stderr) = run_with_env(cwd, &["apply", "--cwd", cwd.to_str().unwrap()], &[]);
    assert_eq!(code, 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(std::fs::read(&target).unwrap(), conda_build);
    assert!(
        stderr.contains("Failed to patch pkg:pypi/certifi@2026.7.22: no matching variant found")
            && stderr.contains("is in a conda environment")
            && stderr.contains("match none of the releases the patch was made for"),
        "stderr:\n{stderr}"
    );
    // The copy is named: a project may hold one per environment.
    let site_packages = target.parent().unwrap().parent().unwrap();
    assert!(
        stderr.contains(&site_packages.display().to_string()),
        "stderr:\n{stderr}"
    );
}

// ─────────────────────────────────────────────────────────────────────
// conda builds are patched only as the PyPI release they repackage
// ─────────────────────────────────────────────────────────────────────

const CONDA_REFUSAL: &str = "conda_build_not_pypi_release";

/// One installed distribution in the `default` pixi environment of `cwd`,
/// with one file, and a manifest record replacing that file (the PyPI
/// release's bytes are `release`). `installer` is the copy's `INSTALLER`
/// (`None`: none written) and `purelib` its `WHEEL` purity.
struct CondaCopy<'a> {
    name: &'a str,
    version: &'a str,
    purl: &'a str,
    installer: Option<&'a str>,
    purelib: bool,
    file: &'a str,
    installed: &'a [u8],
    release: &'a [u8],
}

const CONDA_PATCHED: &[u8] = b"# patched\n";

fn stage_conda_copy(cwd: &Path, copy: &CondaCopy<'_>) -> std::path::PathBuf {
    std::fs::write(cwd.join("pixi.toml"), "[workspace]\nname = \"a\"\n").unwrap();
    let prefix = cwd.join(".pixi").join("envs").join("default");
    std::fs::create_dir_all(prefix.join("conda-meta")).unwrap();
    std::fs::write(prefix.join("conda-meta").join("pixi"), "{}").unwrap();
    let site_packages = if cfg!(windows) {
        prefix.join("Lib").join("site-packages")
    } else {
        prefix.join("lib").join("python3.13").join("site-packages")
    };
    let dist_info = site_packages.join(format!("{}-{}.dist-info", copy.name, copy.version));
    std::fs::create_dir_all(&dist_info).unwrap();
    std::fs::write(
        dist_info.join("METADATA"),
        format!(
            "Metadata-Version: 2.4\nName: {}\nVersion: {}\n",
            copy.name, copy.version
        ),
    )
    .unwrap();
    if let Some(installer) = copy.installer {
        std::fs::write(dist_info.join("INSTALLER"), format!("{installer}\n")).unwrap();
    }
    // The `Tag:` line names the wheel the copy came from, as a real
    // `WHEEL` does: a compiled conda build carries the local build's.
    let tag = if copy.purelib {
        "py3-none-any"
    } else {
        "cp313-cp313-linux_x86_64"
    };
    std::fs::write(
        dist_info.join("WHEEL"),
        format!(
            "Wheel-Version: 1.0\nRoot-Is-Purelib: {}\nTag: {tag}\n",
            copy.purelib
        ),
    )
    .unwrap();
    let target = site_packages.join(copy.file);
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, copy.installed).unwrap();

    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        copy.purl,
        "20000001-0000-4001-8001-000000000088",
        &[PatchEntry {
            file_name: copy.file,
            before_hash: &git_sha256(copy.release),
            after_hash: &git_sha256(CONDA_PATCHED),
        }],
    );
    write_blob(&socket_dir, &git_sha256(CONDA_PATCHED), CONDA_PATCHED);
    target
}

fn apply_in(cwd: &Path, extra: &[&str]) -> (i32, String, String) {
    let mut args = vec!["apply", "--cwd", cwd.to_str().unwrap()];
    args.extend_from_slice(extra);
    run_with_env(cwd, &args, &[])
}

const CONDA_NOT_SUPPORTED: &str = "compiled conda packages are not supported yet";

/// What a run that skipped a compiled conda build says: a warning with
/// the rule's code, and no failure of any kind.
fn assert_skipped_as_not_supported(stderr: &str, at: &str) {
    assert!(
        stderr.contains(&format!("Warning: pkg:pypi/pillow@12.3.0: {CONDA_REFUSAL}"))
            && stderr.contains(CONDA_NOT_SUPPORTED),
        "{at}\nstderr:\n{stderr}"
    );
    assert_eq!(
        stderr.matches(CONDA_REFUSAL).count(),
        1,
        "one warning for the copy: {at}\nstderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("Error:")
            && !stderr.contains("no matching installed package")
            && !stderr.contains("socket-patch remove"),
        "{at}\nstderr:\n{stderr}"
    );
}

/// A compiled conda package is built separately from the PyPI wheel and
/// links conda's own libraries. Its Python files are often the wheel's
/// byte for byte, as here, and that is not enough: compiled conda
/// packages are not supported yet. The copy is skipped with a warning,
/// nothing is written to it, and the run does not fail, with or without
/// `--force`, for a platform wheel's record or a pure-Python wheel's.
#[test]
fn a_compiled_conda_build_is_skipped_even_when_the_file_matches() {
    let release = b"# PIL/TarIO.py as PyPI ships it\n";
    for purl in [
        "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl",
        "pkg:pypi/pillow@12.3.0?artifact_id=py3-none-any-whl",
        "pkg:pypi/pillow@12.3.0",
    ] {
        for flags in [
            &[][..],
            &["--force"][..],
            &["--allow-patch-conflicts"][..],
            &["--dry-run"][..],
        ] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let target = stage_conda_copy(
                tmp.path(),
                &CondaCopy {
                    name: "pillow",
                    version: "12.3.0",
                    purl,
                    installer: Some("conda"),
                    purelib: false,
                    file: "PIL/TarIO.py",
                    installed: release,
                    release,
                },
            );
            let at = format!("{purl} {flags:?}");
            let (code, stdout, stderr) = apply_in(tmp.path(), flags);
            assert_eq!(code, 0, "{at}\nstdout:\n{stdout}\nstderr:\n{stderr}");
            assert_eq!(std::fs::read(&target).unwrap(), release, "{at}");
            assert_skipped_as_not_supported(&stderr, &at);
            assert!(stderr.contains("Root-Is-Purelib: false"), "{at}\n{stderr}");
            assert!(
                stdout.contains("not supported") && !stdout.contains("1 not found on disk"),
                "{at}\nstdout:\n{stdout}"
            );
        }
    }
}

/// The usual compiled conda build is not the wheel file for file either
/// (a recipe patches a source, the wheel's extension modules are not
/// there). It is skipped the same way, not failed as a copy that matches
/// no release, and `apply --check` agrees: a copy `apply` skips is not
/// drift. Under `--json` each record is a `skipped` event with the code.
#[test]
fn a_compiled_conda_build_that_differs_from_the_wheel_is_skipped_and_checks_clean() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let conda_build = b"# PIL/TarIO.py as the conda recipe patched it\n";
    let purl = "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl";
    let target = stage_conda_copy(
        tmp.path(),
        &CondaCopy {
            name: "pillow",
            version: "12.3.0",
            purl,
            installer: Some("conda"),
            purelib: false,
            file: "PIL/TarIO.py",
            installed: conda_build,
            release: b"# PIL/TarIO.py as PyPI ships it\n",
        },
    );
    add_sibling_record(
        tmp.path(),
        purl,
        "pkg:pypi/pillow@12.3.0?artifact_id=py3-none-any-whl",
    );

    for flags in [&[][..], &["--force"][..], &["--check"][..]] {
        let (code, stdout, stderr) = apply_in(tmp.path(), flags);
        let at = format!("{flags:?}");
        assert_eq!(code, 0, "{at}\nstdout:\n{stdout}\nstderr:\n{stderr}");
        assert_eq!(std::fs::read(&target).unwrap(), conda_build, "{at}");
        assert_skipped_as_not_supported(&stderr, &at);
        assert!(
            stdout.contains("2 not supported") || stdout.contains("2 patches not supported"),
            "{at}\nstdout:\n{stdout}"
        );
    }

    for flags in [&["--json"][..], &["--check", "--json"][..]] {
        let (code, stdout, stderr) = apply_in(tmp.path(), flags);
        assert_eq!(code, 0, "{flags:?}\nstdout:\n{stdout}\nstderr:\n{stderr}");
        let envelope: serde_json::Value = serde_json::from_str(&stdout).expect("JSON envelope");
        assert_eq!(envelope["status"], "success", "{flags:?}\n{stdout}");
        let events = envelope["events"].as_array().expect("events");
        assert_eq!(events.len(), 2, "{flags:?}\n{stdout}");
        for event in events {
            assert_eq!(event["action"], "skipped", "{flags:?}\n{stdout}");
            assert_eq!(event["errorCode"], CONDA_REFUSAL, "{flags:?}\n{stdout}");
        }
    }
}

/// A pure-Python conda build whose file is not the release's (a recipe
/// that changes the source): `--force` and `--allow-patch-conflicts` let
/// a patch overwrite local changes to the distribution it was made for,
/// but a conda build that differs is another distribution, and its file
/// is never overwritten.
#[test]
fn no_flag_overwrites_a_conda_build_file_that_is_not_the_release() {
    let conda_build = b"# changed by the conda recipe\n";
    // A record keyed by the bare purl names no release artifact, so the
    // apply command hands it straight to the engine: the same answer.
    for purl in [
        "pkg:pypi/certifi@2026.7.22?artifact_id=py3-none-any-whl",
        "pkg:pypi/certifi@2026.7.22",
    ] {
        for flags in [&["--force"][..], &["--allow-patch-conflicts"][..]] {
            let tmp = tempfile::tempdir().expect("tempdir");
            let target = stage_conda_copy(
                tmp.path(),
                &CondaCopy {
                    name: "certifi",
                    version: "2026.7.22",
                    purl,
                    installer: Some("conda"),
                    purelib: true,
                    file: "certifi/core.py",
                    installed: conda_build,
                    release: b"# the PyPI release's file\n",
                },
            );
            let (code, stdout, stderr) = apply_in(tmp.path(), flags);
            assert_eq!(
                code, 1,
                "{purl} {flags:?}\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert_eq!(
                std::fs::read(&target).unwrap(),
                conda_build,
                "{purl} {flags:?}"
            );
        }
    }
}

/// pip and uv install the PyPI wheel itself into a conda prefix (pixi's
/// `[pypi-dependencies]`, or `pip install` in a conda environment). That
/// copy is the release the patch was made from, compiled or not, and is
/// patched as anywhere else.
#[test]
fn a_wheel_pip_or_uv_installed_into_a_conda_prefix_is_patched() {
    let release = b"# PIL/TarIO.py as PyPI ships it\n";
    for installer in ["pip", "uv-pixi"] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let target = stage_conda_copy(
            tmp.path(),
            &CondaCopy {
                name: "pillow",
                version: "12.3.0",
                purl: "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl",
                installer: Some(installer),
                purelib: false,
                file: "PIL/TarIO.py",
                installed: release,
                release,
            },
        );
        let (code, stdout, stderr) = apply_in(tmp.path(), &[]);
        assert_eq!(code, 0, "{installer}\nstdout:\n{stdout}\nstderr:\n{stderr}");
        assert_eq!(
            std::fs::read(&target).unwrap(),
            CONDA_PATCHED,
            "{installer}"
        );
        assert!(!stderr.contains(CONDA_REFUSAL), "{installer}\n{stderr}");
    }
}

/// What an earlier Socket patch wrote into a pure-Python conda build is
/// not a difference between that build and the PyPI release: a newer
/// patch for the same release still replaces it, as on any other copy.
#[test]
fn an_earlier_socket_patch_still_gives_way_on_a_pure_python_conda_build() {
    let earlier_patch = b"# what the earlier patch wrote\n";
    let tmp = tempfile::tempdir().expect("tempdir");
    let target = stage_conda_copy(
        tmp.path(),
        &CondaCopy {
            name: "certifi",
            version: "2026.7.22",
            purl: "pkg:pypi/certifi@2026.7.22",
            installer: Some("conda"),
            purelib: true,
            file: "certifi/core.py",
            installed: earlier_patch,
            release: b"# the PyPI release's file\n",
        },
    );
    write_blob(
        &tmp.path().join(".socket"),
        &git_sha256(earlier_patch),
        earlier_patch,
    );
    let (code, stdout, stderr) = apply_in(tmp.path(), &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(std::fs::read(&target).unwrap(), CONDA_PATCHED);
}

/// A manifest can hold the source distribution's record beside the
/// wheel's (both match a release whose files are the same in each). On a
/// pure-Python conda build the wheel's record patches the copy and the
/// sdist's finds it patched: the run succeeds, as it does in a venv.
#[test]
fn an_sdist_record_beside_the_wheels_does_not_fail_a_pure_python_conda_build() {
    let release = b"# the PyPI release's file\n";
    let tmp = tempfile::tempdir().expect("tempdir");
    let wheel = "pkg:pypi/certifi@2026.7.22?artifact_id=py3-none-any-whl";
    let target = stage_conda_copy(
        tmp.path(),
        &CondaCopy {
            name: "certifi",
            version: "2026.7.22",
            purl: wheel,
            installer: Some("conda"),
            purelib: true,
            file: "certifi/core.py",
            installed: release,
            release,
        },
    );
    let manifest_path = tmp.path().join(".socket").join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let mut sdist = manifest["patches"][wheel].clone();
    sdist["uuid"] = "20000001-0000-4001-8001-000000000089".into();
    manifest["patches"]["pkg:pypi/certifi@2026.7.22?artifact_id=tar-gz"] = sdist;
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let (code, stdout, stderr) = apply_in(tmp.path(), &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(std::fs::read(&target).unwrap(), CONDA_PATCHED);
    assert!(!stderr.contains(CONDA_REFUSAL), "stderr:\n{stderr}");
}

/// Copies the manifest record of `from` in `cwd` to the key `to`: a second
/// record of the same release, replacing the same files.
fn add_sibling_record(cwd: &Path, from: &str, to: &str) {
    let manifest_path = cwd.join(".socket").join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let mut record = manifest["patches"][from].clone();
    record["uuid"] = "20000001-0000-4001-8001-000000000090".into();
    manifest["patches"][to] = record;
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

const SIBLING_PURE: &str = "pkg:pypi/charset-normalizer@3.4.4?artifact_id=py3-none-any-whl";
const SIBLING_PLATFORM: &str =
    "pkg:pypi/charset-normalizer@3.4.4?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl";

/// A conda build of a release that has a pure wheel's record and a
/// platform wheel's record replacing the same file.
fn sibling_records_copy<'a>(
    purelib: bool,
    installed: &'a [u8],
    release: &'a [u8],
) -> CondaCopy<'a> {
    CondaCopy {
        name: "charset-normalizer",
        version: "3.4.4",
        purl: SIBLING_PURE,
        installer: Some("conda"),
        purelib,
        file: "charset_normalizer/api.py",
        installed,
        release,
    }
}

/// A release with a platform wheel beside its pure-Python one (a project
/// that compiles an optional speed-up) has a record for each, and its
/// Python files are the same in both. A pure-Python conda build is the
/// pure wheel: that record patches the copy, and the platform wheel's
/// record, which a conda build never takes, then finds its file patched,
/// as it does in a venv. The run succeeds with or without `--force`, and
/// neither record is reported as refused or as not installed.
///
/// The records are tried in an order that does not depend on the
/// manifest's map. Each run is a new process with its own map order, so
/// the rounds are a guard, by chance, against that order mattering again:
/// with it, the platform wheel's record came first in some runs, was
/// refused, and failed a run that had patched the file.
#[test]
fn a_platform_wheel_record_beside_the_pure_one_does_not_fail_a_pure_python_conda_build() {
    let release = b"# the PyPI release's file\n";
    for flags in [&[][..], &["--force"][..]] {
        for round in 0..4 {
            let tmp = tempfile::tempdir().expect("tempdir");
            let target =
                stage_conda_copy(tmp.path(), &sibling_records_copy(true, release, release));
            add_sibling_record(tmp.path(), SIBLING_PURE, SIBLING_PLATFORM);

            // A dry run first: the copy can be patched, and nothing is.
            let (code, stdout, stderr) = apply_in(tmp.path(), &[flags, &["--dry-run"]].concat());
            assert_eq!(
                code, 0,
                "{flags:?} round {round}, dry run\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert_eq!(std::fs::read(&target).unwrap(), release);
            assert!(
                !stderr.contains(CONDA_REFUSAL) && !stderr.contains("Failed to patch"),
                "{flags:?} round {round}, dry run\nstderr:\n{stderr}"
            );

            // Then the patch, and a second run that finds it in place.
            for run in ["first", "second"] {
                let (code, stdout, stderr) = apply_in(tmp.path(), flags);
                let at = format!("{flags:?} round {round}, {run} run");
                assert_eq!(code, 0, "{at}\nstdout:\n{stdout}\nstderr:\n{stderr}");
                assert_eq!(std::fs::read(&target).unwrap(), CONDA_PATCHED, "{at}");
                assert!(
                    !stderr.contains(CONDA_REFUSAL)
                        && !stderr.contains("Failed to patch")
                        && !stderr.contains("no matching installed package"),
                    "{at}\nstderr:\n{stderr}"
                );
                assert!(
                    stdout.contains("0 not found on disk")
                        && stdout.contains(&format!("{SIBLING_PLATFORM} (already patched)")),
                    "{at}\nstdout:\n{stdout}"
                );
            }
        }
    }

    // The platform wheel's record on its own is still refused.
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut alone = sibling_records_copy(true, release, release);
    alone.purl = SIBLING_PLATFORM;
    let target = stage_conda_copy(tmp.path(), &alone);
    let (code, stdout, stderr) = apply_in(tmp.path(), &[]);
    assert_eq!(code, 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(std::fs::read(&target).unwrap(), release);
    assert!(stderr.contains(CONDA_REFUSAL), "stderr:\n{stderr}");
}

/// A copy that fails is reported once, with its own cause. A pure-Python
/// conda build whose file is not the release's fails under the pure
/// wheel's record, for that file; the platform wheel's record is not
/// refused on top of it.
#[test]
fn a_conda_build_two_records_fail_on_is_reported_once() {
    let release = b"# the PyPI release's file\n";
    let conda_build = b"# changed by the conda recipe\n";
    let failures = |stderr: &str| stderr.matches("Failed to patch").count();

    // `--force` hands both records to the engine whatever the file holds.
    let tmp = tempfile::tempdir().expect("tempdir");
    let target = stage_conda_copy(
        tmp.path(),
        &sibling_records_copy(true, conda_build, release),
    );
    add_sibling_record(tmp.path(), SIBLING_PURE, SIBLING_PLATFORM);
    let (code, stdout, stderr) = apply_in(tmp.path(), &["--force"]);
    assert_eq!(code, 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(std::fs::read(&target).unwrap(), conda_build);
    assert_eq!(failures(&stderr), 1, "stderr:\n{stderr}");
    assert!(
        stderr.contains(&format!("Failed to patch {SIBLING_PURE}"))
            && !stderr.contains(CONDA_REFUSAL)
            && !stderr.contains("no matching installed package"),
        "stderr:\n{stderr}"
    );

    // The platform wheel's record alone, on the same pure-Python build:
    // refused, with how to drop the record.
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut alone = sibling_records_copy(true, release, release);
    alone.purl = SIBLING_PLATFORM;
    stage_conda_copy(tmp.path(), &alone);
    let (code, stdout, stderr) = apply_in(tmp.path(), &[]);
    assert_eq!(code, 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(failures(&stderr), 1, "stderr:\n{stderr}");
    assert!(
        stderr.contains(CONDA_REFUSAL)
            && stderr.contains(
                "`socket-patch remove pkg:pypi/charset-normalizer@3.4.4` drops its record"
            ),
        "stderr:\n{stderr}"
    );
}

/// `--strict` fails on any file that is not the patch's original. The
/// conda rule tightens `--force` and `--allow-patch-conflicts`; it must
/// not loosen `--strict`, which here refuses even content an earlier
/// Socket patch wrote.
#[test]
fn strict_stays_strict_on_a_conda_build() {
    let earlier_patch = b"# what the earlier patch wrote\n";
    let tmp = tempfile::tempdir().expect("tempdir");
    let target = stage_conda_copy(
        tmp.path(),
        &CondaCopy {
            name: "certifi",
            version: "2026.7.22",
            purl: "pkg:pypi/certifi@2026.7.22",
            installer: Some("conda"),
            purelib: true,
            file: "certifi/core.py",
            installed: earlier_patch,
            release: b"# the PyPI release's file\n",
        },
    );
    write_blob(
        &tmp.path().join(".socket"),
        &git_sha256(earlier_patch),
        earlier_patch,
    );
    let (code, stdout, stderr) = apply_in(tmp.path(), &["--strict"]);
    assert_eq!(code, 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(std::fs::read(&target).unwrap(), earlier_patch);
}

/// A compiled conda build an earlier release patched, in a release with
/// two records: it holds the pure wheel's patch, and the platform wheel's
/// record also replaces a file the copy holds unpatched. `apply` reports
/// the copy as already patched under the record it holds and passes over
/// the other, and `apply --check` agrees: the copy is judged as a whole,
/// not once per record, so it is in sync.
#[test]
fn a_compiled_conda_build_holding_one_records_patch_is_in_sync() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let pure = "pkg:pypi/pillow@12.3.0?artifact_id=py3-none-any-whl";
    let platform = "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl";
    let target = stage_conda_copy(
        tmp.path(),
        &CondaCopy {
            name: "pillow",
            version: "12.3.0",
            purl: pure,
            installer: Some("conda"),
            purelib: false,
            file: "PIL/TarIO.py",
            installed: CONDA_PATCHED,
            release: b"# PIL/TarIO.py as PyPI ships it\n",
        },
    );
    add_sibling_record(tmp.path(), pure, platform);
    let second = b"# PIL/TiffImagePlugin.py as PyPI ships it\n";
    let second_path = target.parent().unwrap().join("TiffImagePlugin.py");
    std::fs::write(&second_path, second).unwrap();
    // A third record, whose only file the conda recipe changed: it matches
    // nothing of the copy.
    let sdist = "pkg:pypi/pillow@12.3.0?artifact_id=tar-gz";
    add_sibling_record(tmp.path(), pure, sdist);
    let recipe_patched = b"# PIL/ImageFile.py as the conda recipe patched it\n";
    let third_path = target.parent().unwrap().join("ImageFile.py");
    std::fs::write(&third_path, recipe_patched).unwrap();
    let manifest_path = tmp.path().join(".socket").join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["patches"][platform]["files"]["PIL/TiffImagePlugin.py"] = serde_json::json!({
        "beforeHash": git_sha256(second),
        "afterHash": git_sha256(CONDA_PATCHED),
    });
    manifest["patches"][sdist]["files"] = serde_json::json!({ "PIL/ImageFile.py": {
        "beforeHash": git_sha256(b"# PIL/ImageFile.py as PyPI ships it\n"),
        "afterHash": git_sha256(CONDA_PATCHED),
    } });
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let (code, stdout, stderr) = apply_in(tmp.path(), &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains(&format!("{pure} (already patched)")),
        "stdout:\n{stdout}"
    );
    assert!(
        !stderr.contains(CONDA_REFUSAL) && !stderr.contains("no matching installed package"),
        "stderr:\n{stderr}"
    );
    assert!(stdout.contains("0 not found on disk"), "stdout:\n{stdout}");
    assert_eq!(std::fs::read(&second_path).unwrap(), second);
    assert_eq!(std::fs::read(&third_path).unwrap(), recipe_patched);

    let (code, stdout, stderr) = apply_in(tmp.path(), &["--check"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("Patches are in sync (1 patch checked)."),
        "stdout:\n{stdout}"
    );
    assert!(
        !stderr.contains("OUT OF SYNC") && !stderr.contains(CONDA_REFUSAL),
        "stderr:\n{stderr}"
    );
}

/// A copy's path is its site-packages directory, which every package of
/// the environment shares. A compiled conda build that already holds its
/// patch is in sync, and that says nothing about another package beside
/// it: an unpatched wheel pip installed there is still out of sync, not
/// "not installed".
#[test]
fn a_compiled_conda_build_holding_its_patch_does_not_hide_another_packages_drift() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let target = stage_conda_copy(
        tmp.path(),
        &CondaCopy {
            name: "pillow",
            version: "12.3.0",
            purl: "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl",
            installer: Some("conda"),
            purelib: false,
            file: "PIL/TarIO.py",
            installed: CONDA_PATCHED,
            release: b"# PIL/TarIO.py as PyPI ships it\n",
        },
    );
    // certifi, as pip installed it, in the same site-packages: unpatched.
    let site_packages = target.parent().unwrap().parent().unwrap();
    let dist_info = site_packages.join("certifi-2026.7.22.dist-info");
    std::fs::create_dir_all(&dist_info).unwrap();
    std::fs::write(
        dist_info.join("METADATA"),
        "Metadata-Version: 2.4\nName: certifi\nVersion: 2026.7.22\n",
    )
    .unwrap();
    std::fs::write(dist_info.join("INSTALLER"), "pip\n").unwrap();
    std::fs::write(
        dist_info.join("WHEEL"),
        "Wheel-Version: 1.0\nRoot-Is-Purelib: true\n",
    )
    .unwrap();
    let certifi_release = b"# certifi/core.py as PyPI ships it\n";
    std::fs::create_dir_all(site_packages.join("certifi")).unwrap();
    std::fs::write(
        site_packages.join("certifi").join("core.py"),
        certifi_release,
    )
    .unwrap();
    let certifi = "pkg:pypi/certifi@2026.7.22?artifact_id=py3-none-any-whl";
    let manifest_path = tmp.path().join(".socket").join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["patches"][certifi] = serde_json::json!({
        "uuid": "20000001-0000-4001-8001-000000000091",
        "exportedAt": "2026-01-01T00:00:00Z",
        "files": { "certifi/core.py": {
            "beforeHash": git_sha256(certifi_release),
            "afterHash": git_sha256(CONDA_PATCHED),
        } },
        "vulnerabilities": {},
        "description": "t",
        "license": "MIT",
        "tier": "free",
    });
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let (code, stdout, stderr) = apply_in(tmp.path(), &["--check"]);
    assert_eq!(code, 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stderr.contains(&format!("{certifi}: patch not applied")) && !stderr.contains("pillow"),
        "stderr:\n{stderr}"
    );
    assert!(!stdout.contains("not installed"), "stdout:\n{stdout}");

    // `apply` patches certifi and leaves pillow as it is; then all is in sync.
    let (code, stdout, stderr) = apply_in(tmp.path(), &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let (code, stdout, stderr) = apply_in(tmp.path(), &["--check"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("Patches are in sync (2 patches checked)."),
        "stdout:\n{stdout}"
    );
}

/// conda's Python ships `lib/python3.1 -> python3.13`, so an
/// environment's site-packages is found under two spellings. It is one
/// copy: `apply` and `apply --check` each skip a compiled conda build in
/// it once, with one warning.
#[cfg(unix)]
#[test]
fn a_compiled_conda_build_under_two_spellings_of_its_directory_is_skipped_once() {
    let release = b"# PIL/TarIO.py as PyPI ships it\n";
    let tmp = tempfile::tempdir().expect("tempdir");
    let target = stage_conda_copy(
        tmp.path(),
        &CondaCopy {
            name: "pillow",
            version: "12.3.0",
            purl: "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl",
            installer: Some("conda"),
            purelib: false,
            file: "PIL/TarIO.py",
            installed: release,
            release,
        },
    );
    let lib = tmp
        .path()
        .join(".pixi")
        .join("envs")
        .join("default")
        .join("lib");
    std::os::unix::fs::symlink("python3.13", lib.join("python3.1")).unwrap();

    for flags in [&[][..], &["--check"][..]] {
        let (code, stdout, stderr) = apply_in(tmp.path(), flags);
        let at = format!("{flags:?}");
        assert_eq!(code, 0, "{at}\nstdout:\n{stdout}\nstderr:\n{stderr}");
        assert_eq!(std::fs::read(&target).unwrap(), release, "{at}");
        assert_skipped_as_not_supported(&stderr, &at);
    }
}

/// Copies `from` to `to`, files and directories.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// A project with the package in two environments: conda's compiled
/// build in one, the PyPI wheel pip installed in the other. `apply`
/// patches the wheel, skips the conda build with its warning, and
/// succeeds. `apply --check` is then in sync, and under `--json` says both
/// things: the record is patched wherever it can be, and one copy was
/// skipped.
#[test]
fn a_compiled_conda_build_beside_a_pip_installed_wheel_is_skipped_and_the_wheel_patched() {
    let release = b"# PIL/TarIO.py as PyPI ships it\n";
    let tmp = tempfile::tempdir().expect("tempdir");
    let purl = "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl";
    let conda_copy = stage_conda_copy(
        tmp.path(),
        &CondaCopy {
            name: "pillow",
            version: "12.3.0",
            purl,
            installer: Some("conda"),
            purelib: false,
            file: "PIL/TarIO.py",
            installed: release,
            release,
        },
    );
    let envs = tmp.path().join(".pixi").join("envs");
    copy_tree(&envs.join("default"), &envs.join("wheels"));
    let in_wheels = |path: &Path| {
        envs.join("wheels")
            .join(path.strip_prefix(envs.join("default")).unwrap())
    };
    let site_packages = conda_copy.parent().unwrap().parent().unwrap();
    std::fs::write(
        in_wheels(
            &site_packages
                .join("pillow-12.3.0.dist-info")
                .join("INSTALLER"),
        ),
        "pip\n",
    )
    .unwrap();
    let wheel_copy = in_wheels(&conda_copy);

    let (code, stdout, stderr) = apply_in(tmp.path(), &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(std::fs::read(&wheel_copy).unwrap(), CONDA_PATCHED);
    assert_eq!(std::fs::read(&conda_copy).unwrap(), release);
    assert_skipped_as_not_supported(&stderr, "apply");
    assert!(
        stdout.contains("1 of 1 targeted patch applied") && !stdout.contains("not supported"),
        "the wheel's copy says more than the skip:\n{stdout}"
    );

    let (code, stdout, stderr) = apply_in(tmp.path(), &["--check"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("Patches are in sync (1 patch checked)."),
        "stdout:\n{stdout}"
    );
    assert_skipped_as_not_supported(&stderr, "apply --check");

    let (code, stdout, stderr) = apply_in(tmp.path(), &["--check", "--json"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let envelope: serde_json::Value = serde_json::from_str(&stdout).expect("JSON envelope");
    assert_eq!(envelope["status"], "success", "{stdout}");
    let events = envelope["events"].as_array().expect("events");
    let codes: Vec<&str> = events
        .iter()
        .map(|event| event["errorCode"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(codes, ["already_patched", CONDA_REFUSAL], "{stdout}");
    assert_eq!(
        events[0]["reason"], "every installed copy that can be patched is patched",
        "{stdout}"
    );
}

/// An earlier release patched compiled conda builds whose Python file
/// matched. Such a copy already holds the patch: nothing is written to it,
/// so there is nothing to skip, and `apply` reports it as what it is,
/// patched.
#[test]
fn a_compiled_conda_build_that_already_holds_the_patch_is_reported_as_patched() {
    let copy = |installed: &'static [u8]| CondaCopy {
        name: "pillow",
        version: "12.3.0",
        purl: "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl",
        installer: Some("conda"),
        purelib: false,
        file: "PIL/TarIO.py",
        installed,
        release: b"# PIL/TarIO.py as PyPI ships it\n",
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let target = stage_conda_copy(tmp.path(), &copy(CONDA_PATCHED));
    let (code, stdout, stderr) = apply_in(tmp.path(), &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("already patched"), "stdout:\n{stdout}");
    assert!(!stderr.contains(CONDA_REFUSAL), "stderr:\n{stderr}");
    assert_eq!(std::fs::read(&target).unwrap(), CONDA_PATCHED);

    // `apply --check` agrees: the copy is in sync.
    let (code, stdout, stderr) = apply_in(tmp.path(), &["--check"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("1 patch checked"), "stdout:\n{stdout}");
    assert!(!stderr.contains(CONDA_REFUSAL), "stderr:\n{stderr}");
}

// ─────────────────────────────────────────────────────────────────────
// Gem — advisory-only, code = gem_bundle_install_reverts
// ─────────────────────────────────────────────────────────────────────

/// Gem: patching a file inside a `<name>-<version>` gem directory
/// emits a `gem_bundle_install_reverts` advisory at severity `warning`.
///
/// The Ruby crawler treats `<gem_path>/<name>-<version>/` with a
/// `lib/` subdirectory as a valid gem (no `.gemspec` required for
/// the lib-only case).
#[test]
fn gem_apply_emits_gem_bundle_install_reverts_advisory() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let gem_root = cwd.join("gems");
    let gem_dir = gem_root.join("rails-7.1.0");
    std::fs::create_dir_all(gem_dir.join("lib")).unwrap();

    let target = gem_dir.join("lib").join("rails.rb");
    let original = b"module Rails; end\n";
    std::fs::write(&target, original).unwrap();

    let patched = b"module Rails; VERSION = '7.1.0-patched'.freeze; end\n";
    let before = git_sha256(original);
    let after = git_sha256(patched);

    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        "pkg:gem/rails@7.1.0",
        "20000002-0000-4002-8002-000000000002",
        &[PatchEntry {
            file_name: "package/lib/rails.rb",
            before_hash: &before,
            after_hash: &after,
        }],
    );
    write_blob(&socket_dir, &after, patched);

    let env = apply_and_parse(cwd, &gem_root, &[]);

    assert_eq!(std::fs::read(&target).unwrap(), patched);

    let record = find_sidecar_record(&env, "gem");
    assert_sidecar_joins_applied_event(&env, record);
    assert_eq!(record["purl"], "pkg:gem/rails@7.1.0");
    let files = record["files"].as_array().expect("files array");
    assert!(
        files.is_empty(),
        "gem advisory-only path must report no files[]; got {record}"
    );
    let advisory = record.get("advisory").expect("advisory missing");
    assert_eq!(
        advisory["code"], "gem_bundle_install_reverts",
        "code contract: gem must emit gem_bundle_install_reverts"
    );
    assert_eq!(advisory["severity"], "warning");
    // Pin the stable operator-guidance token rather than just non-empty:
    // the gem advisory tells the operator that `bundle install` reverts.
    let msg = advisory["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("bundle install"),
        "gem advisory.message must warn that `bundle install` reverts the patch; got {msg:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────
// Go — advisory-only, code = go_mod_verify_fails
// ─────────────────────────────────────────────────────────────────────

/// Go: patching a file inside a `$GOMODCACHE/<encoded-module>@<ver>/`
/// directory emits a `go_mod_verify_fails` advisory at severity
/// `warning`.
///
/// The Go crawler expects the GOMODCACHE layout: an encoded module
/// path followed by `@<version>/`. We pass both `--global-prefix` and
/// `GOMODCACHE` for redundancy (the apply CLI consumes the former,
/// some downstream code paths read the latter).
#[test]
fn golang_apply_emits_go_mod_verify_fails_advisory() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let cache = cwd.join("gomodcache");
    // GOMODCACHE layout: <encoded-module>@<version>/. For
    // `github.com/gin-gonic/gin` there are no uppercase letters,
    // so the encoded form equals the path verbatim.
    let module_dir = cache
        .join("github.com")
        .join("gin-gonic")
        .join("gin@v1.9.1");
    std::fs::create_dir_all(&module_dir).unwrap();

    let target = module_dir.join("gin.go");
    let original = b"package gin\n";
    std::fs::write(&target, original).unwrap();

    let patched = b"package gin\n// patched\n";
    let before = git_sha256(original);
    let after = git_sha256(patched);

    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
        "20000003-0000-4003-8003-000000000003",
        &[PatchEntry {
            file_name: "package/gin.go",
            before_hash: &before,
            after_hash: &after,
        }],
    );
    write_blob(&socket_dir, &after, patched);

    let env = apply_and_parse(cwd, &cache, &[("GOMODCACHE", cache.to_str().unwrap())]);

    assert_eq!(std::fs::read(&target).unwrap(), patched);

    let record = find_sidecar_record(&env, "golang");
    assert_sidecar_joins_applied_event(&env, record);
    assert_eq!(record["purl"], "pkg:golang/github.com/gin-gonic/gin@v1.9.1");
    let files = record["files"].as_array().expect("files array");
    assert!(
        files.is_empty(),
        "golang advisory-only path must report no files[]; got {record}"
    );
    let advisory = record.get("advisory").expect("advisory missing");
    assert_eq!(
        advisory["code"], "go_mod_verify_fails",
        "code contract: golang must emit go_mod_verify_fails"
    );
    assert_eq!(advisory["severity"], "warning");
    // Pin the stable operator-guidance token rather than just non-empty:
    // the Go advisory points at `go mod verify`.
    let msg = advisory["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("go mod verify"),
        "golang advisory.message must point the operator at `go mod verify`; got {msg:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────
// NuGet — file deletion (no advisory), code path proves
// `.nupkg.metadata` is removed and recorded as `Deleted`
// ─────────────────────────────────────────────────────────────────────

/// NuGet (unsigned): patching a file inside a `<lowercase-name>/<ver>/`
/// global-cache layout deletes `.nupkg.metadata` (the on-disk content
/// hash sidecar) and records the deletion under
/// `envelope.sidecars[].files[]`. No advisory is emitted for the
/// unsigned case — the deletion alone is the operator surface.
#[test]
fn nuget_apply_deletes_metadata_and_records_files() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let packages = cwd.join("nuget-packages");
    // Global cache layout: <lowercase-name>/<version>/
    let pkg_dir = packages.join("newtonsoft.json").join("13.0.3");
    std::fs::create_dir_all(pkg_dir.join("lib")).unwrap();

    // The on-disk metadata sidecar the NuGet fixup will remove.
    std::fs::write(
        pkg_dir.join(".nupkg.metadata"),
        r#"{"contentHash":"deadbeef"}"#,
    )
    .unwrap();

    let target = pkg_dir.join("payload.txt");
    let original = b"hello\n";
    std::fs::write(&target, original).unwrap();
    let patched = b"hello patched\n";
    let before = git_sha256(original);
    let after = git_sha256(patched);

    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        "pkg:nuget/Newtonsoft.Json@13.0.3",
        "20000004-0000-4004-8004-000000000004",
        &[PatchEntry {
            file_name: "package/payload.txt",
            before_hash: &before,
            after_hash: &after,
        }],
    );
    write_blob(&socket_dir, &after, patched);

    let env = apply_and_parse(
        cwd,
        &packages,
        &[("NUGET_PACKAGES", packages.to_str().unwrap())],
    );

    // Patch landed.
    assert_eq!(std::fs::read(&target).unwrap(), patched);
    // Sidecar deleted the metadata file.
    assert!(
        !pkg_dir.join(".nupkg.metadata").exists(),
        "nuget fixup must delete .nupkg.metadata"
    );

    let record = find_sidecar_record(&env, "nuget");
    assert_sidecar_joins_applied_event(&env, record);
    assert_eq!(
        record["purl"].as_str().map(|s| s.to_lowercase()),
        Some("pkg:nuget/newtonsoft.json@13.0.3".to_string()),
        "record must carry the package PURL.\nrecord: {record}"
    );
    let files = record["files"].as_array().expect("files array");
    assert_eq!(
        files.len(),
        1,
        "expected one file entry for .nupkg.metadata deletion; got {record}"
    );
    assert_eq!(files[0]["path"], ".nupkg.metadata");
    assert_eq!(
        files[0]["action"], "deleted",
        "action contract: .nupkg.metadata is `deleted`, not `rewritten`"
    );
    // No advisory on the unsigned path — the sidecar emits files
    // only. Either `advisory` is absent from JSON or `null`.
    assert!(
        record.get("advisory").is_none() || record["advisory"].is_null(),
        "unsigned nuget path must not emit an advisory; got {record}"
    );
}

/// NuGet `has_signed_marker` non-UTF8 filename: a file with a non-UTF8
/// name in the package directory is byte-matched (it is not a
/// `.nupkg.sha512` marker) and left untouched. The fixup continues — no
/// advisory; the `.nupkg.metadata` deletion still fires because we stage
/// it too.
///
/// Unix-only (`OsStr::from_bytes` is Unix-gated). Skips where the
/// filesystem rejects non-UTF8 names.
#[cfg(unix)]
#[test]
fn nuget_apply_with_non_utf8_filename_in_pkg_dir() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let packages = cwd.join("nuget-packages");
    let pkg_dir = packages.join("newtonsoft.json").join("13.0.3");
    std::fs::create_dir_all(pkg_dir.join("lib")).unwrap();
    std::fs::write(
        pkg_dir.join(".nupkg.metadata"),
        r#"{"contentHash":"deadbeef"}"#,
    )
    .unwrap();
    // Drop a file with a non-UTF8 name into the package dir;
    // `has_signed_marker` matches entries on their raw bytes, so this one
    // is simply not a marker. Some networked filesystems reject non-UTF8
    // names; skip there.
    let bad_name = OsStr::from_bytes(&[0xff, 0xfe, b'-', b'b', b'a', b'd']);
    let bad_path = pkg_dir.join(bad_name);
    if std::fs::write(&bad_path, b"binary").is_err() {
        eprintln!("SKIP: filesystem rejects non-UTF8 filenames");
        return;
    }
    // Without the fixture this would pass as a plain `.nupkg.metadata`
    // deletion and guard nothing.
    assert!(
        bad_path.exists(),
        "non-UTF8 fixture file must exist so has_signed_marker's None arm is reached"
    );

    let target = pkg_dir.join("payload.txt");
    let original = b"hello\n";
    std::fs::write(&target, original).unwrap();
    let patched = b"hello patched\n";
    let before = git_sha256(original);
    let after = git_sha256(patched);

    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        "pkg:nuget/Newtonsoft.Json@13.0.3",
        "20000007-0000-4007-8007-000000000007",
        &[PatchEntry {
            file_name: "package/payload.txt",
            before_hash: &before,
            after_hash: &after,
        }],
    );
    write_blob(&socket_dir, &after, patched);

    let env = apply_and_parse(
        cwd,
        &packages,
        &[("NUGET_PACKAGES", packages.to_str().unwrap())],
    );

    // Patch landed and .nupkg.metadata removal succeeded; the
    // non-UTF8 file didn't trip the sidecar (the implicit-skip arm
    // is what we're locking in).
    assert_eq!(std::fs::read(&target).unwrap(), patched);
    assert!(!pkg_dir.join(".nupkg.metadata").exists());
    // The non-UTF8 file must be untouched — the fixup skips it (it is not
    // a `.nupkg.sha512` marker) rather than deleting or mangling it. Proves
    // the skip arm ran and left the directory otherwise intact.
    assert!(
        bad_path.exists(),
        "non-UTF8 file must survive the fixup (skipped, not deleted)"
    );

    let record = find_sidecar_record(&env, "nuget");
    assert_sidecar_joins_applied_event(&env, record);
    let files = record["files"].as_array().expect("files array");
    assert_eq!(files.len(), 1, "metadata deletion expected");
    assert_eq!(files[0]["path"], ".nupkg.metadata");
    assert_eq!(files[0]["action"], "deleted");
    // No advisory — the non-UTF8 file is NOT a `.nupkg.sha512`
    // marker (its name isn't even valid UTF-8), so the signed-
    // package branch stays cold.
    assert!(
        record.get("advisory").is_none() || record["advisory"].is_null(),
        "non-UTF8 file must not trigger the signed-marker advisory; got {record}"
    );
}

/// NuGet sidecar I/O-error boundary: when `.nupkg.metadata` exists
/// as a *directory* (not a file), `tokio::fs::remove_file` fails
/// with a non-NotFound error and `nuget::fixup` returns
/// `SidecarError::Io`. The boundary in `apply_package_patch` fails the
/// package: the patched file is put back, the event is `failed`, and the
/// `sidecar_fixup_failed` record carries the reason.
///
/// Covers the non-NotFound arm of the remove_file match in
/// `patch/sidecars/nuget.rs::fixup` — the path the existing
/// success and signed-package tests can't reach. As with the
/// cargo equivalent, the directory-as-file ruse beats chmod
/// because it fails uniformly across uids and platforms.
#[test]
fn nuget_apply_with_metadata_directory_reports_sidecar_fixup_failed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let packages = cwd.join("nuget-packages");
    let pkg_dir = packages.join("newtonsoft.json").join("13.0.3");
    std::fs::create_dir_all(pkg_dir.join("lib")).unwrap();
    // `.nupkg.metadata` as a non-empty directory. remove_file
    // refuses to unlink a directory; that's an EISDIR-class I/O
    // error, not NotFound.
    std::fs::create_dir(pkg_dir.join(".nupkg.metadata")).unwrap();
    std::fs::write(
        pkg_dir.join(".nupkg.metadata").join("placeholder"),
        b"non-empty so the dir can't be remove_file-removed even on permissive platforms",
    )
    .unwrap();

    let target = pkg_dir.join("payload.txt");
    let original = b"hello\n";
    std::fs::write(&target, original).unwrap();
    let patched = b"hello patched\n";
    let before = git_sha256(original);
    let after = git_sha256(patched);

    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        "pkg:nuget/Newtonsoft.Json@13.0.3",
        "20000006-0000-4006-8006-000000000006",
        &[PatchEntry {
            file_name: "package/payload.txt",
            before_hash: &before,
            after_hash: &after,
        }],
    );
    write_blob(&socket_dir, &after, patched);

    let (code, stdout, stderr) = run_with_env(
        cwd,
        &[
            "apply",
            "--json",
            "--cwd",
            cwd.to_str().unwrap(),
            "--global-prefix",
            packages.to_str().unwrap(),
        ],
        &[("NUGET_PACKAGES", packages.to_str().unwrap())],
    );
    assert_eq!(code, 1, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["status"], "partialFailure", "{env}");

    // The package is as it was: the patched file was put back.
    assert_eq!(std::fs::read(&target).unwrap(), original);

    let record = find_sidecar_record(&env, "nuget");
    let events = env["events"].as_array().expect("events array");
    assert!(
        events.iter().any(|e| e["purl"] == record["purl"]
            && e["action"] == "failed"
            && e["error"]
                .as_str()
                .is_some_and(|e| e.contains("sidecar fixup failed"))),
        "the record must join a `failed` event that names the sidecar: {env}"
    );
    let advisory = record.get("advisory").expect("advisory");
    assert_eq!(advisory["code"], "sidecar_fixup_failed");
    assert_eq!(advisory["severity"], "error");
    let msg = advisory["message"].as_str().unwrap_or("");
    assert!(
        msg.contains(".nupkg.metadata"),
        "advisory message must reference the metadata path; got {msg:?}"
    );
    // The boundary wraps the SidecarError with a stable, recognizable
    // prefix consumers key on; a bare "contains the path" check would
    // pass on an unrelated message that merely mentions the file.
    assert!(
        msg.contains("sidecar fixup failed"),
        "fixup-failed advisory must carry the stable `sidecar fixup failed` prefix; got {msg:?}"
    );
    // Boundary contract: failure path emits NO files[] entries.
    let files = record["files"].as_array().expect("files array");
    assert!(
        files.is_empty(),
        "failed fixup must not report any deleted files; got {record}"
    );
}

/// NuGet (signed): when the package also carries a `.nupkg.sha512`
/// signature sidecar, the typed payload surfaces BOTH the metadata-
/// deleted file entry AND a `nuget_signed_package_tampered` advisory
/// at severity `warning`. The old single-variant `SidecarOutcome`
/// design lost the advisory in this case; the typed schema keeps
/// both visible.
#[test]
fn nuget_apply_signed_package_emits_files_and_advisory() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let packages = cwd.join("nuget-packages");
    let pkg_dir = packages.join("newtonsoft.json").join("13.0.3");
    std::fs::create_dir_all(pkg_dir.join("lib")).unwrap();

    // Both the content-hash sidecar AND the signed-package marker.
    std::fs::write(
        pkg_dir.join(".nupkg.metadata"),
        r#"{"contentHash":"deadbeef"}"#,
    )
    .unwrap();
    std::fs::write(
        pkg_dir.join("newtonsoft.json.13.0.3.nupkg.sha512"),
        "abc123",
    )
    .unwrap();

    let target = pkg_dir.join("payload.txt");
    let original = b"hello\n";
    std::fs::write(&target, original).unwrap();
    let patched = b"hello patched\n";
    let before = git_sha256(original);
    let after = git_sha256(patched);

    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        "pkg:nuget/Newtonsoft.Json@13.0.3",
        "20000005-0000-4005-8005-000000000005",
        &[PatchEntry {
            file_name: "package/payload.txt",
            before_hash: &before,
            after_hash: &after,
        }],
    );
    write_blob(&socket_dir, &after, patched);

    let env = apply_and_parse(
        cwd,
        &packages,
        &[("NUGET_PACKAGES", packages.to_str().unwrap())],
    );

    // Patch landed and the signature marker did NOT get clobbered.
    assert_eq!(std::fs::read(&target).unwrap(), patched);
    assert!(
        pkg_dir.join("newtonsoft.json.13.0.3.nupkg.sha512").exists(),
        "signed-package fixup must leave the .nupkg.sha512 marker in place"
    );
    assert!(
        !pkg_dir.join(".nupkg.metadata").exists(),
        "signed-package fixup must still delete .nupkg.metadata"
    );

    let record = find_sidecar_record(&env, "nuget");
    assert_sidecar_joins_applied_event(&env, record);

    // Files[] still carries the metadata deletion — even in the
    // signed-package case the new schema does NOT collapse this
    // away (old design's bug).
    let files = record["files"].as_array().expect("files array");
    assert_eq!(files.len(), 1, "metadata deletion must still be reported");
    assert_eq!(files[0]["path"], ".nupkg.metadata");
    assert_eq!(files[0]["action"], "deleted");

    // AND the signed-package advisory rides alongside.
    let advisory = record.get("advisory").unwrap_or_else(|| {
        panic!("signed package must emit an advisory alongside files[].\nrecord: {record}")
    });
    assert_eq!(
        advisory["code"], "nuget_signed_package_tampered",
        "code contract: signed-package case emits nuget_signed_package_tampered"
    );
    assert_eq!(advisory["severity"], "warning");
    // Pin the stable token: the signed-package advisory names the
    // `.nupkg.sha512` signature sidecar it cannot honestly recompute.
    let msg = advisory["message"].as_str().unwrap_or("");
    assert!(
        msg.contains(".nupkg.sha512"),
        "signed-package advisory.message must reference the .nupkg.sha512 signature sidecar; got {msg:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────
// Cargo — file rewrite (no advisory), code path proves
// `.cargo-checksum.json` is rewritten to the on-disk hash and recorded
// as `Rewritten`. This is the only sidecar in the shipped binary that
// *rewrites* a file, so it must have an end-to-end guard — not just
// core-crate unit tests on `cargo::fixup`.
// ─────────────────────────────────────────────────────────────────────

/// Cargo: patching a file inside a `<name>-<version>/` registry-cache
/// crate rewrites `<crate>/.cargo-checksum.json` so the patched file's
/// entry reflects its new on-disk SHA-256, records the rewrite under
/// `envelope.sidecars[].files[]` with action `rewritten`, and emits NO
/// advisory (the rewrite keeps `cargo build` happy — there is nothing
/// to warn the operator about).
///
/// Independently derives the expected post-patch digest with the bare
/// (un-Git-framed) `sha256_hex` cargo uses, then reads the rewritten
/// checksum file back off disk and pins it — so a regression that
/// stops rewriting, rewrites the wrong value, clobbers the untouched
/// sibling / `package` tarball hash, or mislabels the action fires loudly.
#[test]
fn cargo_apply_rewrites_checksum_and_records_files() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path();
    let registry = cwd.join("registry-src");
    // Registry layout: <name>-<version>/ with a Cargo.toml the crawler
    // verifies against the PURL (name=mycrate, version=1.0.0).
    let crate_dir = registry.join("mycrate-1.0.0");
    std::fs::create_dir_all(crate_dir.join("src")).unwrap();
    std::fs::write(
        crate_dir.join("Cargo.toml"),
        "[package]\nname = \"mycrate\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();

    let target = crate_dir.join("src").join("lib.rs");
    let original = b"// original lib\n";
    std::fs::write(&target, original).unwrap();
    let patched = b"// patched lib\n";
    let before = git_sha256(original);
    let after = git_sha256(patched);

    // Pre-existing `.cargo-checksum.json` with a STALE hash for the file
    // we patch, an UNTOUCHED sibling entry, and the `package` tarball
    // hash. The fixup must rewrite ONLY the patched entry and preserve
    // the rest verbatim.
    let stale_lib = "00".repeat(32);
    let untouched_sibling = "11".repeat(32);
    let package_hash = "deadbeefpackagehash";
    let checksum_path = crate_dir.join(".cargo-checksum.json");
    std::fs::write(
        &checksum_path,
        format!(
            r#"{{"files":{{"src/lib.rs":"{stale_lib}","Cargo.toml":"{untouched_sibling}"}},"package":"{package_hash}"}}"#
        ),
    )
    .unwrap();

    let socket_dir = cwd.join(".socket");
    write_minimal_manifest(
        &socket_dir,
        "pkg:cargo/mycrate@1.0.0",
        "20000008-0000-4008-8008-000000000008",
        &[PatchEntry {
            file_name: "package/src/lib.rs",
            before_hash: &before,
            after_hash: &after,
        }],
    );
    write_blob(&socket_dir, &after, patched);

    let env = apply_and_parse(cwd, &registry, &[]);

    // Patch landed on disk before the sidecar fired.
    assert_eq!(std::fs::read(&target).unwrap(), patched);

    // The checksum file was rewritten on disk: the patched entry now
    // carries the REAL post-patch bare-sha256 (derived independently here,
    // NOT read back from the same value we'd be checking), the stale value
    // is gone, and the untouched sibling + `package` tarball hash survive.
    let post: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&checksum_path).unwrap())
            .expect(".cargo-checksum.json must stay valid JSON after rewrite");
    let expected = sha256_hex(patched);
    assert_eq!(
        post["files"]["src/lib.rs"].as_str(),
        Some(expected.as_str()),
        "patched-file checksum must be rewritten to the on-disk sha256; got {post}"
    );
    assert_ne!(
        post["files"]["src/lib.rs"].as_str(),
        Some(stale_lib.as_str()),
        "stale pre-patch checksum must NOT survive the rewrite; got {post}"
    );
    assert_eq!(
        post["files"]["Cargo.toml"].as_str(),
        Some(untouched_sibling.as_str()),
        "an unpatched sibling's checksum must be preserved verbatim; got {post}"
    );
    assert_eq!(
        post["package"].as_str(),
        Some(package_hash),
        "the `package` tarball hash must be preserved verbatim; got {post}"
    );

    let record = find_sidecar_record(&env, "cargo");
    assert_sidecar_joins_applied_event(&env, record);
    assert_eq!(record["purl"], "pkg:cargo/mycrate@1.0.0");
    let files = record["files"].as_array().expect("files array");
    assert_eq!(
        files.len(),
        1,
        "cargo fixup rewrites exactly one file (.cargo-checksum.json); got {record}"
    );
    assert_eq!(files[0]["path"], ".cargo-checksum.json");
    assert_eq!(
        files[0]["action"], "rewritten",
        "action contract: .cargo-checksum.json is `rewritten`, not `deleted`"
    );
    // The success path emits files only — no advisory rides along.
    assert!(
        record.get("advisory").is_none() || record["advisory"].is_null(),
        "cargo checksum rewrite must not emit an advisory; got {record}"
    );
}

// ─────────────────────────────────────────────────────────────────────
// Human output of the advisories that are not about a PyPI `RECORD`
// ─────────────────────────────────────────────────────────────────────

/// Check the advisory lines of an `apply` without `--json` against the
/// records in `env`'s `sidecars[]`, the envelope of the same apply over an
/// identical fixture: each distinct message is printed once, as label,
/// colon and message, with no package named. The `pypi_record_stale`
/// advisory is not looked at: its line names its packages. Returns how
/// many lines were checked.
fn assert_advisories_printed_as_their_message(env: &serde_json::Value, stderr: &str) -> usize {
    let mut messages: Vec<(&str, &str)> = Vec::new();
    for record in env["sidecars"].as_array().into_iter().flatten() {
        let advisory = &record["advisory"];
        let label = match advisory["severity"].as_str() {
            Some("info") => "Note",
            Some("warning") => "Warning",
            _ => continue,
        };
        if advisory["code"] == "pypi_record_stale" {
            continue;
        }
        let message = advisory["message"].as_str().expect("advisory.message");
        if !messages.iter().any(|(_, seen)| *seen == message) {
            messages.push((label, message));
        }
    }
    for (label, message) in &messages {
        let said: Vec<&str> = stderr
            .lines()
            .filter(|line| line.contains(message))
            .collect();
        assert_eq!(said, [format!("{label}: {message}")], "stderr:\n{stderr}");
    }
    messages.len()
}

/// Without `--json`, the advisory of a gem, of a Go module and of a signed
/// NuGet package is one `Warning: <message>` line: each distinct message
/// once for the run, however many packages it is about, and no package
/// named.
#[test]
fn advisories_of_other_ecosystems_are_printed_once_without_a_package_name() {
    struct Case {
        code: &'static str,
        /// The directory `--global-prefix` names, and the variable that
        /// names it too.
        root: &'static str,
        env: Option<&'static str>,
        /// Each package: its purl, and its patched file under `root`.
        packages: &'static [(&'static str, &'static str)],
        /// The key of that file in the patch record.
        key: &'static str,
        /// Other files of the fixture, under `root`.
        files: &'static [(&'static str, &'static str)],
    }
    let cases = [
        Case {
            code: "gem_bundle_install_reverts",
            root: "gems",
            env: None,
            packages: &[
                ("pkg:gem/rack@3.0.0", "rack-3.0.0/lib/main.rb"),
                ("pkg:gem/rails@7.1.0", "rails-7.1.0/lib/main.rb"),
            ],
            key: "package/lib/main.rb",
            files: &[],
        },
        Case {
            code: "go_mod_verify_fails",
            root: "gomodcache",
            env: Some("GOMODCACHE"),
            packages: &[(
                "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
                "github.com/gin-gonic/gin@v1.9.1/gin.go",
            )],
            key: "package/gin.go",
            files: &[],
        },
        Case {
            code: "nuget_signed_package_tampered",
            root: "nuget-packages",
            env: Some("NUGET_PACKAGES"),
            packages: &[(
                "pkg:nuget/Newtonsoft.Json@13.0.3",
                "newtonsoft.json/13.0.3/payload.txt",
            )],
            key: "package/payload.txt",
            files: &[
                // The crawler takes a version directory with a `lib/` for a
                // package.
                ("newtonsoft.json/13.0.3/lib/.keep", ""),
                (
                    "newtonsoft.json/13.0.3/.nupkg.metadata",
                    r#"{"contentHash":"deadbeef"}"#,
                ),
                (
                    "newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg.sha512",
                    "abc123",
                ),
            ],
        },
    ];
    let (original, patched): (&[u8], &[u8]) = (b"original\n", b"patched\n");

    for case in &cases {
        let stage = |cwd: &Path| {
            let root = cwd.join(case.root);
            let write = |rel: &str, bytes: &[u8]| {
                let path = root.join(rel);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, bytes).unwrap();
            };
            let mut patches = serde_json::Map::new();
            for (purl, file) in case.packages {
                write(file, original);
                patches.insert(
                    purl.to_string(),
                    serde_json::json!({
                        "uuid": format!("20000009-0000-4009-8009-0000000000{:02}", patches.len()),
                        "exportedAt": "2024-01-01T00:00:00Z",
                        "files": { case.key: {
                            "beforeHash": git_sha256(original),
                            "afterHash": git_sha256(patched)
                        } },
                        "vulnerabilities": {},
                        "description": "advisory fixture",
                        "license": "MIT",
                        "tier": "free"
                    }),
                );
            }
            for (rel, text) in case.files {
                write(rel, text.as_bytes());
            }
            let socket_dir = cwd.join(".socket");
            std::fs::create_dir_all(&socket_dir).unwrap();
            std::fs::write(
                socket_dir.join("manifest.json"),
                serde_json::to_vec_pretty(&serde_json::json!({ "patches": patches })).unwrap(),
            )
            .unwrap();
            write_blob(&socket_dir, &git_sha256(patched), patched);
            root
        };

        let json = tempfile::tempdir().expect("tempdir");
        let root = stage(json.path());
        let root_text = root.to_str().unwrap().to_string();
        let child_env: Vec<(&str, &str)> = case
            .env
            .iter()
            .map(|name| (*name, root_text.as_str()))
            .collect();
        let (code, stdout, stderr) = run_with_env(
            json.path(),
            &[
                "apply",
                "--json",
                "--cwd",
                json.path().to_str().unwrap(),
                "--global-prefix",
                &root_text,
            ],
            &child_env,
        );
        assert_eq!(
            code, 0,
            "{}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            case.code
        );
        let env = parse_json_envelope(&stdout);
        let records: Vec<&serde_json::Value> = env["sidecars"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|record| record["advisory"]["code"] == case.code)
            .collect();
        assert_eq!(records.len(), case.packages.len(), "{}: {env}", case.code);

        let human = tempfile::tempdir().expect("tempdir");
        let root = stage(human.path());
        let root_text = root.to_str().unwrap().to_string();
        let child_env: Vec<(&str, &str)> = case
            .env
            .iter()
            .map(|name| (*name, root_text.as_str()))
            .collect();
        let (code, stdout, stderr) = run_with_env(
            human.path(),
            &[
                "apply",
                "--cwd",
                human.path().to_str().unwrap(),
                "--global-prefix",
                &root_text,
            ],
            &child_env,
        );
        assert_eq!(
            code, 0,
            "{}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            case.code
        );
        for (_, file) in case.packages {
            assert_eq!(std::fs::read(root.join(file)).unwrap(), patched);
        }
        assert_eq!(
            assert_advisories_printed_as_their_message(&env, &stderr),
            1,
            "{}: one line for {} package(s).\nstderr:\n{stderr}",
            case.code,
            case.packages.len()
        );
    }
}

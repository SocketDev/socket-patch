#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

use serde_json::Value;

const BENCH: &str = env!("CARGO_BIN_EXE_socket-patch-bench");

// A child forked while a test writes an executable can inherit its open
// writer until exec, making the other test's spawn fail with ETXTBSY.
static SPAWNS: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn worker_captures_only_the_cli() {
    let _guard = SPAWNS.lock().unwrap_or_else(|e| e.into_inner());
    let capture = tempfile::tempdir().unwrap();
    let result = Command::new(BENCH)
        .current_dir(capture.path())
        .arg("__measure")
        .arg(capture.path())
        .args(["/bin/sh", "--", "-c", "echo out; echo err >&2; exit 7"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let (code, usage): (i32, Value) = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(code, 7);
    assert_eq!(fs::read(capture.path().join("stdout")).unwrap(), b"out\n");
    assert_eq!(fs::read(capture.path().join("stderr")).unwrap(), b"err\n");
    let peak = usage["max_rss_kib"].as_u64().unwrap();
    // Leave room for an instrumented worker, but catch a worker that
    // builds the benchmark fixtures before spawning the tiny shell.
    assert!(peak > 0 && peak < 16 * 1024, "{peak} KiB");
}

#[test]
fn run_uses_the_worker_and_propagates_a_failed_cli() {
    let _guard = SPAWNS.lock().unwrap_or_else(|e| e.into_inner());
    // The system temporary directory may be mounted noexec.
    let report = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    // A direct launch would charge the benchmark's fixture to the CLI.
    // Record who launched the CLI through the normal run command.
    let cli = report.path().join("cli");
    fs::write(
        &cli,
        "#!/bin/sh\necho \"$PPID\" > \"$0.parent\"\necho \"$1\" >&2\nexit 2\n",
    )
    .unwrap();
    fs::set_permissions(&cli, fs::Permissions::from_mode(0o700)).unwrap();
    let bench = Command::new(BENCH)
        .args(["run", "--bin"])
        .arg(&cli)
        .args(["-f", "^npm/hosted$"])
        .args(["--warmup", "0", "--runs", "1", "--scale", "0.01", "--out"])
        .arg(report.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let bench_pid = bench.id();
    let result = bench.wait_with_output().unwrap();
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let json = fs::read(report.path().join("results.json")).unwrap();
    let results: Value = serde_json::from_slice(&json).unwrap();
    let bin = &results["scenarios"][0]["binaries"]["bin"];
    let reason = bin["invalid"].as_str().unwrap();
    assert!(reason.contains("exit code Some(2)"), "{reason}");
    assert!(reason.contains("scan"), "{reason}");
    assert_eq!(bin["samples"], serde_json::json!([]));
    let parent = fs::read_to_string(cli.with_extension("parent")).unwrap();
    assert_ne!(parent.trim().parse::<u32>().unwrap(), bench_pid);
}

#[test]
fn compare_restores_the_fixture_after_a_capture_failure_and_reuses_the_running_image() {
    let _guard = SPAWNS.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let root = dir.path().canonicalize().unwrap();
    let bench = root.join("bench");
    fs::copy(BENCH, &bench).unwrap();
    let base = root.join("base");
    let head = root.join("head");
    // Emulate a concurrent rebuild by unlinking the running harness. Fail
    // after the scan changed the project, while reading its captured output.
    fs::write(
        &base,
        r#"#!/bin/sh
set -eu
root="${0%/*}"
rm "$root/bench"
echo changed > package.json
rm "$root/fixtures/npm-hosted/capture/stdout"
"#,
    )
    .unwrap();
    fs::write(
        &head,
        r#"#!/bin/sh
set -eu
root="${0%/*}"
test -z "${LLVM_PROFILE_FILE-}"
cmp package.json "$root/fixtures/npm-hosted/pristine/project/package.json"
echo restored > "$root/checked"
exit 2
"#,
    )
    .unwrap();
    for cli in [&base, &head] {
        fs::set_permissions(cli, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let out = Command::new(bench)
        .env("LLVM_PROFILE_FILE", root.join("bench-%p.profraw"))
        .args(["compare", "--base"])
        .arg(base)
        .arg("--head")
        .arg(head)
        .args([
            "-f",
            "^npm/hosted$",
            "--warmup",
            "0",
            "--runs",
            "1",
            "--scale",
            "0.01",
        ])
        .arg("--work-dir")
        .arg(root.join("fixtures"))
        .arg("--out")
        .arg(&root)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let results: Value =
        serde_json::from_slice(&fs::read(root.join("results.json")).unwrap()).unwrap();
    let reason = results["scenarios"][0]["binaries"]["base"]["invalid"]
        .as_str()
        .unwrap();
    assert!(reason.contains("capture/stdout"), "{reason}");
    assert!(!root.join("bench").exists(), "{out:?}");
    assert_eq!(fs::read(root.join("checked")).unwrap(), b"restored\n");
}

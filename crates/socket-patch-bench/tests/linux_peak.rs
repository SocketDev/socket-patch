#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

use serde_json::Value;

const BENCH: &str = env!("CARGO_BIN_EXE_socket-patch-bench");

#[test]
fn worker_excludes_the_parents_memory_and_captures_only_the_cli() {
    let capture = tempfile::tempdir().unwrap();
    // Keep real pages resident across spawn. Counting the process before
    // exec would charge this whole buffer to the tiny shell command.
    let fixture = vec![1_u8; 32 * 1024 * 1024];
    let result = Command::new(BENCH)
        .env_clear()
        .current_dir(capture.path())
        .arg("__measure")
        .arg(capture.path())
        .args(["/bin/sh", "--", "-c", "echo out; echo err >&2; exit 7"])
        .output()
        .unwrap();
    std::hint::black_box(&fixture);
    assert!(result.status.success(), "{result:?}");
    let (code, usage): (i32, Value) = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(code, 7);
    assert_eq!(fs::read(capture.path().join("stdout")).unwrap(), b"out\n");
    assert_eq!(fs::read(capture.path().join("stderr")).unwrap(), b"err\n");
    let peak = usage["max_rss_kib"].as_u64().unwrap();
    assert!(peak > 0 && peak < fixture.len() as u64 / 1024, "{peak} KiB");
}

#[test]
fn run_uses_the_worker_and_propagates_a_failed_cli() {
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

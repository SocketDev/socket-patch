#![cfg(target_os = "linux")]

use std::fs;
use std::process::Command;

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
fn a_failed_cli_still_invalidates_the_scenario() {
    let report = tempfile::tempdir().unwrap();
    // The benchmark itself rejects the scan subcommand with exit code 2.
    let result = Command::new(BENCH)
        .args(["run", "--bin", BENCH, "-f", "^npm/hosted$"])
        .args(["--warmup", "0", "--runs", "1", "--scale", "0.01", "--out"])
        .arg(report.path())
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let json = fs::read(report.path().join("results.json")).unwrap();
    let results: Value = serde_json::from_slice(&json).unwrap();
    let bin = &results["scenarios"][0]["binaries"]["bin"];
    let reason = bin["invalid"].as_str().unwrap();
    assert!(reason.contains("exit code Some(2)"), "{reason}");
    assert!(reason.contains("scan"), "{reason}");
    assert_eq!(bin["samples"], serde_json::json!([]));
}

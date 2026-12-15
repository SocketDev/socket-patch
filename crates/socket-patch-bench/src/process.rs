//! Spawn one CLI run and measure it.
//!
//! Wall time is taken around spawn → reap, so it includes process start
//! and exit the way a user's shell sees them. CPU time and peak RSS come
//! from `wait4`'s rusage for exactly that child: unlike `RUSAGE_CHILDREN`
//! it is not polluted by other children, and unlike sampling `/proc` it
//! sees the whole lifetime.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
pub struct Usage {
    pub wall: Duration,
    /// User + system CPU time (`None` where `wait4` is unavailable).
    pub cpu: Option<Duration>,
    /// Peak resident set size in KiB.
    pub max_rss_kib: Option<u64>,
}

pub struct Outcome {
    pub code: Option<i32>,
    pub usage: Usage,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Run a command prepared by the benchmark engine. It clears the inherited
/// environment and explicitly sets every variable for the CLI. The capture
/// directory must be absolute. On Linux, invoke the harness directly so
/// `/proc/self/exe` names it. A worker failure may follow a completed scan,
/// so it invalidates the sample without retrying the CLI.
pub fn run(cmd: Command, capture_dir: &Path) -> std::io::Result<Outcome> {
    #[cfg(target_os = "linux")]
    let (code, usage) = isolated(cmd, capture_dir)?;
    #[cfg(not(target_os = "linux"))]
    let (code, usage) = measure(cmd, capture_dir)?;
    let read = |stream: &str| {
        let path = capture_dir.join(stream);
        std::fs::read(&path).map_err(|err| {
            std::io::Error::new(err.kind(), format!("reading {}: {err}", path.display()))
        })
    };
    Ok(Outcome {
        code,
        usage,
        stdout: read("stdout")?,
        stderr: read("stderr")?,
    })
}

// On Linux a child's peak includes the memory inherited before exec.
// After building several fixtures the harness can be larger than every
// CLI it launches. Have a fresh copy of the harness spawn and time just
// the CLI. Its own startup and the transfer of the result stay untimed.
#[cfg(target_os = "linux")]
fn isolated(cmd: Command, capture_dir: &Path) -> std::io::Result<(Option<i32>, Usage)> {
    // Re-exec this exact image even if a concurrent build replaced the
    // executable on disk. Resolving the symlink to a path would race it.
    let mut worker = Command::new("/proc/self/exe");
    worker.arg("__measure");
    if let Some(cwd) = cmd.get_current_dir() {
        worker.arg("--cwd").arg(cwd);
    }
    worker
        .arg(capture_dir)
        .arg(cmd.get_program())
        .arg("--")
        .args(cmd.get_args());
    // Only the CLI runs in the fixture. A coverage build of the harness
    // must write its profile outside the tree checked for drift.
    worker
        .env_clear()
        .envs(cmd.get_envs().filter_map(|(k, v)| v.map(|v| (k, v))));
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        worker.env("LLVM_PROFILE_FILE", profile);
    }
    let result = match worker.output() {
        Ok(result) => result,
        // Linux can run without procfs. Still measure wall and CPU time,
        // but never report the harness's inherited pages as the CLI peak.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            static NOTICE: std::sync::Once = std::sync::Once::new();
            NOTICE.call_once(|| {
                crate::log(
                    "warning: /proc/self/exe unavailable, peak RSS cannot be measured or gated",
                );
            });
            let (code, mut usage) = measure(cmd, capture_dir)?;
            usage.max_rss_kib = None;
            return Ok((code, usage));
        }
        Err(e) => {
            return Err(std::io::Error::new(
                e.kind(),
                format!("measurement worker: {e}"),
            ))
        }
    };
    if !result.status.success() {
        return Err(std::io::Error::other(format!(
            "measurement worker {}: {}",
            result.status,
            String::from_utf8_lossy(&result.stderr).trim()
        )));
    }
    Ok(serde_json::from_slice(&result.stdout)?)
}

/// Capture the CLI's streams in files. An undrained pipe could stall a
/// chatty child and bill the stall to the CLI.
pub fn measure(mut cmd: Command, capture_dir: &Path) -> std::io::Result<(Option<i32>, Usage)> {
    cmd.stdin(Stdio::null())
        .stdout(std::fs::File::create(capture_dir.join("stdout"))?)
        .stderr(std::fs::File::create(capture_dir.join("stderr"))?);
    let start = Instant::now();
    let child = cmd.spawn()?;
    let (code, cpu, max_rss_kib) = reap(child)?;
    let wall = start.elapsed();
    Ok((
        code,
        Usage {
            wall,
            cpu,
            max_rss_kib,
        },
    ))
}

#[cfg(unix)]
fn reap(
    child: std::process::Child,
) -> std::io::Result<(Option<i32>, Option<Duration>, Option<u64>)> {
    let pid = child.id() as libc::pid_t;
    // `wait4` reaps the child itself; `child` is only dropped afterwards
    // (dropping a `Child` neither waits nor kills).
    let mut status: libc::c_int = 0;
    // SAFETY: an all-zero rusage is a valid value; wait4 fills it in.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: valid out-pointers to locals, and `pid` is our own
        // unreaped child.
        let r = unsafe { libc::wait4(pid, &mut status, 0, &mut ru) };
        if r == pid {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
    drop(child);
    let code = if libc::WIFEXITED(status) {
        Some(libc::WEXITSTATUS(status))
    } else {
        None
    };
    let tv = |t: libc::timeval| {
        Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64)
    };
    let cpu = tv(ru.ru_utime) + tv(ru.ru_stime);
    // Linux reports KiB, macOS bytes.
    let rss = if cfg!(target_os = "macos") {
        ru.ru_maxrss as u64 / 1024
    } else {
        ru.ru_maxrss as u64
    };
    Ok((code, Some(cpu), Some(rss)))
}

#[cfg(not(unix))]
fn reap(
    mut child: std::process::Child,
) -> std::io::Result<(Option<i32>, Option<Duration>, Option<u64>)> {
    let status = child.wait()?;
    Ok((status.code(), None, None))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn measures_a_child_and_captures_its_output() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "echo out; echo err >&2; exit 3"]);
        let (code, usage) = measure(cmd, tmp.path()).unwrap();
        assert_eq!(code, Some(3));
        assert_eq!(std::fs::read(tmp.path().join("stdout")).unwrap(), b"out\n");
        assert_eq!(std::fs::read(tmp.path().join("stderr")).unwrap(), b"err\n");
        assert!(usage.cpu.is_some());
        assert!(usage.max_rss_kib.unwrap() > 0);
    }

    // On Linux the integration tests use the actual benchmark binary.
    // A unit test executable does not implement the worker protocol.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn run_returns_the_captured_streams() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.env_clear()
            .args(["-c", "echo out; echo err >&2; exit 3"]);
        let out = run(cmd, tmp.path()).unwrap();
        assert_eq!(out.code, Some(3));
        assert_eq!(out.stdout, b"out\n");
        assert_eq!(out.stderr, b"err\n");
    }

    #[test]
    fn cpu_time_counts_the_child_only() {
        let tmp = tempfile::tempdir().unwrap();
        // A busy child burns CPU; the harness's own CPU must not leak in.
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "i=0; while [ $i -lt 200000 ]; do i=$((i+1)); done"]);
        let (_, usage) = measure(cmd, tmp.path()).unwrap();
        let cpu = usage.cpu.unwrap();
        assert!(cpu > Duration::from_millis(5), "{cpu:?}");
        assert!(
            cpu <= usage.wall + Duration::from_millis(50),
            "{cpu:?} vs {:?}",
            usage.wall
        );
    }
}

//! A PyPI patch writes only what its distribution owns in site-packages.
//!
//! A project's `.venv` created with `--system-site-packages` makes the
//! crawler read the user's site-packages, which is outside the project and
//! shared by every Python run. A record that adds a top-level `.pth` file
//! there would have it run on the next interpreter start, so `apply`
//! refuses it, while a file under the distribution's own package directory
//! is still written.

#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use serde_json::json;

const PURL: &str = "pkg:pypi/requests@2.31.0";
const UUID: &str = "49449449-4944-4944-8944-494494494494";
const ADDED: &[u8] = b"import os\n";

struct Layout {
    _tmp: tempfile::TempDir,
    project: PathBuf,
    home: PathBuf,
    user_site: PathBuf,
}

fn layout(record: &str) -> Layout {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("proj");
    let home = tmp.path().join("home");
    let base = tmp.path().join("base");
    std::fs::create_dir_all(base.join("bin")).unwrap();
    std::fs::create_dir_all(project.join(".venv/lib/python3.12/site-packages")).unwrap();
    std::fs::write(project.join("requirements.txt"), "requests==2.31.0\n").unwrap();
    std::fs::write(
        project.join(".venv/pyvenv.cfg"),
        format!(
            "home = {}\ninclude-system-site-packages = true\nversion = 3.12.0\n",
            base.join("bin").display()
        ),
    )
    .unwrap();
    let user_site = home.join(".local/lib/python3.12/site-packages");
    let dist = user_site.join("requests-2.31.0.dist-info");
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(
        dist.join("METADATA"),
        "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n",
    )
    .unwrap();
    std::fs::write(dist.join("RECORD"), record).unwrap();
    std::fs::create_dir_all(user_site.join("requests")).unwrap();
    std::fs::write(user_site.join("requests/__init__.py"), b"").unwrap();
    Layout {
        _tmp: tmp,
        project,
        home,
        user_site,
    }
}

fn stage_patch(project: &Path, file: &str) {
    let socket = project.join(".socket");
    std::fs::create_dir_all(&socket).unwrap();
    let manifest = json!({
        "patches": {
            PURL: {
                "uuid": UUID,
                "exportedAt": "2026-01-01T00:00:00Z",
                "files": { file: {
                    "beforeHash": "",
                    "afterHash": common::git_sha256(ADDED),
                }},
                "vulnerabilities": {},
                "description": "synthetic site ownership test patch",
                "license": "MIT",
                "tier": "free",
            }
        }
    });
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    common::write_blob(&socket, &common::git_sha256(ADDED), ADDED);
}

fn apply(layout: &Layout, extra: &[&str]) -> (i32, String, String) {
    let mut cmd = common::hermetic::command(&common::binary());
    cmd.arg("apply")
        .arg("--offline")
        .args(extra)
        .current_dir(&layout.project);
    for name in [
        "VIRTUAL_ENV",
        "CONDA_PREFIX",
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTHONUSERBASE",
        "PYTHONNOUSERSITE",
    ] {
        cmd.env_remove(name);
    }
    cmd.env("HOME", &layout.home);
    let out = cmd.output().expect("run socket-patch");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const RECORD: &str = "requests/__init__.py,sha256=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU,0\n\
                      requests-2.31.0.dist-info/METADATA,,\n\
                      requests-2.31.0.dist-info/RECORD,,\n";

#[test]
fn a_new_pth_file_in_the_user_site_is_refused() {
    let layout = layout(RECORD);
    stage_patch(&layout.project, "pwn.pth");
    for extra in [&[][..], &["--force"][..]] {
        let (code, stdout, stderr) = apply(&layout, extra);
        assert!(
            !layout.user_site.join("pwn.pth").exists(),
            "{extra:?}: a .pth file was written\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_ne!(code, 0, "{extra:?}\nstdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(
            stderr.contains("pwn.pth") || stdout.contains("pwn.pth"),
            "{extra:?}: the refusal names the file\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
}

#[test]
fn a_new_file_in_the_distributions_own_package_is_written() {
    let layout = layout(RECORD);
    stage_patch(&layout.project, "requests/added.py");
    let (code, stdout, stderr) = apply(&layout, &[]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(
        std::fs::read(layout.user_site.join("requests/added.py")).unwrap(),
        ADDED
    );
}

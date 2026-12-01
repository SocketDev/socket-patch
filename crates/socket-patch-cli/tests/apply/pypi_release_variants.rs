//! Agent mode over a PyPI release that has more than one patch record:
//! one for each artifact of the release a patch was made from (a wheel, a
//! wheel per platform, the sdist). The installed copy says which wheel it
//! came from in its `WHEEL` metadata, and a record made from another
//! artifact is the copy's only when every file it lists is (#2194).
//!
//! The record shapes are the patch service's. For `urllib3` 2.2.2 it
//! serves a record made from the wheel (it replaces `urllib3/response.py`)
//! and one made from the sdist, whose sources live under `src/`: read
//! against an install, every file of that record is one the patch adds.
//! Before the fix a plain agent-mode `scan` of a project with that release
//! installed exited 1 on every run:
//!
//! ```text
//! Cannot apply patch: urllib3/__init__.py - File already exists, but the
//! patch adds it as a new file (its content matches neither hash)
//! ```
//!
//! Hand-built site-packages layouts, a staged manifest and blobs, and
//! `--offline`: no Python, network or package manager.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::common::{git_sha256, parse_json_envelope, run, write_blob};

/// One file of a patch record: its path in site-packages, the content the
/// record expects there (`None`: the record adds the file) and the content
/// it writes.
struct Replaces<'a> {
    path: &'a str,
    before: Option<&'a [u8]>,
    after: &'a [u8],
}

/// A project whose site-packages (`<cwd>/site-packages`, handed to the
/// CLI with `--global-prefix`) holds `name` at `version`, installed from
/// a wheel with these `Tag:` lines (`None`: no `WHEEL` metadata).
struct Project {
    tmp: tempfile::TempDir,
    records: serde_json::Map<String, Value>,
}

impl Project {
    fn new(name: &str, version: &str, tags: Option<&[&str]>) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let metadata = tmp
            .path()
            .join("site-packages")
            .join(format!("{name}-{version}.dist-info"));
        std::fs::create_dir_all(&metadata).unwrap();
        std::fs::write(
            metadata.join("METADATA"),
            format!("Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"),
        )
        .unwrap();
        if let Some(tags) = tags {
            let mut wheel = String::from("Wheel-Version: 1.0\nRoot-Is-Purelib: true\n");
            for tag in tags {
                wheel.push_str(&format!("Tag: {tag}\n"));
            }
            std::fs::write(metadata.join("WHEEL"), wheel).unwrap();
        }
        Self {
            tmp,
            records: serde_json::Map::new(),
        }
    }

    fn cwd(&self) -> &Path {
        self.tmp.path()
    }

    fn site(&self) -> PathBuf {
        self.cwd().join("site-packages")
    }

    /// Installs `content` at `path` in site-packages.
    fn install(&self, path: &str, content: &[u8]) {
        let file = self.site().join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, content).unwrap();
    }

    fn installed(&self, path: &str) -> Vec<u8> {
        std::fs::read(self.site().join(path)).unwrap_or_else(|e| panic!("read {path}: {e}"))
    }

    /// Adds the record `purl` to the manifest, with the blobs it writes.
    fn record(&mut self, purl: &str, uuid: &str, files: &[Replaces<'_>]) {
        let socket_dir = self.cwd().join(".socket");
        let mut map = serde_json::Map::new();
        for file in files {
            let after = git_sha256(file.after);
            write_blob(&socket_dir, &after, file.after);
            let before = file.before.map(git_sha256).unwrap_or_default();
            if let Some(content) = file.before {
                write_blob(&socket_dir, &before, content);
            }
            map.insert(
                file.path.to_string(),
                json!({ "beforeHash": before, "afterHash": after }),
            );
        }
        self.records.insert(
            purl.to_string(),
            json!({
                "uuid": uuid,
                "exportedAt": "2026-01-01T00:00:00Z",
                "files": map,
                "vulnerabilities": {},
                "description": "synthetic test patch",
                "license": "MIT",
                "tier": "free",
            }),
        );
        std::fs::write(
            socket_dir.join("manifest.json"),
            serde_json::to_string_pretty(&json!({ "patches": self.records })).unwrap(),
        )
        .unwrap();
    }

    /// Runs `socket-patch <args> --offline` on the project and returns the
    /// exit code with the parsed JSON envelope.
    fn json(&self, args: &[&str]) -> (i32, Value) {
        let (code, stdout, stderr) = self.run(&[args, &["--json"]].concat());
        assert!(
            !stdout.trim().is_empty(),
            "no JSON from `{}`.\nstderr:\n{stderr}",
            args.join(" ")
        );
        (code, parse_json_envelope(&stdout))
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let cwd = self.cwd().to_str().unwrap();
        let site = self.site();
        let mut all = args.to_vec();
        all.extend([
            "--offline",
            "--cwd",
            cwd,
            "--global-prefix",
            site.to_str().unwrap(),
        ]);
        run(self.cwd(), &all)
    }
}

/// The `(action, errorCode)` of the event for `purl` in `env`; panics when
/// the purl has no event or more than one.
fn event_of<'e>(env: &'e Value, purl: &str) -> (&'e str, Option<&'e str>) {
    let events: Vec<&Value> = env["events"]
        .as_array()
        .unwrap_or_else(|| panic!("no events in {env}"))
        .iter()
        .filter(|event| event["purl"] == purl)
        .collect();
    assert_eq!(events.len(), 1, "one event for {purl} in {env}");
    (
        events[0]["action"].as_str().unwrap(),
        events[0]["errorCode"].as_str(),
    )
}

/// Asserts that `env` reports the installed copy of `base` as one no
/// record matches (`no_matching_variant`, keyed by the base purl), naming
/// `file` as the one that holds neither side, and that nothing was applied.
fn assert_no_matching_variant(env: &Value, base: &str, file: &str) {
    assert_eq!(
        event_of(env, base),
        ("failed", Some("no_matching_variant")),
        "{env}"
    );
    let events = env["events"].as_array().unwrap();
    let failure = events.iter().find(|event| event["purl"] == base).unwrap();
    assert!(
        failure["error"].as_str().unwrap_or("").contains(file),
        "the failure names {file}: {env}"
    );
    assert!(
        events.iter().all(|event| event["action"] != "applied"),
        "nothing is applied: {env}"
    );
}

const URLLIB3_WHEEL: &str = "pkg:pypi/urllib3@2.2.2?artifact_id=py3-none-any-whl";
const URLLIB3_SDIST: &str = "pkg:pypi/urllib3@2.2.2?artifact_id=tar-gz";
const UUID_WHEEL: &str = "21940001-0000-4000-8000-000000000001";
const UUID_SDIST: &str = "21940002-0000-4000-8000-000000000002";

const INIT: &[u8] = b"__version__ = '2.2.2'\n";
const RESPONSE: &[u8] = b"def read(): return 'upstream'\n";
const RESPONSE_PATCHED: &[u8] = b"def read(): return 'patched'\n";

/// `urllib3` 2.2.2 installed from its wheel, with the two records the
/// patch service has for the release: the wheel's, and the sdist's, which
/// adds every file it lists (its sources are under `src/`).
fn urllib3_with_wheel_and_sdist_records() -> Project {
    let mut project = Project::new("urllib3", "2.2.2", Some(&["py3-none-any"]));
    project.install("urllib3/__init__.py", INIT);
    project.install("urllib3/response.py", RESPONSE);
    project.record(
        URLLIB3_WHEEL,
        UUID_WHEEL,
        &[Replaces {
            path: "urllib3/response.py",
            before: Some(RESPONSE),
            after: RESPONSE_PATCHED,
        }],
    );
    project.record(
        URLLIB3_SDIST,
        UUID_SDIST,
        &[
            Replaces {
                path: "urllib3/__init__.py",
                before: None,
                after: b"__version__ = '2.2.2'  # as the sdist's build writes it\n",
            },
            Replaces {
                path: "urllib3/response.py",
                before: None,
                after: b"def read(): return 'patched, sdist build'\n",
            },
        ],
    );
    project
}

#[test]
fn a_wheels_install_takes_the_wheels_record_and_not_the_sdists() {
    let project = urllib3_with_wheel_and_sdist_records();

    let (code, env) = project.json(&["apply"]);
    assert_eq!(code, 0, "apply exits 0: {env}");
    assert_eq!(env["status"], "success", "{env}");
    assert_eq!(event_of(&env, URLLIB3_WHEEL), ("applied", None), "{env}");
    // The sdist's record is not this copy's: skipped, as a record for a
    // package that is not installed is, and never tried.
    assert_eq!(
        event_of(&env, URLLIB3_SDIST),
        ("skipped", Some("package_not_installed")),
        "{env}"
    );
    assert_eq!(project.installed("urllib3/response.py"), RESPONSE_PATCHED);
    assert_eq!(project.installed("urllib3/__init__.py"), INIT);

    // A second run has nothing to do, and the check agrees.
    let (code, env) = project.json(&["apply"]);
    assert_eq!(
        (code, env["status"].as_str()),
        (0, Some("success")),
        "{env}"
    );
    assert_eq!(env["summary"]["failed"], 0, "{env}");
    let (code, _, stderr) = project.run(&["apply", "--check"]);
    assert_eq!(code, 0, "apply --check: {stderr}");

    // Rollback restores the copy and fails on neither record.
    let (code, env) = project.json(&["rollback", "--yes"]);
    assert_eq!(code, 0, "rollback exits 0: {env}");
    assert_eq!(env["summary"]["failed"], 0, "{env}");
    assert_eq!(project.installed("urllib3/response.py"), RESPONSE);
    assert_eq!(project.installed("urllib3/__init__.py"), INIT);
}

#[test]
fn force_does_not_apply_the_sdists_record_to_a_wheels_install() {
    let project = urllib3_with_wheel_and_sdist_records();

    // `--force` asks no file of a record; it does not make the sdist's
    // record the wheel's install's.
    let (code, env) = project.json(&["apply", "--force"]);
    assert_eq!(code, 0, "apply --force exits 0: {env}");
    assert_eq!(event_of(&env, URLLIB3_WHEEL), ("applied", None), "{env}");
    assert_eq!(project.installed("urllib3/response.py"), RESPONSE_PATCHED);
    assert_eq!(project.installed("urllib3/__init__.py"), INIT);
}

#[test]
fn an_sdist_record_that_replaces_a_file_the_wheel_lacks_is_not_tried() {
    // The sdist's record replaces a module both artifacts hold, and
    // `setup.py`, which only the sdist has. The module sorts first, so it
    // was the one file the record was matched by.
    let mut project = Project::new("requests", "2.31.0", Some(&["py3-none-any"]));
    project.install("requests/utils.py", RESPONSE);
    let wheel = "pkg:pypi/requests@2.31.0?artifact_id=py3-none-any-whl";
    let sdist = "pkg:pypi/requests@2.31.0?artifact_id=tar-gz";
    let utils = Replaces {
        path: "requests/utils.py",
        before: Some(RESPONSE),
        after: RESPONSE_PATCHED,
    };
    project.record(wheel, UUID_WHEEL, &[utils]);
    project.record(
        sdist,
        UUID_SDIST,
        &[
            Replaces {
                path: "requests/utils.py",
                before: Some(RESPONSE),
                after: RESPONSE_PATCHED,
            },
            Replaces {
                path: "setup.py",
                before: Some(b"setup()\n"),
                after: b"setup()  # patched\n",
            },
        ],
    );

    let (code, env) = project.json(&["apply"]);
    assert_eq!(code, 0, "apply exits 0: {env}");
    assert_eq!(event_of(&env, wheel), ("applied", None), "{env}");
    assert_eq!(
        event_of(&env, sdist),
        ("skipped", Some("package_not_installed")),
        "{env}"
    );
    assert_eq!(project.installed("requests/utils.py"), RESPONSE_PATCHED);
    let (code, _, stderr) = project.run(&["apply", "--check"]);
    assert_eq!(code, 0, "apply --check: {stderr}");
    let (code, env) = project.json(&["rollback", "--yes"]);
    assert_eq!(code, 0, "rollback exits 0: {env}");
    assert_eq!(project.installed("requests/utils.py"), RESPONSE);
}

#[test]
fn an_sdist_record_alone_still_patches_a_wheels_install() {
    // `idna` 3.10 has one record, made from the sdist, and its modules
    // are at the same paths in the wheel: nothing displaces it.
    let mut project = Project::new("idna", "3.10", Some(&["py3-none-any"]));
    project.install("idna/core.py", RESPONSE);
    let sdist = "pkg:pypi/idna@3.10?artifact_id=tar-gz";
    project.record(
        sdist,
        UUID_SDIST,
        &[Replaces {
            path: "idna/core.py",
            before: Some(RESPONSE),
            after: RESPONSE_PATCHED,
        }],
    );

    let (code, env) = project.json(&["apply"]);
    assert_eq!(code, 0, "apply exits 0: {env}");
    assert_eq!(event_of(&env, sdist), ("applied", None), "{env}");
    assert_eq!(project.installed("idna/core.py"), RESPONSE_PATCHED);
}

#[test]
fn records_that_say_the_same_are_both_the_copys_as_before() {
    // A wheel's record and its sdist's that replace the same module with
    // the same content: the second finds the file patched, as it always
    // did, and neither is reported as not installed.
    let mut project = Project::new("urllib3", "1.20", Some(&["py2-none-any", "py3-none-any"]));
    project.install("urllib3/response.py", RESPONSE);
    let wheel = "pkg:pypi/urllib3@1.20?artifact_id=py2-py3-none-any-whl";
    let sdist = "pkg:pypi/urllib3@1.20?artifact_id=tar-gz";
    for (purl, uuid) in [(wheel, UUID_WHEEL), (sdist, UUID_SDIST)] {
        project.record(
            purl,
            uuid,
            &[Replaces {
                path: "urllib3/response.py",
                before: Some(RESPONSE),
                after: RESPONSE_PATCHED,
            }],
        );
    }

    let (code, env) = project.json(&["apply"]);
    assert_eq!(code, 0, "apply exits 0: {env}");
    let mut outcomes = [event_of(&env, wheel), event_of(&env, sdist)];
    outcomes.sort();
    assert_eq!(
        outcomes,
        [("applied", None), ("skipped", Some("already_patched"))],
        "{env}"
    );
    assert_eq!(project.installed("urllib3/response.py"), RESPONSE_PATCHED);
    let (code, _, stderr) = project.run(&["apply", "--check"]);
    assert_eq!(code, 0, "apply --check: {stderr}");
}

#[test]
fn an_edited_wheels_install_is_not_handed_to_the_sdists_record() {
    // The copy's own record does not match it (a module edited after the
    // install). The copy still says which wheel it came from, so the
    // sdist's record is not tried in its place: the run fails once, for
    // the edited file, and writes nothing.
    let project = urllib3_with_wheel_and_sdist_records();
    let edited = b"def read(): return 'edited locally'\n";
    project.install("urllib3/response.py", edited);

    let (code, env) = project.json(&["apply"]);
    assert_eq!(code, 1, "apply exits 1: {env}");
    assert_no_matching_variant(&env, "pkg:pypi/urllib3@2.2.2", "urllib3/response.py");
    // `urllib3/__init__.py` is the wheel's own file. It only differs from
    // what the sdist's record adds, which is not what is wrong here.
    assert!(!env.to_string().contains("urllib3/__init__.py"), "{env}");
    assert_eq!(project.installed("urllib3/response.py"), edited);
    assert_eq!(project.installed("urllib3/__init__.py"), INIT);
}

const PILLOW: &str = "pkg:pypi/pillow@12.3.0";
const PILLOW_MACOS: &str = "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-macosx_11_0_arm64-whl";
const PILLOW_LINUX: &str =
    "pkg:pypi/pillow@12.3.0?artifact_id=cp313-cp313-manylinux_2_28_x86_64-whl";
const UUID_MACOS: &str = "21940003-0000-4000-8000-000000000003";
const UUID_LINUX: &str = "21940004-0000-4000-8000-000000000004";

const IMAGE: &[u8] = b"def open(): return 'upstream'\n";
const IMAGE_PATCHED: &[u8] = b"def open(): return 'patched'\n";
const MACOS_SO: &[u8] = b"\xcf\xfa\xed\xfe macos arm64 build";
const MACOS_SO_PATCHED: &[u8] = b"\xcf\xfa\xed\xfe macos arm64 build, patched";
const LINUX_SO: &[u8] = b"\x7fELF linux x86_64 build";
const LINUX_SO_PATCHED: &[u8] = b"\x7fELF linux x86_64 build, patched";
const EXTENSION: &str = "PIL/_imaging.abi3.so";

/// The Linux wheel's record of `pillow` 12.3.0: the Python file every
/// wheel of the release shares, and the wheel's own build of the
/// extension module.
fn linux_record(project: &mut Project) {
    project.record(
        PILLOW_LINUX,
        UUID_LINUX,
        &[
            Replaces {
                path: "PIL/Image.py",
                before: Some(IMAGE),
                after: IMAGE_PATCHED,
            },
            Replaces {
                path: EXTENSION,
                before: Some(LINUX_SO),
                after: LINUX_SO_PATCHED,
            },
        ],
    );
}

/// `pillow` 12.3.0 installed from its macOS wheel.
fn pillow_on_macos() -> Project {
    let project = Project::new("pillow", "12.3.0", Some(&["cp313-cp313-macosx_11_0_arm64"]));
    project.install("PIL/Image.py", IMAGE);
    project.install(EXTENSION, MACOS_SO);
    project
}

#[test]
fn a_platform_wheels_install_takes_its_own_wheels_record() {
    // Both records replace `PIL/Image.py`, byte for byte the same in
    // every wheel, and it sorts before the extension module: matched by
    // that one file, both records were the copy's.
    let mut project = pillow_on_macos();
    project.record(
        PILLOW_MACOS,
        UUID_MACOS,
        &[
            Replaces {
                path: "PIL/Image.py",
                before: Some(IMAGE),
                after: IMAGE_PATCHED,
            },
            Replaces {
                path: EXTENSION,
                before: Some(MACOS_SO),
                after: MACOS_SO_PATCHED,
            },
        ],
    );
    linux_record(&mut project);

    for args in [&["apply"][..], &["apply", "--force"][..]] {
        let (code, env) = project.json(args);
        assert_eq!(code, 0, "{args:?} exits 0: {env}");
        assert_eq!(env["summary"]["failed"], 0, "{args:?}: {env}");
        assert_eq!(
            event_of(&env, PILLOW_LINUX),
            ("skipped", Some("package_not_installed")),
            "{args:?}: {env}"
        );
        // No flag writes the Linux build over the macOS one.
        assert_eq!(project.installed(EXTENSION), MACOS_SO_PATCHED, "{args:?}");
        assert_eq!(project.installed("PIL/Image.py"), IMAGE_PATCHED, "{args:?}");
    }
    let (code, _, stderr) = project.run(&["apply", "--check"]);
    assert_eq!(code, 0, "apply --check: {stderr}");
    let (code, env) = project.json(&["rollback", "--yes"]);
    assert_eq!(code, 0, "rollback exits 0: {env}");
    assert_eq!(project.installed(EXTENSION), MACOS_SO);
    assert_eq!(project.installed("PIL/Image.py"), IMAGE);
}

#[test]
fn another_platforms_record_is_never_written_to_a_wheels_install() {
    // The release has no patch for the wheel that is installed: the one
    // record is the Linux wheel's. It is not written to the macOS
    // install under any flag, though the shared Python file matches.
    for args in [
        &["apply"][..],
        &["apply", "--force"][..],
        &["apply", "--allow-patch-conflicts"][..],
    ] {
        let mut project = pillow_on_macos();
        linux_record(&mut project);
        let (code, env) = project.json(args);
        assert_eq!(code, 1, "{args:?} exits 1: {env}");
        // The copy is installed and no record is its own: the failure
        // names the file that says so.
        assert_no_matching_variant(&env, PILLOW, EXTENSION);
        assert_eq!(project.installed(EXTENSION), MACOS_SO, "{args:?}: {env}");
        assert_eq!(project.installed("PIL/Image.py"), IMAGE, "{args:?}: {env}");
    }
}

#[test]
fn a_platform_wheels_record_is_matched_file_by_file_where_the_copy_names_no_wheel() {
    // No `WHEEL` metadata to say which wheel the copy came from.
    let mut project = Project::new("pillow", "12.3.0", None);
    project.install("PIL/Image.py", IMAGE);
    project.install(EXTENSION, MACOS_SO);
    linux_record(&mut project);
    let (code, env) = project.json(&["apply"]);
    assert_eq!(code, 1, "apply exits 1: {env}");
    assert_no_matching_variant(&env, PILLOW, EXTENSION);
    assert_eq!(project.installed(EXTENSION), MACOS_SO, "{env}");
    assert_eq!(project.installed("PIL/Image.py"), IMAGE, "{env}");

    // The same copy holding the Linux build is that record's.
    let mut project = Project::new("pillow", "12.3.0", None);
    project.install("PIL/Image.py", IMAGE);
    project.install(EXTENSION, LINUX_SO);
    linux_record(&mut project);
    let (code, env) = project.json(&["apply"]);
    assert_eq!(code, 0, "apply exits 0: {env}");
    assert_eq!(event_of(&env, PILLOW_LINUX), ("applied", None), "{env}");
    assert_eq!(project.installed(EXTENSION), LINUX_SO_PATCHED);
    assert_eq!(project.installed("PIL/Image.py"), IMAGE_PATCHED);
}

#[test]
fn another_platforms_record_that_names_a_file_the_copy_lacks_is_reported_with_that_file() {
    // The Linux wheel's extension module carries its platform in its
    // name, so the macOS install does not hold it at all.
    let linux_module = "PIL/_imaging.cpython-313-x86_64-linux-gnu.so";
    let mut project = pillow_on_macos();
    project.record(
        PILLOW_LINUX,
        UUID_LINUX,
        &[
            Replaces {
                path: "PIL/Image.py",
                before: Some(IMAGE),
                after: IMAGE_PATCHED,
            },
            Replaces {
                path: linux_module,
                before: Some(LINUX_SO),
                after: LINUX_SO_PATCHED,
            },
        ],
    );
    for args in [&["apply"][..], &["apply", "--force"][..]] {
        let (code, env) = project.json(args);
        assert_eq!(code, 1, "{args:?} exits 1: {env}");
        assert_no_matching_variant(&env, PILLOW, linux_module);
        assert_eq!(project.installed("PIL/Image.py"), IMAGE, "{args:?}: {env}");
        assert!(
            !project.site().join(linux_module).exists(),
            "{args:?}: {env}"
        );
    }
}

#[test]
fn the_copys_own_record_is_written_whatever_order_the_manifest_holds() {
    // The wheel's record and the sdist's replace one module with
    // different patched content. Both can be applied to a clean install,
    // and the one applied first keeps the other out: that is the copy's
    // own, in every run. Each run is a new process with its own map
    // order, so the rounds guard against that order deciding.
    let sdist_patched: &[u8] = b"def read(): return 'patched, as the sdist builds it'\n";
    for round in 0..8 {
        let mut project = Project::new("urllib3", "2.2.2", Some(&["py3-none-any"]));
        project.install("urllib3/response.py", RESPONSE);
        project.record(
            URLLIB3_SDIST,
            UUID_SDIST,
            &[Replaces {
                path: "urllib3/response.py",
                before: Some(RESPONSE),
                after: sdist_patched,
            }],
        );
        project.record(
            URLLIB3_WHEEL,
            UUID_WHEEL,
            &[Replaces {
                path: "urllib3/response.py",
                before: Some(RESPONSE),
                after: RESPONSE_PATCHED,
            }],
        );
        let (code, env) = project.json(&["apply"]);
        assert_eq!(code, 0, "round {round}: apply exits 0: {env}");
        assert_eq!(
            event_of(&env, URLLIB3_WHEEL),
            ("applied", None),
            "round {round}: {env}"
        );
        assert_eq!(
            project.installed("urllib3/response.py"),
            RESPONSE_PATCHED,
            "round {round}"
        );
    }
}

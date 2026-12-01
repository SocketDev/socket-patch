#![cfg(unix)]
//! The Maven repository filter through the CLI, without a Maven: what a
//! hosted run and its undo do where the filter cannot be had.
//!
//! The filter is an extra. A hosted pin lands with it or without it, and
//! an undo restores the pin whether or not it can take the filter out. The
//! tests here hold the binary to that where the files of the filter are in
//! the way, and they need no Maven: a command of hosted mode reads and
//! writes the checkout and never starts a build.
//!
//! - The directory of the filter files, `.mvn/socket-patch`, takes no
//!   file: a regular file stands under its name, or it is a directory that
//!   cannot be written, or not even listed. The run used to fail on the
//!   write of the filter file and put every other write back
//!   (`lockfile_write_failed`, exit 1). It lands the pin, writes nothing
//!   for the filter and says so.
//! - `.mvn` itself does not take a write, so the filter's two lines
//!   cannot be added to `.mvn/maven.config`. The same failure, and the
//!   same answer.
//! - A filter file cannot be removed, because its directory does not take
//!   the write. `rollback` and `remove` used to be refused whole. They
//!   restore the pin, leave the file and the lines that name its
//!   directory, and say what they left.
//!
//! Root writes into any directory, so the cases that rest on a mode are
//! skipped for root.

#[path = "common/envelope.rs"]
mod envelope;
#[path = "hosted_memory_common/mod.rs"]
mod hosted_memory_common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use envelope::{event_for, warning_codes};
use hosted_memory_common::{hermetic, mount_api, read_tree, Patch, ORG};
use serde_json::{json, Value};

const PURL: &str = "pkg:maven/dev.socket.fixture/victim@1.10.0";
const UUID: &str = "5e0a7c1d-7b4e-4c1a-9f0e-2a3b4c5d6e7f";
const SUFFIXED: &str = "1.10.0-socket.5e0a7c1d";
/// The artifact's own pom, as a build of the checkout leaves it in the
/// Maven local repository: what Maven selects is read from there.
const POM: &str =
    "<project><modelVersion>4.0.0</modelVersion><groupId>dev.socket.fixture</groupId>\
     <artifactId>victim</artifactId><version>1.10.0</version></project>\n";
/// The checkout's pom, which declares the artifact.
const PROJECT_POM: &str = "<project>\n  <modelVersion>4.0.0</modelVersion>\n  \
                           <groupId>com.example</groupId>\n  <artifactId>app</artifactId>\n  \
                           <version>1</version>\n  <dependencies>\n    <dependency>\n      \
                           <groupId>dev.socket.fixture</groupId>\n      \
                           <artifactId>victim</artifactId>\n      <version>1.10.0</version>\n    \
                           </dependency>\n  </dependencies>\n</project>\n";

/// The directory of the filter files, and the one of the patch.
const DIR: &str = ".mvn/socket-patch";
const FILTER: &str =
    ".mvn/socket-patch/prefixes-socket-patch-5e0a7c1d-7b4e-4c1a-9f0e-2a3b4c5d6e7f.txt";
const CONFIG: &str = ".mvn/maven.config";
const CHECKSUMS: &str = ".mvn/checksums/checksums.sha256";

const GET: [&str; 6] = ["get", PURL, "--mode", "hosted", "--yes", "--json"];

/// What one run of `socket-patch` gave. (`stderr` is there for the message
/// of an assertion that fails, which prints the whole run.)
#[derive(Debug)]
struct Ran {
    code: Option<i32>,
    stdout: String,
    #[allow(dead_code)]
    stderr: String,
}

impl Ran {
    fn envelope(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| panic!("no envelope ({e}): {self:?}"))
    }
}

/// One checkout with a `pom.xml`, the Maven local repository a build of it
/// left, and the Socket API of the patch.
struct Machine {
    root: PathBuf,
    api: wiremock::MockServer,
    // The server runs on it.
    _runtime: tokio::runtime::Runtime,
    _tmp: tempfile::TempDir,
}

impl Machine {
    fn start() -> Machine {
        let tmp = tempfile::tempdir().expect("a directory");
        let root = tmp.path().canonicalize().expect("its real path");
        let runtime = tokio::runtime::Runtime::new().expect("a runtime");
        let api = runtime.block_on(wiremock::MockServer::start());
        // The grant of the hosted patch: the maven2 registry override of
        // production, with the version only that registry serves.
        let index = format!("https://patch.socket.dev/patch-registry/maven/token/{UUID}/maven2");
        let url =
            format!("https://patch.socket.dev/patch/maven/token/{UUID}/victim-{SUFFIXED}.jar");
        let reference = json!({
            "status": "granted",
            "url": url,
            "purl": PURL,
            "artifacts": [{ "kind": "tarball", "url": url, "integrity": { "sha256": "a".repeat(64) } }],
            "registryOverride": { "kind": "maven2", "indexUrl": index, "identifiers": {
                "name": "dev.socket.fixture/victim",
                "version": "1.10.0",
                "mavenGroupId": "dev.socket.fixture",
                "mavenArtifactId": "victim",
                "mavenSuffixedVersion": SUFFIXED,
                "mavenPomSha256": "b".repeat(64),
            } },
        });
        let patch = Patch {
            purl: PURL.to_string(),
            uuid: UUID.to_string(),
            reference,
        };
        runtime.block_on(mount_api(&api, &[patch]));
        Machine {
            root,
            api,
            _runtime: runtime,
            _tmp: tmp,
        }
    }

    fn proj(&self) -> PathBuf {
        self.root.join("proj")
    }

    /// Makes the checkout anew: its `pom.xml`, and the artifact's pom in
    /// the Maven local repository.
    fn make(&self) {
        for dir in ["proj", "m2", "home"] {
            let _ = std::fs::remove_dir_all(self.root.join(dir));
        }
        let write = |path: PathBuf, text: &str| {
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("create it");
            std::fs::write(&path, text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        };
        std::fs::create_dir_all(self.proj().join(".git")).expect("a checkout");
        write(self.proj().join("pom.xml"), PROJECT_POM);
        write(
            self.root
                .join("m2/dev/socket/fixture/victim/1.10.0/victim-1.10.0.pom"),
            POM,
        );
    }

    /// Runs `socket-patch <args>` in the checkout. Nothing of the machine
    /// reaches the child: no tool on `PATH`, an empty home, and the Maven
    /// local repository of this directory.
    fn step(&self, args: &[&str]) -> Ran {
        let mut cmd = hermetic::binary_command();
        cmd.env_clear()
            .envs(hermetic::FORCED_OPT_OUTS.iter().copied());
        for keep in ["TMPDIR", "TEMP", "TMP", "LLVM_PROFILE_FILE"] {
            cmd.envs(std::env::var_os(keep).map(|value| (keep, value)));
        }
        let home = self.root.join("home");
        std::fs::create_dir_all(&home).expect("a home");
        cmd.current_dir(self.proj())
            .env("PATH", "")
            .env("HOME", &home)
            .env("MAVEN_REPO_LOCAL", self.root.join("m2"))
            .env("GRADLE_USER_HOME", home.join("gradle"))
            .env("COURSIER_CACHE", home.join("coursier"))
            .args(args)
            .args(["--org", ORG, "--api-token", "fake-token"])
            .args(["--api-url", &self.api.uri()]);
        let out = cmd.output().expect("spawn socket-patch");
        Ran {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// The files of the checkout, as text.
    fn files(&self) -> BTreeMap<String, String> {
        let files = read_tree(&self.proj()).into_iter();
        files
            .filter(|(path, _)| !path.starts_with(".git/") && !path.starts_with(".socket/"))
            .map(|(path, bytes)| (path, String::from_utf8_lossy(&bytes).into_owned()))
            .collect()
    }
}

fn root_user() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .unwrap_or_else(|e| panic!("chmod {mode:o} {}: {e}", path.display()));
}

/// Control: with nothing in the way the pin lands with its filter file
/// and the two lines, and the undo leaves the checkout as it was.
#[test]
fn a_hosted_run_writes_the_filter_with_the_pin_and_the_undo_takes_it_out() {
    let machine = Machine::start();
    machine.make();
    let before = machine.files();
    let get = machine.step(&GET);
    let envelope = get.envelope();
    assert_eq!(get.code, Some(0), "{get:?}");
    assert_eq!(event_for(&envelope, PURL)["action"], "applied", "{get:?}");
    assert_eq!(
        envelope["redirect"]["rewrittenFiles"],
        json!([CHECKSUMS, CONFIG, FILTER, "pom.xml"]),
        "{get:?}"
    );
    assert_eq!(
        warning_codes(&envelope),
        ["redirect_maven_repository_filter_enabled"],
        "{get:?}"
    );
    let undo = machine.step(&["rollback", "--yes", "--json"]);
    assert_eq!(undo.code, Some(0), "{undo:?}");
    assert_eq!(machine.files(), before, "{undo:?}");
    // Nor is the directory the run made left behind, empty: to Maven an
    // empty `.mvn` marks the root directory of a project.
    assert!(!machine.proj().join(".mvn").exists(), "{undo:?}");
}

/// `.mvn` itself does not take a write, in a checkout that holds the
/// Trusted Checksums settings and not the filter's two lines (an earlier
/// scan's, say): the lines cannot be added. The pin lands all the same,
/// without the filter, and the run says so. It used to plan the lines,
/// fail on the write and put everything back.
#[test]
fn a_hosted_run_lands_the_pin_where_dot_mvn_takes_no_write() {
    if root_user() {
        return;
    }
    let machine = Machine::start();
    machine.make();
    assert_eq!(machine.step(&GET).code, Some(0));
    // The checkout as that scan would have left it without the filter,
    // its pin since taken out of the pom: the settings and the checksums
    // of the artifact are in place, the filter's directory is there.
    let proj = machine.proj();
    let wired = machine.files();
    let without_the_filter: String = wired[CONFIG]
        .lines()
        .filter(|line| !line.contains("remoteRepositoryFilter"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert_ne!(without_the_filter, wired[CONFIG]);
    std::fs::write(proj.join(CONFIG), &without_the_filter).expect("the config");
    std::fs::remove_file(proj.join(FILTER)).expect("the filter file");
    std::fs::write(proj.join("pom.xml"), PROJECT_POM).expect("the pom");

    let dot_mvn = proj.join(".mvn");
    set_mode(&dot_mvn, 0o555);
    let get = machine.step(&GET);
    set_mode(&dot_mvn, 0o755);
    let envelope = get.envelope();
    assert_eq!(get.code, Some(0), "{get:?}");
    assert_eq!(envelope["status"], "success", "{get:?}");
    assert_eq!(event_for(&envelope, PURL)["action"], "applied", "{get:?}");
    assert_eq!(
        envelope["redirect"]["rewrittenFiles"],
        json!(["pom.xml"]),
        "{get:?}"
    );
    assert_eq!(
        warning_codes(&envelope),
        ["redirect_maven_repository_filter_skipped"],
        "{get:?}"
    );
    let detail = envelope["warnings"][0]["detail"]
        .as_str()
        .expect("its text");
    assert!(
        detail.starts_with(".mvn/maven.config cannot be written"),
        "{detail}"
    );
    let pinned = machine.files();
    assert_eq!(pinned["pom.xml"], wired["pom.xml"], "the pin landed");
    assert_eq!(pinned[CONFIG], without_the_filter);
    assert_eq!(pinned[CHECKSUMS], wired[CHECKSUMS]);
    assert!(!pinned.contains_key(FILTER));
}

/// `.mvn/socket-patch` takes no file. The pin lands all the same, with
/// the Trusted Checksums it has always had; no filter file and no line of
/// the filter is written; one warning says so; and the undo restores the
/// checkout, the thing in the way included.
#[test]
fn a_hosted_run_lands_the_pin_where_the_filter_directory_takes_no_file() {
    let machine = Machine::start();
    // What stands at `.mvn/socket-patch`: a regular file, or a directory
    // of this mode.
    let states: &[(&str, Option<u32>)] = if root_user() {
        &[("a regular file", None)]
    } else {
        &[
            ("a regular file", None),
            ("a directory that cannot be written", Some(0o555)),
            ("a directory that cannot be listed", Some(0o000)),
        ]
    };
    for (state, mode) in states {
        machine.make();
        let dir = machine.proj().join(DIR);
        std::fs::create_dir_all(dir.parent().expect("`.mvn`")).expect("create it");
        match mode {
            None => std::fs::write(&dir, "not a directory\n").expect("the file"),
            Some(_) => std::fs::create_dir(&dir).expect("the directory"),
        }
        let before = machine.files();
        let in_the_way = |mode: u32| {
            if dir.is_dir() {
                set_mode(&dir, mode);
            }
        };

        in_the_way(mode.unwrap_or(0o755));
        let get = machine.step(&GET);
        in_the_way(0o755);
        let envelope = get.envelope();
        assert_eq!(get.code, Some(0), "{state}: {get:?}");
        assert_eq!(envelope["status"], "success", "{state}: {get:?}");
        assert_eq!(
            event_for(&envelope, PURL)["action"],
            "applied",
            "{state}: {get:?}"
        );
        assert_eq!(
            envelope["redirect"]["rewrittenFiles"],
            json!([CHECKSUMS, CONFIG, "pom.xml"]),
            "{state}: {get:?}"
        );
        assert_eq!(
            warning_codes(&envelope),
            ["redirect_maven_repository_filter_skipped"],
            "{state}: {get:?}"
        );
        let detail = envelope["warnings"][0]["detail"]
            .as_str()
            .expect("its text");
        assert!(
            detail.starts_with(".mvn/socket-patch cannot take a file")
                && detail.contains("The pins landed all the same"),
            "{state}: {detail}"
        );
        let pinned = machine.files();
        assert!(
            pinned["pom.xml"].contains(&format!("<version>{SUFFIXED}</version>")),
            "{state}: {}",
            pinned["pom.xml"]
        );
        assert!(!pinned[CONFIG].contains(DIR), "{state}: {}", pinned[CONFIG]);
        assert!(pinned.contains_key(CHECKSUMS), "{state}");
        assert!(!pinned.contains_key(FILTER), "{state}");
        if mode.is_none() {
            assert_eq!(pinned[DIR], "not a directory\n", "{state}");
        }

        // The pin is one `list` shows and an undo takes out.
        in_the_way(mode.unwrap_or(0o755));
        let undo = machine.step(&["rollback", "--yes", "--json"]);
        in_the_way(0o755);
        assert_eq!(undo.code, Some(0), "{state}: {undo:?}");
        assert_eq!(
            undo.envelope()["summary"]["rolledBack"],
            1,
            "{state}: {undo:?}"
        );
        assert_eq!(machine.files(), before, "{state}: {undo:?}");
    }
}

/// A filter file that is there and is not UTF-8 text lists nothing, and
/// with the filter on Maven 3.9.2 and later refuse the pinned version over
/// it. The pin is in place, so no later run would land it again and write
/// the file with it: the run that finds the pin mends the file, as it
/// mends any file that does not list its pin's path, and writes nothing
/// else.
#[test]
fn a_hosted_run_mends_a_filter_file_that_is_not_text_for_a_pin_in_place() {
    let machine = Machine::start();
    let runs: [&[&str]; 2] = [&["scan", "--mode", "hosted", "--yes", "--json"], &GET];
    for run in runs {
        machine.make();
        assert_eq!(machine.step(&GET).code, Some(0));
        let wired = machine.files();
        let filter = machine.proj().join(FILTER);
        std::fs::write(&filter, [0xff, 0xfe, b'\n', 0x80, 0x81]).expect("the bytes");

        let ran = machine.step(run);
        let envelope = ran.envelope();
        assert_eq!(ran.code, Some(0), "{run:?}: {ran:?}");
        assert_eq!(envelope["status"], "success", "{run:?}: {ran:?}");
        assert_eq!(
            envelope["redirect"]["rewrittenFiles"],
            json!([FILTER]),
            "{run:?}: {ran:?}"
        );
        assert_eq!(warning_codes(&envelope), [""; 0], "{run:?}: {ran:?}");
        assert_eq!(
            machine.files(),
            wired,
            "{run:?}: the file is as the pin wrote it"
        );
    }
}

/// A filter file whose directory does not take the write cannot be
/// removed. `rollback` and `remove` restore the pin all the same: the pom
/// and the Trusted Checksums go back, the filter file and the two lines
/// that name its directory stay, and one warning says what was left.
#[test]
fn an_undo_restores_the_pin_where_it_cannot_remove_the_filter_file() {
    if root_user() {
        return;
    }
    let machine = Machine::start();
    let undos: [&[&str]; 2] = [
        &["rollback", "--yes", "--json"],
        &["remove", PURL, "--yes", "--json"],
    ];
    for undo in undos {
        machine.make();
        let get = machine.step(&GET);
        assert_eq!(get.code, Some(0), "{get:?}");
        let pinned = machine.files();
        let dir = machine.proj().join(DIR);

        set_mode(&dir, 0o555);
        let ran = machine.step(undo);
        set_mode(&dir, 0o755);
        let envelope = ran.envelope();
        assert_eq!(ran.code, Some(0), "{undo:?}: {ran:?}");
        assert_eq!(envelope["status"], "success", "{undo:?}: {ran:?}");
        // (The Trusted Checksums settings stay beside the lines, and the
        // restore says that of them as well.)
        let left_behind: Vec<&Value> = envelope["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|warning| warning["code"] == "maven_repository_filter_left")
            .collect();
        assert_eq!(left_behind.len(), 1, "{undo:?}: {ran:?}");
        let detail = left_behind[0]["detail"].as_str().expect("its text");
        assert!(
            detail.starts_with(&format!("{FILTER} could not be removed")),
            "{undo:?}: {detail}"
        );
        let left = machine.files();
        assert_eq!(left["pom.xml"], PROJECT_POM, "{undo:?}: {ran:?}");
        assert!(!left.contains_key(CHECKSUMS), "{undo:?}: {ran:?}");
        assert_eq!(left[FILTER], pinned[FILTER], "{undo:?}: the file stays");
        assert_eq!(
            left[CONFIG], pinned[CONFIG],
            "{undo:?}: the lines that name its directory stay"
        );
    }
}

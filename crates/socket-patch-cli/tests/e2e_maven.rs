//! End-to-end tests for the Maven/Java package patching lifecycle.
//!
//! These tests exercise crawling against a temporary directory with a fake
//! Maven local repository layout.  They do **not** require network access or a
//! real Maven/Java installation: the scan's patch lookup is pinned to an
//! in-test [`wiremock`] public-proxy stand-in via `--proxy-url`. That pinning
//! is load-bearing, not cosmetic — an unreachable API is a hard scan failure (exit 1, `status: "error"`), so an
//! unpinned scan would phone home to the live proxy on every test run and go
//! red whenever the network (or an ambient `SOCKET_*` variable) misbehaved.
//!
//! # Running
//! ```sh
//! cargo test -p socket-patch-cli --test e2e_maven
//! ```

#[path = "common/mod.rs"]
mod common;
use common::hermetic;

use std::path::Path;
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
/// pins, and no ambient variable can redirect or disable the API). The
/// scans are unscoped, so an activated venv is scrubbed and the JVM env is
/// isolated (`jvm_env::isolate_cli`). The home pins below must stay after
/// that call (the last write for a name wins): they replace its shared
/// stand-in home with siblings of this fixture's repo, so no Coursier, Ivy
/// or Gradle cache exists below them.
async fn run(args: &[&str], cwd: &Path, m2_repo: &Path, proxy_url: &str) -> Output {
    let mut args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    args.extend(["--proxy-url".to_string(), proxy_url.to_string()]);
    let cwd = cwd.to_path_buf();
    let m2_repo = m2_repo.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut cmd = hermetic::binary_command();
        hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv]);
        common::jvm_env::isolate_cli(&mut cmd);
        cmd.args(&arg_refs)
            .current_dir(&cwd)
            // Point the crawler at the fake local repo.
            .env("MAVEN_REPO_LOCAL", &m2_repo)
            // And keep it off the machine's Coursier / Ivy caches, which a
            // Maven marker also makes it crawl (their homes are derived
            // from these; none exists below the fixture).
            .env("HOME", m2_repo.with_file_name("no-home"))
            .env("USERPROFILE", m2_repo.with_file_name("no-home"))
            .env("XDG_CACHE_HOME", m2_repo.with_file_name("no-xdg-cache"))
            .env("LOCALAPPDATA", m2_repo.with_file_name("no-localappdata"))
            .env("GRADLE_USER_HOME", m2_repo.with_file_name("no-gradle"))
            .env_remove("M2_HOME")
            .output()
            .expect("Failed to run socket-patch binary")
    })
    .await
    .expect("socket-patch subprocess task panicked")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Verify that `socket-patch scan` discovers artifacts in a fake Maven local repo.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_discovers_maven_artifacts() {
    let server = start_proxy().await;
    let proxy_url = server.uri();
    let dir = tempfile::tempdir().unwrap();

    // Set up a fake Maven local repository
    let m2_repo = dir.path().join("m2-repo");

    // Create commons-lang3 3.12.0
    let lang_dir = m2_repo
        .join("org")
        .join("apache")
        .join("commons")
        .join("commons-lang3")
        .join("3.12.0");
    std::fs::create_dir_all(&lang_dir).unwrap();
    std::fs::write(
        lang_dir.join("commons-lang3-3.12.0.pom"),
        r#"<project>
  <groupId>org.apache.commons</groupId>
  <artifactId>commons-lang3</artifactId>
  <version>3.12.0</version>
</project>"#,
    )
    .unwrap();

    // Create guava 32.1.2-jre
    let guava_dir = m2_repo
        .join("com")
        .join("google")
        .join("guava")
        .join("guava")
        .join("32.1.2-jre");
    std::fs::create_dir_all(&guava_dir).unwrap();
    std::fs::write(
        guava_dir.join("guava-32.1.2-jre.pom"),
        r#"<project>
  <groupId>com.google.guava</groupId>
  <artifactId>guava</artifactId>
  <version>32.1.2-jre</version>
</project>"#,
    )
    .unwrap();

    // A pom.xml in the project directory activates local mode; it declares
    // both artifacts, since a project-mode crawl keeps only what the
    // project's poms reach (#265).
    let project_dir = dir.path().join("project");
    std::fs::create_dir_all(&project_dir).unwrap();
    std::fs::write(
        project_dir.join("pom.xml"),
        r#"<project><modelVersion>4.0.0</modelVersion><dependencies>
  <dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.12.0</version></dependency>
  <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>32.1.2-jre</version></dependency>
</dependencies></project>"#,
    )
    .unwrap();

    // --- Human-readable run: proves the count AND the ecosystem ----------
    // The crawl summary line ("Found N packages (N maven)") is the
    // strongest discovery oracle: it pins both how many artifacts were
    // found and that they were attributed to the Maven ecosystem. We
    // created exactly two artifacts (commons-lang3, guava), so the
    // expected line is derived independently from the fixture, not copied
    // from the implementation's output.
    let output = run(
        &["scan", "--cwd", project_dir.to_str().unwrap()],
        &project_dir,
        &m2_repo,
        &proxy_url,
    )
    .await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let combined = format!("{stdout}{stderr}");

    assert!(
        output.status.success(),
        "scan should exit 0; got {:?}\n{combined}",
        output.status.code()
    );
    // Must NOT have hit the empty-crawl path — that line *also* contains
    // the word "packages".
    assert!(
        !combined.contains("No packages found") && !combined.contains("No packages found"),
        "scan reported zero packages — Maven discovery did not run:\n{combined}"
    );
    assert!(
        combined.contains("Found 2 packages"),
        "expected exactly 2 discovered packages, got:\n{combined}"
    );
    // Anchor the full parenthesized breakdown: `(2 maven)` forces Maven to
    // be the *sole* ecosystem with exactly 2 artifacts. A loose `2 maven`
    // substring would also match `12 maven` or `(2 maven, 1 npm)`.
    assert!(
        combined.contains("(2 maven)"),
        "expected all 2 artifacts attributed solely to the Maven ecosystem, got:\n{combined}"
    );

    // --- JSON run: locks the stable `scannedPackages` contract field -----
    let json_out = run(
        &["scan", "--json", "--cwd", project_dir.to_str().unwrap()],
        &project_dir,
        &m2_repo,
        &proxy_url,
    )
    .await;
    let json = String::from_utf8_lossy(&json_out.stdout);
    assert!(
        json_out.status.success(),
        "scan --json should exit 0:\n{json}"
    );
    // Anchor on the trailing comma so this matches *exactly* 2, not any
    // number that merely starts with "2" (20, 25, 200, ...). Without the
    // comma, `contains("scannedPackages\": 2")` is satisfied by an
    // over-counting crawler reporting e.g. 25, masking a discovery bug.
    assert!(
        json.contains("\"scannedPackages\": 2,"),
        "expected scannedPackages == exactly 2 in JSON output, got:\n{json}"
    );
    assert!(
        json.contains("\"status\": \"success\""),
        "expected status == success in JSON output, got:\n{json}"
    );

    assert_proxy_served_scans(&server, 2).await;
}

/// #2796: a reactor's modules are read under a `--cwd` that starts with
/// `..` (`scan --cwd ..` from a subdirectory, `--cwd ../project` from a
/// sibling directory) as under any other spelling. Every module used to
/// read as outside the project there, so the scan found no packages and
/// exited 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_reads_a_reactor_under_a_cwd_that_starts_with_dotdot() {
    let server = start_proxy().await;
    let proxy_url = server.uri();
    let dir = tempfile::tempdir().unwrap();

    let m2_repo = dir.path().join("m2-repo");
    let lang_dir = m2_repo.join("org/apache/commons/commons-lang3/3.12.0");
    std::fs::create_dir_all(&lang_dir).unwrap();
    std::fs::write(
        lang_dir.join("commons-lang3-3.12.0.pom"),
        "<project><groupId>org.apache.commons</groupId>\
         <artifactId>commons-lang3</artifactId><version>3.12.0</version></project>",
    )
    .unwrap();

    // A root pom of packaging `pom` whose one module declares the
    // dependency: nothing is found unless the module is read.
    let project_dir = dir.path().join("project");
    let (scripts, sibling) = (project_dir.join("scripts"), dir.path().join("sibling"));
    for made in [&project_dir.join("svc"), &scripts, &sibling] {
        std::fs::create_dir_all(made).unwrap();
    }
    std::fs::write(
        project_dir.join("pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId>\
         <artifactId>parent</artifactId><version>1</version><packaging>pom</packaging>\
         <modules><module>svc</module></modules></project>",
    )
    .unwrap();
    std::fs::write(
        project_dir.join("svc/pom.xml"),
        "<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.example</groupId>\
         <artifactId>parent</artifactId><version>1</version></parent>\
         <artifactId>svc</artifactId><dependencies><dependency>\
         <groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId>\
         <version>3.12.0</version></dependency></dependencies></project>",
    )
    .unwrap();

    let absolute = project_dir.to_str().unwrap();
    let spellings: [(&Path, &str); 3] = [
        (&project_dir, absolute),
        (&scripts, ".."),
        (&sibling, "../project"),
    ];
    for (from, cwd) in spellings {
        let output = run(
            &["scan", "--json", "--cwd", cwd],
            from,
            &m2_repo,
            &proxy_url,
        )
        .await;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "scan --cwd {cwd} should exit 0:\n{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("scan --json must emit JSON ({e}):\n{stdout}"));
        assert_eq!(
            json["scannedPackages"], 1,
            "scan --cwd {cwd} must find the module's dependency:\n{json:#}"
        );
    }
    assert_proxy_served_scans(&server, 3).await;
}

/// Verify that `socket-patch scan` discovers Gradle project artifacts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_discovers_gradle_project_artifacts() {
    let server = start_proxy().await;
    let proxy_url = server.uri();
    let dir = tempfile::tempdir().unwrap();

    // Set up a fake Maven local repository
    let m2_repo = dir.path().join("m2-repo");

    // Create a single artifact
    let jackson_dir = m2_repo
        .join("com")
        .join("fasterxml")
        .join("jackson")
        .join("core")
        .join("jackson-core")
        .join("2.15.0");
    std::fs::create_dir_all(&jackson_dir).unwrap();
    std::fs::write(
        jackson_dir.join("jackson-core-2.15.0.pom"),
        r#"<project>
  <groupId>com.fasterxml.jackson.core</groupId>
  <artifactId>jackson-core</artifactId>
  <version>2.15.0</version>
</project>"#,
    )
    .unwrap();

    // Create a build.gradle in the project directory (Gradle project). It
    // declares mavenLocal(): a Gradle-only build without it never
    // reads the Maven local repository, so scan leaves m2 out for it (#551).
    let project_dir = dir.path().join("project");
    std::fs::create_dir_all(&project_dir).unwrap();
    std::fs::write(
        project_dir.join("build.gradle"),
        "plugins { id 'java' }\nrepositories { mavenLocal() }\n",
    )
    .unwrap();

    // --- JSON run: the `scannedPackages` count is the contract field -----
    // A single artifact lives in the repo. We assert the *value* (1), not
    // merely the presence of the key — the field is always emitted, even
    // when nothing was discovered.
    let output = run(
        &["scan", "--json", "--cwd", project_dir.to_str().unwrap()],
        &project_dir,
        &m2_repo,
        &proxy_url,
    )
    .await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "scan --json should exit 0; got {:?}\n{stdout}{stderr}",
        output.status.code()
    );
    // Anchor on the trailing comma: a bare `contains("scannedPackages\": 1")`
    // is also satisfied by 10..=19, 100, etc., so an over-counting crawler
    // would pass while claiming to find "1". The comma pins it to exactly 1.
    assert!(
        stdout.contains("\"scannedPackages\": 1,"),
        "expected exactly 1 artifact discovered via the build.gradle marker, got:\n{stdout}"
    );
    assert!(
        !stdout.contains("\"scannedPackages\": 0,"),
        "scannedPackages was 0 — the Gradle project marker did not activate Maven discovery:\n{stdout}"
    );
    assert!(
        stdout.contains("\"status\": \"success\""),
        "expected status == success, got:\n{stdout}"
    );

    // --- Human run: confirm the artifact is attributed to Maven ----------
    // build.gradle (not pom.xml) is what must trigger local-mode Maven
    // discovery here; the eco summary proves the single package is Maven.
    let human = run(
        &["scan", "--cwd", project_dir.to_str().unwrap()],
        &project_dir,
        &m2_repo,
        &proxy_url,
    )
    .await;
    let h_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&human.stdout),
        String::from_utf8_lossy(&human.stderr)
    );
    assert!(
        h_combined.contains("Found 1 package (1 maven)"),
        "expected the Gradle project to discover exactly 1 Maven artifact, got:\n{h_combined}"
    );

    assert_proxy_served_scans(&server, 2).await;
}

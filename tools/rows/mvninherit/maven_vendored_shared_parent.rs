
// SCRATCH (never committed; tools/rows/mvninherit/maven_vendored_shared_parent.rs): two
// directories side by side, `parent/` (a pom-packaged parent, no module list) and `svc/` (a jar
// project whose `<parent>` names `../parent/pom.xml`), through vendored Maven started in one of
// them. For the end of crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs:
//   cargo test -p socket-patch-cli --test e2e_vendor_maven_build -- --ignored --nocapture --exact maven_vendor_scratch_shared_parent_beside
// SIB_TARGET="parent svc" picks where `vendor` runs; SIB_DECL=deps|managed picks whether the
// parent declares the dependency (`<dependencies>`) or manages it for a version-less
// declaration in svc/.
#[test]
#[ignore = "scratch"]
fn maven_vendor_scratch_shared_parent_beside() {
    const SUITE: &str = "e2e_vendor_maven_build::scratch_shared_parent";
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let targets = std::env::var("SIB_TARGET").unwrap_or_else(|_| "parent svc".into());
    let decl = std::env::var("SIB_DECL").unwrap_or_else(|_| "deps".into());
    for target in targets.split_whitespace() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().canonicalize().unwrap();
        let m2 = root.join("m2");
        let proj = root.join("proj");
        let settings = root.join("settings.xml");
        write_settings(&settings, &[]);
        let Some((jar, _upstream_pom)) = warm_fixture(SUITE, &mvn, &root.join("warm"), &m2, &settings) else {
            return;
        };
        let dep = |version: &str| format!("      <dependency>\n        <groupId>{GROUP}</groupId>\n        <artifactId>{ARTIFACT}</artifactId>\n{version}      </dependency>\n");
        let literal = format!("        <version>{VERSION}</version>\n");
        let (parent_body, svc_body) = match decl.as_str() {
            "deps" => (format!("  <dependencies>\n{}  </dependencies>\n", dep(&literal)), String::new()),
            "managed" => (
                format!("  <dependencyManagement>\n    <dependencies>\n{}    </dependencies>\n  </dependencyManagement>\n", dep(&literal)),
                format!("  <dependencies>\n{}  </dependencies>\n", dep("")),
            ),
            // The parent is also a reactor root: it lists a module `app` that resolves the
            // managed version, and svc/ beside it inherits the same management.
            "module" => {
                std::fs::create_dir_all(proj.join("parent/app")).unwrap();
                std::fs::write(
                    proj.join("parent/app/pom.xml"),
                    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  <parent>\n    <groupId>com.example</groupId>\n    <artifactId>parent</artifactId>\n    <version>1.0.0</version>\n  </parent>\n  <artifactId>app</artifactId>\n  <packaging>jar</packaging>\n  <dependencies>\n{}  </dependencies>\n</project>\n", dep("")),
                )
                .unwrap();
                (
                    format!("  <modules>\n    <module>app</module>\n  </modules>\n  <dependencyManagement>\n    <dependencies>\n{}    </dependencies>\n  </dependencyManagement>\n", dep(&literal)),
                    format!("  <dependencies>\n{}  </dependencies>\n", dep("")),
                )
            }
            other => panic!("unknown SIB_DECL {other}"),
        };
        std::fs::create_dir_all(proj.join("parent")).unwrap();
        std::fs::create_dir_all(proj.join("svc")).unwrap();
        std::fs::write(
            proj.join("parent/pom.xml"),
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>com.example</groupId>\n  <artifactId>parent</artifactId>\n  <version>1.0.0</version>\n  <packaging>pom</packaging>\n{parent_body}</project>\n"),
        )
        .unwrap();
        std::fs::write(
            proj.join("svc/pom.xml"),
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  <parent>\n    <groupId>com.example</groupId>\n    <artifactId>parent</artifactId>\n    <version>1.0.0</version>\n    <relativePath>../parent/pom.xml</relativePath>\n  </parent>\n  <artifactId>svc</artifactId>\n  <packaging>jar</packaging>\n{svc_body}</project>\n"),
        )
        .unwrap();
        let out = std::process::Command::new("git").args(["init", "-q"]).current_dir(&proj).output().unwrap();
        assert!(out.status.success());
        eprintln!("=== vendor in {target}/   (decl: {decl})");
        let svc_dep = proj.join("svc/target/dep");
        let build = |label: &str| -> Option<i32> {
            let _ = std::fs::remove_dir_all(proj.join("svc/target"));
            let goal = format!("{DEPENDENCY_PLUGIN}:copy-dependencies");
            let out = mvn.run(&proj.join("svc"), &m2, &settings, &[goal.as_str(), "-DoutputDirectory=target/dep"]);
            let text = dump(&out);
            let mut names: Vec<String> = std::fs::read_dir(&svc_dep).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
            names.sort();
            let err = text.lines().filter(|l| l.contains("[ERROR]")).take(3).map(|l| l.chars().take(330).collect::<String>()).collect::<Vec<_>>().join(" / ");
            eprintln!("    {label}: exit {:?} copies {:?} {}", out.status.code(), names, err.replace(root.to_str().unwrap(), "<tmp>"));
            let _ = std::fs::remove_dir_all(proj.join("svc/target"));
            out.status.code()
        };
        build("BEFORE cd svc && mvn");
        let (orig, patched) = patched_member(&jar, UUID);
        let at = proj.join(target);
        stage_manifest(&at, &orig, &patched);
        let staged = snapshot(&proj);
        let cwd = at.to_str().unwrap();
        let show = |what: &str, code: Option<i32>, env: &serde_json::Value| {
            eprintln!("    {what}: exit {code:?} summary {} warnings {}", env["summary"], env["warnings"]);
            for e in env["events"].as_array().into_iter().flatten() {
                let mut e2 = e.clone();
                if let Some(o) = e2.as_object_mut() { o.remove("files"); o.remove("details"); }
                eprintln!("      event: {}", e2.to_string().chars().take(900).collect::<String>());
            }
        };
        let (code, env, _) = socket(&at, &m2, &["vendor", "--json", "--offline", "--cwd", cwd]);
        show(&format!("vendor --cwd {target}"), code, &env);
        if std::env::var("SIB_REMEDY").is_ok() && code != Some(0) {
            // The refusal's own advice, verbatim, then vendor again.
            let out = mvn.run(&at, &m2, &settings, &["-q", "dependency:resolve"]);
            eprintln!("    the printed remedy, mvn -q dependency:resolve in {target}/: exit {:?}; com/example/parent in the local repository: {}", out.status.code(), m2.join("com/example/parent/1.0.0/parent-1.0.0.pom").exists());
            let (code, env, _) = socket(&at, &m2, &["vendor", "--json", "--offline", "--cwd", cwd]);
            show("vendor again after the remedy", code, &env);
            // What does put the parent there: installing it.
            let out = mvn.run(&proj.join("parent"), &m2, &settings, &["-q", "-N", "install"]);
            eprintln!("    mvn -q -N install in parent/: exit {:?}; com/example/parent in the local repository: {}", out.status.code(), m2.join("com/example/parent/1.0.0/parent-1.0.0.pom").exists());
            let (code, env, _) = socket(&at, &m2, &["vendor", "--json", "--offline", "--cwd", cwd]);
            show("vendor again after installing the parent", code, &env);
        }
        let written: Vec<String> = snapshot(&proj).into_iter().filter(|(k, v)| staged.get(k) != Some(v) && !k.starts_with(".git/")).map(|(k, _)| k).filter(|k| !k.contains("/maven2/org/")).collect();
        eprintln!("    files the run wrote or changed (the tree's artifact files left out): {}", if written.is_empty() { "none".to_string() } else { written.join(" ") });
        for pom in ["parent/pom.xml", "svc/pom.xml"] {
            eprintln!("    {pom} after: {}", std::fs::read_to_string(proj.join(pom)).unwrap().lines().filter(|l| l.contains("socket") || l.contains("<version>") || l.contains("<url>")).map(str::trim).collect::<Vec<_>>().join(" | "));
        }
        let _ = std::fs::remove_dir_all(repo_dir(&m2, SV));
        build("cd svc && mvn (cold)");
        let (code, env, _) = socket(&at, &m2, &["vendor", "--check", "--json", "--offline", "--cwd", cwd]);
        eprintln!("    vendor --check --cwd {target}: exit {code:?} summary {}", env["summary"]);
        let (code, env, _) = socket(&at, &m2, &["vendor", "--revert", "--json", "--offline", "--cwd", cwd]);
        show("vendor --revert", code, &env);
        let after = snapshot(&proj);
        let diff: Vec<String> = after.iter().filter(|(k, v)| staged.get(*k) != Some(*v) && !k.starts_with(".git/")).map(|(k, _)| format!("+{k}")).chain(staged.keys().filter(|k| !after.contains_key(*k)).map(|k| format!("-{k}"))).collect();
        eprintln!("    tree against the staged one after the revert: {}", if diff.is_empty() { "equal".to_string() } else { diff.join(" ") });
        let _ = std::fs::remove_dir_all(repo_dir(&m2, SV));
        build("AFTER REVERT cd svc && mvn");
    }
}


// SCRATCH (never committed; tools/rows/mvnmember/maven_vendored_member.rs): `vendor` started in a
// module of a Maven reactor that the planner refuses at its root. For the end of
// crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs:
//   cargo test -p socket-patch-cli --test e2e_vendor_maven_build -- --ignored --nocapture --exact maven_vendor_scratch_member_of_a_refused_reactor
// MEMBER_ROWS="control sibling-mvn own-mvn outside latin1" picks the rows.
#[test]
#[ignore = "scratch"]
fn maven_vendor_scratch_member_of_a_refused_reactor() {
    const SUITE: &str = "e2e_vendor_maven_build::scratch_member_of_a_refused_reactor";
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let rows = std::env::var("MEMBER_ROWS").unwrap_or_else(|_| "control sibling-mvn own-mvn outside".into());
    for row in rows.split_whitespace() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().canonicalize().unwrap();
        let m2 = root.join("m2");
        let repo = root.join("repo");
        let build_root = repo.join("build");
        let a = build_root.join("a");
        let settings = root.join("settings.xml");
        write_settings(&settings, &[]);
        let Some((jar, _upstream_pom)) = warm_fixture(SUITE, &mvn, &a, &m2, &settings) else {
            return;
        };
        let parent = "<parent>\n    <groupId>com.example</groupId>\n    <artifactId>parent</artifactId>\n    <version>1.0.0</version>\n  </parent>";
        let module = consumer_pom(VERSION).replace(
            "<groupId>com.example</groupId>\n  <artifactId>app</artifactId>\n  <version>1.0.0</version>",
            &format!("{parent}\n  <artifactId>app</artifactId>"),
        );
        assert!(module.contains("<parent>"));
        std::fs::write(a.join("pom.xml"), module).unwrap();
        let leaf = |artifact: &str, parent: &str| {
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  {parent}\n  <artifactId>{artifact}</artifactId>\n</project>\n")
        };
        let modules = match row {
            "control" | "own-mvn" | "latin1" => "    <module>a</module>\n".to_string(),
            "sibling-mvn" => {
                std::fs::create_dir_all(build_root.join("lib/.mvn")).unwrap();
                std::fs::write(build_root.join("lib/pom.xml"), leaf("lib", parent)).unwrap();
                std::fs::write(build_root.join("lib/.mvn/jvm.config"), "-Xmx512m\n").unwrap();
                "    <module>a</module>\n    <module>lib</module>\n".to_string()
            }
            "outside" => {
                std::fs::create_dir_all(repo.join("shared")).unwrap();
                std::fs::write(
                    repo.join("shared/pom.xml"),
                    leaf("shared", &parent.replace("</parent>", "  <relativePath>../build/pom.xml</relativePath>\n  </parent>")),
                )
                .unwrap();
                "    <module>a</module>\n    <module>../shared</module>\n".to_string()
            }
            other => panic!("unknown row {other}"),
        };
        if row == "own-mvn" {
            std::fs::create_dir_all(a.join(".mvn")).unwrap();
            std::fs::write(a.join(".mvn/jvm.config"), "-Xmx512m\n").unwrap();
        }
        std::fs::write(
            build_root.join("pom.xml"),
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>com.example</groupId>\n  <artifactId>parent</artifactId>\n  <version>1.0.0</version>\n  <packaging>pom</packaging>\n  <modules>\n{modules}  </modules>\n</project>\n"),
        )
        .unwrap();
        if row == "latin1" {
            // Maven reads the encoding the pom declares.
            let utf8 = std::fs::read_to_string(build_root.join("pom.xml")).unwrap();
            let (_, rest) = utf8.split_once("?>\n").unwrap();
            let (head, tail) = rest.split_once("  <packaging>").unwrap();
            let mut latin1 = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n".to_vec();
            latin1.extend_from_slice(head.as_bytes());
            latin1.extend_from_slice(b"  <name>Caf\xe9</name>\n  <packaging>");
            latin1.extend_from_slice(tail.as_bytes());
            std::fs::write(build_root.join("pom.xml"), latin1).unwrap();
        }
        let git = std::process::Command::new("git").args(["init", "-q"]).current_dir(&repo).status().unwrap();
        assert!(git.success());
        eprintln!("=== {row}");
        let build = |label: &str, dir: &Path, extra: &[&str]| {
            let _ = std::fs::remove_dir_all(a.join("target"));
            let goal = format!("{DEPENDENCY_PLUGIN}:copy-dependencies");
            let mut args = vec![goal.as_str(), "-DoutputDirectory=target/dep"];
            args.extend_from_slice(extra);
            let out = mvn.run(dir, &m2, &settings, &args);
            let text = dump(&out);
            let mut names: Vec<String> = std::fs::read_dir(a.join("target/dep")).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
            names.sort();
            let err = text.lines().filter(|l| l.contains("[ERROR]")).take(3).map(|l| l.chars().take(330).collect::<String>()).collect::<Vec<_>>().join(" / ");
            eprintln!("    {label}: exit {:?} copies {:?} {}", out.status.code(), names, err.replace(root.to_str().unwrap(), "<tmp>"));
            let _ = std::fs::remove_dir_all(a.join("target"));
        };
        build("before: mvn at the reactor root", &build_root, &[]);
        build("before: cd a && mvn", &a, &[]);
        let (orig, patched) = patched_member(&jar, UUID);
        // What the reactor root answers, on a copy of the checkout.
        let twin = root.join("twin");
        copy_tree(&repo, &twin);
        stage_manifest(&twin.join("build"), &orig, &patched);
        let twin_cwd = twin.join("build");
        let (code, env, _) = socket(&twin_cwd, &m2, &["vendor", "--json", "--offline", "--dry-run", "--cwd", twin_cwd.to_str().unwrap()]);
        let events = |env: &serde_json::Value| {
            env["events"].as_array().into_iter().flatten().map(|e| format!("{} {} {}", e["action"], e["errorCode"], e["error"].as_str().or(e["message"].as_str()).unwrap_or("").chars().take(300).collect::<String>())).collect::<Vec<_>>().join(" | ").replace(root.to_str().unwrap(), "<tmp>")
        };
        eprintln!("    vendor --dry-run at the reactor root: exit {code:?} summary {} events: {}", env["summary"], events(&env));
        stage_manifest(&a, &orig, &patched);
        let staged = snapshot(&repo);
        let cwd = a.to_str().unwrap();
        let (code, env, _) = socket(&a, &m2, &["vendor", "--json", "--offline", "--cwd", cwd]);
        let written: Vec<String> = snapshot(&repo).into_iter().filter(|(k, v)| staged.get(k) != Some(v) && !k.starts_with(".git/")).map(|(k, _)| k).collect();
        eprintln!("    vendor in a/: exit {code:?} summary {} warnings {}", env["summary"], env["warnings"].as_array().map(|w| w.iter().map(|x| format!("{}:{}", x["code"].as_str().unwrap_or("?"), x["reason"].as_str().unwrap_or(""))).collect::<Vec<_>>().join(",")).unwrap_or_default());
        eprintln!("    events: {}", events(&env));
        eprintln!("    files the run wrote or changed: {}", if written.is_empty() { "none".to_string() } else { written.join(" ") });
        // A second clone or a CI runner: the local repository has the plugins and the upstream
        // release, never the suffixed one.
        let _ = std::fs::remove_dir_all(repo_dir(&m2, SV));
        build("after: mvn at the reactor root", &build_root, &[]);
        build("after: mvn -pl a at the reactor root", &build_root, &["-pl", "a"]);
        build("after: mvn -f a/pom.xml at the reactor root", &build_root, &["-f", "a/pom.xml"]);
        build("after: cd a && mvn", &a, &[]);
        build("after: mvn at the reactor root again (the local repository now holds the suffixed version)", &build_root, &[]);
        let (code, env, _) = socket(&a, &m2, &["vendor", "--check", "--json", "--offline", "--cwd", cwd]);
        eprintln!("    vendor --check in a/: exit {code:?} summary {}", env["summary"]);
        let undo = std::env::var("MEMBER_UNDO").unwrap_or_else(|_| "revert".into());
        let args: Vec<&str> = match undo.as_str() {
            "rollback" => vec!["rollback", "--json", "--yes", "--offline", "--cwd", cwd],
            _ => vec!["vendor", "--revert", "--json", "--offline", "--cwd", cwd],
        };
        let (code, env, _) = socket(&a, &m2, &args);
        let left: Vec<String> = snapshot(&repo).into_iter().filter(|(k, v)| staged.get(k) != Some(v) && !k.starts_with(".git/")).map(|(k, _)| k).collect();
        eprintln!("    {undo} in a/: exit {code:?} summary {} left differing from the staged tree: {:?}", env["summary"], left);
        build("after the undo: mvn at the reactor root", &build_root, &[]);
    }
}


// SCRATCH (never committed; tools/rows/mvnmember/maven_vendored_member_upgrade.rs): a module
// vendored by an older binary (SP_OLD, a path) below a reactor the planner refuses, then the
// binary under test: `vendor --check`, a second `vendor`, `repair`, and the undo (MEMBER_UNDO).
//   SP_OLD=<main's binary> MEMBER_ROWS="sibling-mvn outside" MEMBER_UNDO=revert|rollback cargo test -p socket-patch-cli \
//     --test e2e_vendor_maven_build -- --ignored --nocapture --exact maven_vendor_scratch_member_upgrade
#[test]
#[ignore = "scratch"]
fn maven_vendor_scratch_member_upgrade() {
    const SUITE: &str = "e2e_vendor_maven_build::scratch_member_upgrade";
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let old = PathBuf::from(std::env::var("SP_OLD").expect("SP_OLD"));
    let run = |bin: &Path, cwd: &Path, m2: &Path, args: &[&str]| -> (Option<i32>, serde_json::Value) {
        let mut cmd = hermetic::command(bin);
        hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv]);
        let _fixture = prebuilt_common::prepare_command(&mut cmd, cwd, args, &[("MAVEN_REPO_LOCAL", m2.to_str().unwrap())]);
        let out = cmd.current_dir(cwd).env("MAVEN_REPO_LOCAL", m2).env_remove("M2_HOME").output().expect("run socket-patch");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let env = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{args:?}: not JSON ({e})\n{stdout}\n{}", String::from_utf8_lossy(&out.stderr)));
        (out.status.code(), env)
    };
    let rows = std::env::var("MEMBER_ROWS").unwrap_or_else(|_| "sibling-mvn outside".into());
    let undo = std::env::var("MEMBER_UNDO").unwrap_or_else(|_| "revert".into());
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
        std::fs::write(a.join("pom.xml"), module).unwrap();
        let leaf = |artifact: &str, parent: &str| {
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  {parent}\n  <artifactId>{artifact}</artifactId>\n</project>\n")
        };
        let modules = match row {
            "sibling-mvn" => {
                std::fs::create_dir_all(build_root.join("lib/.mvn")).unwrap();
                std::fs::write(build_root.join("lib/pom.xml"), leaf("lib", parent)).unwrap();
                std::fs::write(build_root.join("lib/.mvn/jvm.config"), "-Xmx512m\n").unwrap();
                "    <module>a</module>\n    <module>lib</module>\n".to_string()
            }
            "outside" => {
                std::fs::create_dir_all(repo.join("shared")).unwrap();
                std::fs::write(repo.join("shared/pom.xml"), leaf("shared", &parent.replace("</parent>", "  <relativePath>../build/pom.xml</relativePath>\n  </parent>"))).unwrap();
                "    <module>a</module>\n    <module>../shared</module>\n".to_string()
            }
            other => panic!("unknown row {other}"),
        };
        std::fs::write(
            build_root.join("pom.xml"),
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>com.example</groupId>\n  <artifactId>parent</artifactId>\n  <version>1.0.0</version>\n  <packaging>pom</packaging>\n  <modules>\n{modules}  </modules>\n</project>\n"),
        )
        .unwrap();
        assert!(std::process::Command::new("git").args(["init", "-q"]).current_dir(&repo).status().unwrap().success());
        let (orig, patched) = patched_member(&jar, UUID);
        stage_manifest(&a, &orig, &patched);
        let staged = snapshot(&repo);
        let cwd = a.to_str().unwrap();
        let events = |env: &serde_json::Value| {
            env["events"].as_array().into_iter().flatten().filter(|e| e["action"] != "skipped").map(|e| format!("{} {} {}", e["action"], e["errorCode"], e["error"].as_str().or(e["message"].as_str()).unwrap_or("").chars().take(300).collect::<String>())).collect::<Vec<_>>().join(" | ").replace(root.to_str().unwrap(), "<tmp>")
        };
        let short = |env: &serde_json::Value| {
            let s = &env["summary"];
            format!("applied {} failed {} verified {} removed {} rolledBack {} rebuilt {}", s["applied"], s["failed"], s["verified"], s["removed"], s["rolledBack"], s["rebuilt"])
        };
        eprintln!("=== {row} (undo: {undo})");
        let (code, env) = run(&old, &a, &m2, &["vendor", "--json", "--offline", "--cwd", cwd]);
        eprintln!("    the older binary, vendor in a/: exit {code:?} {} {}", short(&env), events(&env));
        let vendored = snapshot(&repo);
        let new = binary();
        let (code, env) = run(&new, &a, &m2, &["vendor", "--check", "--json", "--offline", "--cwd", cwd]);
        eprintln!("    vendor --check in a/: exit {code:?} {} {}", short(&env), events(&env));
        let (code, env) = run(&new, &a, &m2, &["vendor", "--json", "--offline", "--cwd", cwd]);
        eprintln!("    a second vendor in a/: exit {code:?} {} {}", short(&env), events(&env));
        eprintln!("    the tree after those two equals the vendored one: {}", snapshot(&repo) == vendored);
        // A damaged tree: the jar gone.
        let jar_path = a.join(jar_rel());
        let jar_bytes = std::fs::read(&jar_path).unwrap();
        std::fs::remove_file(&jar_path).unwrap();
        let (code, env) = run(&new, &a, &m2, &["repair", "--json", "--offline", "--cwd", cwd]);
        eprintln!("    repair in a/ with the vendored jar deleted: exit {code:?} {} {}", short(&env), events(&env));
        if !jar_path.exists() {
            std::fs::write(&jar_path, &jar_bytes).unwrap();
        }
        let args: Vec<&str> = match undo.as_str() {
            "rollback" => vec!["rollback", "--json", "--yes", "--offline", "--cwd", cwd],
            _ => vec!["vendor", "--revert", "--json", "--offline", "--cwd", cwd],
        };
        let (code, env) = run(&new, &a, &m2, &args);
        let left: Vec<String> = snapshot(&repo).into_iter().filter(|(k, v)| staged.get(k) != Some(v) && !k.starts_with(".git/")).map(|(k, _)| k).collect();
        let gone: Vec<String> = staged.keys().filter(|k| !snapshot(&repo).contains_key(*k) && !k.starts_with(".git/")).cloned().collect();
        eprintln!("    {undo} in a/: exit {code:?} {} {}; differing from the staged tree: {:?}; missing: {:?}", short(&env), events(&env), left, gone);
        let goal = format!("{DEPENDENCY_PLUGIN}:copy-dependencies");
        let out = mvn.run(&build_root, &m2, &settings, &[goal.as_str(), "-DoutputDirectory=target/dep"]);
        let mut names: Vec<String> = std::fs::read_dir(a.join("target/dep")).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
        names.sort();
        eprintln!("    after the undo: mvn at the reactor root: exit {:?} copies {:?}", out.status.code(), names);
    }
}

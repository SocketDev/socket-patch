// SCRATCH (never committed; tools/rows/mvnmodule/maven_vendored_undo.rs): a reactor vendored
// first, whose module gains a `.mvn` directory afterwards (a merge, a wrapper added to the
// module): what `vendor --check`, a second `vendor`, `rollback` and `vendor --revert` say.
// For the end of crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs, after
// maven_vendored.rs. MVNDIR_FILES picks the rows; MVNDIR_UNDO=rollback|revert picks the undo.
#[test]
#[ignore = "scratch"]
fn maven_vendor_scratch_module_mvn_dir_undo() {
    const SUITE: &str = "e2e_vendor_maven_build::scratch_module_mvn_dir_undo";
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let files = std::env::var("MVNDIR_FILES").unwrap_or_else(|_| "maven.config .gitkeep".into());
    let undo = std::env::var("MVNDIR_UNDO").unwrap_or_else(|_| "rollback".into());
    for file in files.split_whitespace() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().canonicalize().unwrap();
        let m2 = root.join("m2");
        let proj = root.join("proj");
        let settings = root.join("settings.xml");
        write_settings(&settings, &[]);
        let Some((jar, _upstream_pom)) = warm_fixture(SUITE, &mvn, &proj, &m2, &settings) else {
            return;
        };
        let module = consumer_pom(VERSION).replace(
            "<groupId>com.example</groupId>\n  <artifactId>app</artifactId>\n  <version>1.0.0</version>",
            "<parent>\n    <groupId>com.example</groupId>\n    <artifactId>parent</artifactId>\n    <version>1.0.0</version>\n  </parent>\n  <artifactId>app</artifactId>",
        );
        std::fs::create_dir_all(proj.join("a")).unwrap();
        std::fs::write(proj.join("a/pom.xml"), module).unwrap();
        std::fs::write(
            proj.join("pom.xml"),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>com.example</groupId>\n  <artifactId>parent</artifactId>\n  <version>1.0.0</version>\n  <packaging>pom</packaging>\n  <modules>\n    <module>a</module>\n  </modules>\n</project>\n",
        )
        .unwrap();
        let before = snapshot(&proj);
        let (orig, patched) = patched_member(&jar, UUID);
        stage_manifest(&proj, &orig, &patched);
        let cwd = proj.to_str().unwrap();
        let (code, env, _) = socket(&proj, &m2, &["vendor", "--json", "--offline", "--cwd", cwd]);
        eprintln!("=== vendored first, then a/.mvn/{file}; undo: {undo}");
        eprintln!("    vendor: exit {code:?} applied {}", env["summary"]["applied"]);
        let p = proj.join("a/.mvn").join(file);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "").unwrap();
        let say = |label: &str, args: &[&str]| {
            let (code, env, _) = socket(&proj, &m2, args);
            let events: Vec<String> = env["events"].as_array().into_iter().flatten().map(|e| format!("{} {} {}", e["action"].as_str().unwrap_or("?"), e["errorCode"].as_str().unwrap_or(""), e["error"].as_str().or(e["message"].as_str()).unwrap_or("").chars().take(200).collect::<String>())).collect();
            eprintln!("    {label}: exit {code:?} applied {} failed {} removed {} rolledBack {} | {}", env["summary"]["applied"], env["summary"]["failed"], env["summary"]["removed"], env["summary"]["rolledBack"], events.join(" ; "));
        };
        say("vendor --check", &["vendor", "--check", "--json", "--offline", "--cwd", cwd]);
        say("vendor again", &["vendor", "--json", "--offline", "--cwd", cwd]);
        if undo == "rollback" {
            say("rollback", &["rollback", "--json", "--offline", "--cwd", cwd]);
        } else {
            say("vendor --revert", &["vendor", "--revert", "--json", "--offline", "--cwd", cwd]);
        }
        let after = snapshot(&proj);
        let mut diff: Vec<String> = Vec::new();
        for (k, v) in &after {
            if k.starts_with(".socket/manifest") || k.starts_with(".socket/blobs") || k.starts_with("a/.mvn/") || k.starts_with("a/target") || k.starts_with("target") { continue; }
            match before.get(k) { None => diff.push(format!("+{k}")), Some(b) if b != v => diff.push(format!("~{k}")), _ => {} }
        }
        for k in before.keys() { if !after.contains_key(k) { diff.push(format!("-{k}")); } }
        eprintln!("    the tree against the one before vendoring: {}", if diff.is_empty() { "equal".to_string() } else { diff.join(" ") });
    }
}

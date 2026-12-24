// SCRATCH (never committed; tools/rows/mvnmodule/maven_vendored.rs): a reactor whose module keeps
// a `.mvn` directory of its own, through vendored Maven. For the end of
// crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs:
//   cargo test -p socket-patch-cli --test e2e_vendor_maven_build -- --ignored --nocapture maven_vendor_scratch_module_mvn_dir
// MVNDIR_FILES="none maven.config .gitkeep" picks the rows (paths under a/.mvn).
#[test]
#[ignore = "scratch"]
fn maven_vendor_scratch_module_mvn_dir() {
    const SUITE: &str = "e2e_vendor_maven_build::scratch_module_mvn_dir";
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let files = std::env::var("MVNDIR_FILES").unwrap_or_else(|_| "none maven.config .gitkeep".into());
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
        // The single consumer becomes module `a` of a two-pom reactor.
        let module = consumer_pom(VERSION).replace(
            "<groupId>com.example</groupId>\n  <artifactId>app</artifactId>\n  <version>1.0.0</version>",
            "<parent>\n    <groupId>com.example</groupId>\n    <artifactId>parent</artifactId>\n    <version>1.0.0</version>\n  </parent>\n  <artifactId>app</artifactId>",
        );
        assert!(module.contains("<parent>"));
        std::fs::create_dir_all(proj.join("a")).unwrap();
        std::fs::write(proj.join("a/pom.xml"), module).unwrap();
        std::fs::write(
            proj.join("pom.xml"),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>com.example</groupId>\n  <artifactId>parent</artifactId>\n  <version>1.0.0</version>\n  <packaging>pom</packaging>\n  <modules>\n    <module>a</module>\n  </modules>\n</project>\n",
        )
        .unwrap();
        if file != "none" {
            let p = proj.join("a/.mvn").join(file);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "").unwrap();
        }
        let (orig, patched) = patched_member(&jar, UUID);
        stage_manifest(&proj, &orig, &patched);
        let staged = snapshot(&proj);
        let cwd = proj.to_str().unwrap();
        let (code, env, _) = socket(&proj, &m2, &["vendor", "--json", "--offline", "--cwd", cwd]);
        eprintln!("=== a/.mvn/{file}");
        let written: Vec<String> = snapshot(&proj).into_iter().filter(|(k, v)| staged.get(k) != Some(v)).map(|(k, _)| k).collect();
        eprintln!("    files the run wrote or changed: {}", if written.is_empty() { "none".to_string() } else { written.join(" ") });
        eprintln!("    vendor: exit {code:?} summary {} warnings {}", env["summary"], env["warnings"].as_array().map(|w| w.iter().map(|x| format!("{}:{}", x["code"].as_str().unwrap_or("?"), x["reason"].as_str().unwrap_or(""))).collect::<Vec<_>>().join(",")).unwrap_or_default());
        for e in env["events"].as_array().into_iter().flatten() {
            eprintln!("    event: {} {} {}", e["action"], e["errorCode"], e["error"].as_str().or(e["message"].as_str()).unwrap_or("").chars().take(260).collect::<String>());
        }
        eprintln!("    root .mvn/maven.config: {:?}", std::fs::read_to_string(proj.join(".mvn/maven.config")).unwrap_or_default());
        eprintln!("    the suffixed version in the local repository after vendor: {}", repo_dir(&m2, SV).exists());
        let build = |label: &str, dir: &Path, extra: &[&str]| {
            let _ = std::fs::remove_dir_all(proj.join("a/target"));
            let goal = format!("{DEPENDENCY_PLUGIN}:copy-dependencies");
            let mut args = vec![goal.as_str(), "-DoutputDirectory=target/dep"];
            args.extend_from_slice(extra);
            let out = mvn.run(dir, &m2, &settings, &args);
            let text = dump(&out);
            let names: Vec<String> = std::fs::read_dir(proj.join("a/target/dep")).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
            let err = text.lines().filter(|l| l.contains("[ERROR]")).take(3).map(|l| l.chars().take(330).collect::<String>()).collect::<Vec<_>>().join(" / ");
            eprintln!("    {label}: exit {:?} copies {:?} {}", out.status.code(), names, err.replace(root.to_str().unwrap(), "<tmp>"));
        };
        // A second clone or a CI runner: the local repository has the plugins and the upstream
        // release, never the suffixed one.
        let _ = std::fs::remove_dir_all(repo_dir(&m2, SV));
        build("cd a && mvn (cold)", &proj.join("a"), &[]);
        build("mvn -f a/pom.xml (cold)", &proj, &["-f", "a/pom.xml"]);
        build("mvn at the root", &proj, &[]);
        build("cd a && mvn (after a root build)", &proj.join("a"), &[]);
        let (code, env, _) = socket(&proj, &m2, &["vendor", "--check", "--json", "--offline", "--cwd", cwd]);
        eprintln!("    vendor --check: exit {code:?} summary {}", env["summary"]);
    }
}

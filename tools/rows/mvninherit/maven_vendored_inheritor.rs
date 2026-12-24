
// SCRATCH (never committed; tools/rows/mvninherit/maven_vendored_inheritor.rs): a project that
// inherits the reactor root pom through `<parent>` and is NOT in its module list, through
// vendored Maven run at the reactor root. For the end of
// crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs:
//   cargo test -p socket-patch-cli --test e2e_vendor_maven_build -- --ignored --nocapture --exact maven_vendor_scratch_inheritor_outside_the_module_list
// INH_ROWS="none jvm.config wrapper/maven-wrapper.properties" picks the rows (paths under
// it/.mvn); INH_DECL=managed|literal|property picks how the poms name the version;
// INH_SECOND=1 also runs `vendor` in it/ after the root; INH_CONFIG=auto|none is --maven-config.
#[test]
#[ignore = "scratch"]
fn maven_vendor_scratch_inheritor_outside_the_module_list() {
    const SUITE: &str = "e2e_vendor_maven_build::scratch_inheritor";
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let rows = std::env::var("INH_ROWS").unwrap_or_else(|_| "none jvm.config".into());
    let decl = std::env::var("INH_DECL").unwrap_or_else(|_| "managed".into());
    let second = std::env::var("INH_SECOND").is_ok();
    let config = std::env::var("INH_CONFIG").unwrap_or_else(|_| "auto".into());
    for row in rows.split_whitespace() {
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().canonicalize().unwrap();
        let m2 = root.join("m2");
        let proj = root.join("proj");
        let settings = root.join("settings.xml");
        write_settings(&settings, &[]);
        let Some((jar, _upstream_pom)) = warm_fixture(SUITE, &mvn, &proj, &m2, &settings) else {
            return;
        };
        let parent = "<parent>\n    <groupId>com.example</groupId>\n    <artifactId>parent</artifactId>\n    <version>1.0.0</version>\n  </parent>";
        let (managed, version_line) = match decl.as_str() {
            "managed" => (
                format!("  <dependencyManagement>\n    <dependencies>\n      <dependency>\n        <groupId>{GROUP}</groupId>\n        <artifactId>{ARTIFACT}</artifactId>\n        <version>{VERSION}</version>\n      </dependency>\n    </dependencies>\n  </dependencyManagement>\n"),
                String::new(),
            ),
            "property" => (
                format!("  <properties>\n    <text.version>{VERSION}</text.version>\n  </properties>\n"),
                "      <version>${text.version}</version>\n".to_string(),
            ),
            "literal" => (String::new(), format!("      <version>{VERSION}</version>\n")),
            other => panic!("unknown INH_DECL {other}"),
        };
        let leaf = |artifact: &str| {
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  {parent}\n  <artifactId>{artifact}</artifactId>\n  <packaging>jar</packaging>\n  <dependencies>\n    <dependency>\n      <groupId>{GROUP}</groupId>\n      <artifactId>{ARTIFACT}</artifactId>\n{version_line}    </dependency>\n  </dependencies>\n</project>\n")
        };
        std::fs::create_dir_all(proj.join("a")).unwrap();
        std::fs::create_dir_all(proj.join("it")).unwrap();
        std::fs::write(proj.join("a/pom.xml"), leaf("app")).unwrap();
        // The inheritor: `<parent>` with the default relativePath (../pom.xml), in no module list.
        std::fs::write(proj.join("it/pom.xml"), leaf("it-app")).unwrap();
        std::fs::write(
            proj.join("pom.xml"),
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>com.example</groupId>\n  <artifactId>parent</artifactId>\n  <version>1.0.0</version>\n  <packaging>pom</packaging>\n  <modules>\n    <module>a</module>\n  </modules>\n{managed}</project>\n"),
        )
        .unwrap();
        if row != "none" {
            let p = proj.join("it/.mvn").join(row);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "").unwrap();
        }
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git").args(args).current_dir(&proj).output().unwrap();
            assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        git(&["init", "-q"]);
        eprintln!("=== it/.mvn/{row}   (decl: {decl}, --maven-config={config})");
        let build = |label: &str, dir: &Path, out_dir: &Path, extra: &[&str]| -> Option<i32> {
            let _ = std::fs::remove_dir_all(proj.join("a/target"));
            let _ = std::fs::remove_dir_all(proj.join("it/target"));
            let goal = format!("{DEPENDENCY_PLUGIN}:copy-dependencies");
            let mut args = vec![goal.as_str(), "-DoutputDirectory=target/dep"];
            args.extend_from_slice(extra);
            let out = mvn.run(dir, &m2, &settings, &args);
            let text = dump(&out);
            let mut names: Vec<String> = std::fs::read_dir(out_dir).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
            names.sort();
            let err = text.lines().filter(|l| l.contains("[ERROR]")).take(3).map(|l| l.chars().take(330).collect::<String>()).collect::<Vec<_>>().join(" / ");
            eprintln!("    {label}: exit {:?} copies {:?} {}", out.status.code(), names, err.replace(root.to_str().unwrap(), "<tmp>"));
            out.status.code()
        };
        let it_dep = proj.join("it/target/dep");
        let a_dep = proj.join("a/target/dep");
        build("BEFORE cd it && mvn", &proj.join("it"), &it_dep, &[]);
        build("BEFORE mvn at the root", &proj, &a_dep, &[]);
        let _ = std::fs::remove_dir_all(proj.join("a/target"));
        let _ = std::fs::remove_dir_all(proj.join("it/target"));
        let (orig, patched) = patched_member(&jar, UUID);
        stage_manifest(&proj, &orig, &patched);
        let staged = snapshot(&proj);
        let cwd = proj.to_str().unwrap();
        let cfg = format!("--maven-config={config}");
        let (code, env, _) = socket(&proj, &m2, &["vendor", "--json", "--offline", &cfg, "--cwd", cwd]);
        let show = |what: &str, code: Option<i32>, env: &serde_json::Value| {
            eprintln!("    {what}: exit {code:?} summary {} warnings {}", env["summary"], env["warnings"].as_array().map(|w| w.iter().map(|x| format!("{}:{}", x["code"].as_str().unwrap_or("?"), x["reason"].as_str().unwrap_or(""))).collect::<Vec<_>>().join(",")).unwrap_or_default());
            for e in env["events"].as_array().into_iter().flatten() {
                let mut e2 = e.clone();
                if let Some(o) = e2.as_object_mut() { o.remove("files"); o.remove("details"); }
                eprintln!("      event: {}", e2.to_string().chars().take(900).collect::<String>());
            }
        };
        show("vendor at the root", code, &env);
        let written: Vec<String> = snapshot(&proj).into_iter().filter(|(k, v)| staged.get(k) != Some(v) && !k.starts_with(".git/")).map(|(k, _)| k).collect();
        eprintln!("    files the run wrote or changed: {}", if written.is_empty() { "none".to_string() } else { written.join(" ") });
        eprintln!("    root .mvn/maven.config: {:?}", std::fs::read_to_string(proj.join(".mvn/maven.config")).unwrap_or_default());
        eprintln!("    root pom after: {}", std::fs::read_to_string(proj.join("pom.xml")).unwrap().lines().filter(|l| l.contains("socket") || l.contains("<version>") || l.contains("<url>")).map(str::trim).collect::<Vec<_>>().join(" | "));
        // A second clone or a CI runner: the local repository never holds the suffixed version.
        let _ = std::fs::remove_dir_all(repo_dir(&m2, SV));
        build("cd it && mvn (cold)", &proj.join("it"), &it_dep, &[]);
        build("mvn -f it/pom.xml (cold)", &proj, &it_dep, &["-f", "it/pom.xml"]);
        build("mvn at the root", &proj, &a_dep, &[]);
        build("cd it && mvn (after a root build)", &proj.join("it"), &it_dep, &[]);
        let _ = std::fs::remove_dir_all(proj.join("a/target"));
        let _ = std::fs::remove_dir_all(proj.join("it/target"));
        let (code, env, _) = socket(&proj, &m2, &["vendor", "--check", "--json", "--offline", "--cwd", cwd]);
        eprintln!("    vendor --check at the root: exit {code:?} summary {}", env["summary"]);
        if second {
            let it = proj.join("it");
            let before_second = snapshot(&proj);
            stage_manifest(&it, &orig, &patched);
            let (code, env, _) = socket(&it, &m2, &["vendor", "--json", "--offline", "--cwd", it.to_str().unwrap()]);
            show("vendor in it/", code, &env);
            let written: Vec<String> = snapshot(&proj).into_iter().filter(|(k, v)| before_second.get(k) != Some(v) && !k.starts_with(".git/")).map(|(k, _)| k).collect();
            eprintln!("    files the second run wrote or changed: {}", if written.is_empty() { "none".to_string() } else { written.join(" ") });
            let _ = std::fs::remove_dir_all(repo_dir(&m2, SV));
            build("cd it && mvn (after vendor in it/)", &it, &it_dep, &[]);
            build("mvn at the root (after vendor in it/)", &proj, &a_dep, &[]);
            let _ = std::fs::remove_dir_all(proj.join("a/target"));
            let _ = std::fs::remove_dir_all(proj.join("it/target"));
        }
        let (code, env, _) = socket(&proj, &m2, &["vendor", "--revert", "--json", "--offline", "--cwd", cwd]);
        show("vendor --revert at the root", code, &env);
        let after = snapshot(&proj);
        let diff: Vec<String> = after.iter().filter(|(k, v)| staged.get(*k) != Some(*v) && !k.starts_with(".git/")).map(|(k, _)| format!("+{k}")).chain(staged.keys().filter(|k| !after.contains_key(*k)).map(|k| format!("-{k}"))).collect();
        eprintln!("    tree against the staged one after the revert: {}", if diff.is_empty() { "equal".to_string() } else { diff.join(" ") });
        let _ = std::fs::remove_dir_all(repo_dir(&m2, SV));
        build("AFTER REVERT cd it && mvn", &proj.join("it"), &it_dep, &[]);
    }
}

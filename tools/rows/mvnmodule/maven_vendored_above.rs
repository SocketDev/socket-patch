// SCRATCH (never committed; tools/rows/mvnmodule/maven_vendored_above.rs): the vendored twin of
// #2786. A Maven project at repo/svc/ in a checkout whose root holds the `.mvn` the build reads
// (no root pom: independent projects that share one `.mvn`). Does `vendor --cwd repo/svc` make a
// second `.mvn`, and which one does Maven read afterwards? For the end of
// crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs. MVNDIR_CONFIG=auto|none picks
// --maven-config; MVNDIR_UPPER="maven.config jvm.config" picks what the upper `.mvn` holds.
#[test]
#[ignore = "scratch"]
fn maven_vendor_scratch_mvn_above_the_project() {
    const SUITE: &str = "e2e_vendor_maven_build::scratch_mvn_above";
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let config = std::env::var("MVNDIR_CONFIG").unwrap_or_else(|_| "auto".into());
    let upper = std::env::var("MVNDIR_UPPER").unwrap_or_else(|_| "maven.config jvm.config".into());
    let tmp = tempfile::tempdir().unwrap();
    let root: PathBuf = tmp.path().canonicalize().unwrap();
    let m2 = root.join("m2");
    let repo = root.join("repo");
    let proj = repo.join("svc");
    let settings = root.join("settings.xml");
    write_settings(&settings, &[]);
    let Some((jar, _upstream_pom)) = warm_fixture(SUITE, &mvn, &proj, &m2, &settings) else {
        return;
    };
    assert!(std::process::Command::new("git").args(["init", "-q"]).current_dir(&repo).status().unwrap().success());
    std::fs::create_dir_all(repo.join(".mvn")).unwrap();
    for f in upper.split_whitespace() {
        std::fs::write(repo.join(".mvn").join(f), format!("-Dupper.{}=read\n", f.replace('.', "_"))).unwrap();
    }
    let marker = |label: &str| {
        let mut said = Vec::new();
        for f in upper.split_whitespace() {
            let expr = format!("-Dexpression=upper.{}", f.replace('.', "_"));
            let out = mvn.run(&proj, &m2, &settings, &["org.apache.maven.plugins:maven-help-plugin:3.4.0:evaluate", expr.as_str(), "-q", "-DforceStdout"]);
            let text = String::from_utf8_lossy(&out.stdout).lines().filter(|l| !l.contains("Picked up")).last().unwrap_or("").to_string();
            said.push(format!("{f}: {}", if text.trim() == "read" { "read" } else { "NOT read" }));
        }
        let dirs: Vec<String> = [repo.join(".mvn"), proj.join(".mvn")].iter().filter(|d| d.is_dir()).map(|d| format!("{}/ [{}]", d.strip_prefix(&root).unwrap().display(), std::fs::read_dir(d).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect::<Vec<_>>().join(" "))).collect();
        eprintln!("    {label}: a Maven started in svc/ has the upper {} | .mvn directories: {}", said.join(", "), dirs.join("; "));
    };
    eprintln!("=== .mvn above the project (holds: {upper}); --maven-config={config}");
    marker("before");
    let before = snapshot(&repo);
    let (orig, patched) = patched_member(&jar, UUID);
    stage_manifest(&proj, &orig, &patched);
    let cwd = proj.to_str().unwrap();
    let mc = format!("--maven-config={config}");
    let (code, env, _) = socket(&proj, &m2, &["vendor", "--json", "--offline", mc.as_str(), "--cwd", cwd]);
    eprintln!("    vendor: exit {code:?} applied {} failed {} warnings {}", env["summary"]["applied"], env["summary"]["failed"], env["warnings"]);
    for e in env["events"].as_array().into_iter().flatten() {
        eprintln!("    event: {}", e.to_string().chars().take(520).collect::<String>().replace(root.to_str().unwrap(), "<tmp>"));
    }
    marker("after vendor");
    eprintln!("    svc/.mvn/maven.config: {:?}", std::fs::read_to_string(proj.join(".mvn/maven.config")).unwrap_or_default());
    eprintln!("    repo/.mvn/maven.config: {:?}", std::fs::read_to_string(repo.join(".mvn/maven.config")).unwrap_or_default());
    let _ = std::fs::remove_dir_all(repo_dir(&m2, SV));
    let out = mvn.copy_dependencies(&proj, &m2, &settings, "target/dep");
    let names: Vec<String> = std::fs::read_dir(proj.join("target/dep")).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    let text = dump(&out);
    let errs: Vec<String> = text.lines().filter(|l| l.contains("[ERROR]")).take(3).map(|l| l.chars().take(300).collect::<String>().replace(root.to_str().unwrap(), "<tmp>")).collect();
    eprintln!("    cd svc && mvn (a second clone): exit {:?} copies {:?} {}", out.status.code(), names, errs.join(" / "));
    let _ = std::fs::remove_dir_all(proj.join("target"));
    let (code, env, _) = socket(&proj, &m2, &["vendor", "--check", "--json", "--offline", "--cwd", cwd]);
    eprintln!("    vendor --check: exit {code:?} verified {} failed {}", env["summary"]["verified"], env["summary"]["failed"]);
    let (code, env, _) = socket(&proj, &m2, &["rollback", "--json", "--offline", "--cwd", cwd]);
    eprintln!("    rollback: exit {code:?} rolledBack {} failed {}", env["summary"]["rolledBack"], env["summary"]["failed"]);
    marker("after rollback");
    let after = snapshot(&repo);
    let mut diff: Vec<String> = Vec::new();
    for (k, v) in &after {
        if k.starts_with(".git/") || k.starts_with("svc/.socket/manifest") || k.starts_with("svc/.socket/blobs") || k.contains("/target/") { continue; }
        match before.get(k) { None => diff.push(format!("+{k}")), Some(b) if b != v => diff.push(format!("~{k}")), _ => {} }
    }
    for k in before.keys() { if !k.starts_with(".git/") && !after.contains_key(k) { diff.push(format!("-{k}")); } }
    eprintln!("    the checkout against the one before vendoring: {}", if diff.is_empty() { "equal".to_string() } else { diff.join(" ") });
}

// SCRATCH (never committed; tools/rows/reinstallnote/maven_vendored.rs): #3045's reinstall note on
// vendored Maven. For the end of crates/socket-patch-cli/tests/e2e_vendor_maven_build.rs.
#[test]
#[ignore = "scratch"]
fn maven_vendor_scratch_rollback_note() {
    const SUITE: &str = "e2e_vendor_maven_build::scratch_rollback_note";
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root: PathBuf = tmp.path().canonicalize().unwrap();
    let m2 = root.join("m2");
    let proj = root.join("proj");
    let settings = root.join("settings.xml");
    write_settings(&settings, &[]);
    let Some((jar, _upstream_pom)) = warm_fixture(SUITE, &mvn, &proj, &m2, &settings) else {
        return;
    };
    let (orig, patched) = patched_member(&jar, UUID);
    stage_manifest(&proj, &orig, &patched);
    let cwd = proj.to_str().unwrap();
    let (code, env, _) = socket(&proj, &m2, &["vendor", "--json", "--offline", "--cwd", cwd]);
    eprintln!("=== vendor: exit {code:?} applied {}", env["summary"]["applied"]);
    let out = mvn.copy_dependencies(&proj, &m2, &settings, "target/dep");
    assert!(ok(&out), "build after vendor:\n{}", dump(&out));
    let (name, bytes) = copied_jar(&proj, "target/dep");
    eprintln!("=== after vendor the build copies {name} (the tree's jar: {})", bytes == std::fs::read(proj.join(jar_rel())).unwrap());
    std::fs::remove_dir_all(proj.join("target")).unwrap();
    let (code, env, _) = socket(&proj, &m2, &["rollback", "--json", "--offline", "--cwd", cwd]);
    eprintln!("=== rollback: exit {code:?} warnings {}", env["warnings"]);
    eprintln!("=== rollback: summary {}", env["summary"]);
    eprintln!("=== .socket/vendor exists: {}", proj.join(".socket/vendor").exists());
    let left = repo_dir(&m2, SV);
    eprintln!("=== the suffixed version in the local repository: {}", if left.exists() { format!("{:?}", std::fs::read_dir(&left).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect::<Vec<_>>()) } else { "absent".into() });
    let out = mvn.copy_dependencies(&proj, &m2, &settings, "target/dep");
    assert!(ok(&out), "build after rollback:\n{}", dump(&out));
    let (name, bytes) = copied_jar(&proj, "target/dep");
    eprintln!("=== after rollback the build copies {name} (upstream bytes: {})", bytes == jar);
}

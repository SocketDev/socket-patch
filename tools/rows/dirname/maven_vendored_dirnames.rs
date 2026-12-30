
// SCRATCH (not for main): vendored Maven in project directories whose names
// hold a character a URL or a shell treats specially. One warm local
// repository, one project per name in SCRATCH_DIRS (separated by `|`).
#[test]
#[ignore = "scratch row"]
fn maven_vendor_scratch_dirnames() {
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root: PathBuf = tmp.path().canonicalize().unwrap();
    let m2 = root.join("m2");
    let settings = root.join("settings.xml");
    write_settings(&settings, &[]);
    let warm = root.join("warm");
    let Some((jar, _pom)) = warm_fixture(SUITE, &mvn, &warm, &m2, &settings) else {
        return;
    };
    let (orig, patched) = patched_member(&jar, UUID);
    let names = std::env::var("SCRATCH_DIRS").unwrap_or_else(|_| "plain".into());
    let which = |proj: &Path, label: &str| -> String {
        let _ = std::fs::remove_dir_all(repo_dir(&m2, SV));
        let out = mvn.copy_dependencies(proj, &m2, &settings, "target/dep");
        if !ok(&out) {
            let text = dump(&out);
            let lines: Vec<&str> = text
                .lines()
                .filter(|l| l.contains("ERROR") || l.contains("Exception") || l.contains("rror:"))
                .take(6)
                .collect();
            let tail: String = if lines.is_empty() {
                text.chars().take(600).collect()
            } else {
                lines.join(" // ").chars().take(900).collect()
            };
            return format!("{label}: BUILD FAILED: {tail}");
        }
        let (name, bytes) = copied_jar(proj, "target/dep");
        let state = if jar_member(&bytes, MEMBER).as_deref() == Some(&patched[..]) {
            "PATCHED"
        } else {
            "upstream"
        };
        let _ = std::fs::remove_dir_all(proj.join("target"));
        format!("{label}: exit 0, {name} {state}")
    };
    for name in names.split('|') {
        let proj = root.join(name);
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("pom.xml"), consumer_pom(VERSION)).unwrap();
        println!("SCRATCHROW name={name:?} {}", which(&proj, "control (before vendor)"));
        stage_manifest(&proj, &orig, &patched);
        let (code, env, _stderr) = socket(
            &proj,
            &m2,
            &["vendor", "--json", "--offline", "--cwd", proj.to_str().unwrap()],
        );
        let codes: Vec<String> = env
            .to_string()
            .split("\"code\":\"")
            .skip(1)
            .filter_map(|s| s.split('"').next().map(str::to_string))
            .collect();
        println!(
            "SCRATCHROW name={name:?} vendor: exit {code:?} applied={} failed={} codes={codes:?}",
            env["summary"]["applied"], env["summary"]["failed"]
        );
        println!("SCRATCHROW name={name:?} {}", which(&proj, "build (as written)"));
        // The pom's repository alone: what a Maven that does not read the
        // tail line (before 3.9.2) is left with.
        let cfg = proj.join(".mvn/maven.config");
        if let Ok(text) = std::fs::read_to_string(&cfg) {
            let kept: String = text
                .lines()
                .filter(|l| !l.contains("maven.repo.local.tail"))
                .map(|l| format!("{l}\n"))
                .collect();
            std::fs::write(&cfg, kept).unwrap();
            println!("SCRATCHROW name={name:?} {}", which(&proj, "build (no tail line)"));
            std::fs::write(&cfg, text).unwrap();
        }
        let (code, env, _stderr) = socket(
            &proj,
            &m2,
            &["vendor", "--check", "--json", "--offline", "--cwd", proj.to_str().unwrap()],
        );
        println!(
            "SCRATCHROW name={name:?} vendor --check: exit {code:?} status={}",
            env["status"]
        );
    }
}

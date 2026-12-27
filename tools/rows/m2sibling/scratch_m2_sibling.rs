
// ── scratch (never committed): a vendored Maven project's `vex` beside the
// base release in the local repository, and what its remedy changes.
fn scratch_plain(cwd: &Path, m2: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let mut cmd = hermetic::command(&binary());
    hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv]);
    let _fixture = prebuilt_common::prepare_command(
        &mut cmd,
        cwd,
        args,
        &[("MAVEN_REPO_LOCAL", m2.to_str().unwrap())],
    );
    let out = cmd
        .current_dir(cwd)
        .env("MAVEN_REPO_LOCAL", m2)
        .env_remove("M2_HOME")
        .output()
        .expect("run socket-patch");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
#[ignore = "scratch"]
fn zz_scratch_m2_sibling() {
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root: PathBuf = tmp.path().canonicalize().unwrap();
    let m2 = root.join("m2");
    let proj = root.join("proj");
    let settings = root.join("settings.xml");
    write_settings(&settings, &[]);
    let Some((jar, _pom)) = warm_fixture(SUITE, &mvn, &proj, &m2, &settings) else {
        return;
    };
    let cwd = proj.to_str().unwrap().to_string();
    let versions = |m2: &Path| {
        let dir = m2.join(GROUP_PATH).join(ARTIFACT);
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .map(|d| {
                d.flatten()
                    .filter(|e| e.path().is_dir())
                    .map(|e| {
                        let v = e.file_name().to_string_lossy().into_owned();
                        let j = e.path().join(format!("{ARTIFACT}-{v}.jar"));
                        let state = match std::fs::read(&j) {
                            Ok(b) if b == jar => "registry bytes",
                            Ok(_) => "other bytes",
                            Err(_) => "no jar",
                        };
                        format!("{v} ({state})")
                    })
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names.join(", ")
    };
    let jars = |dir: &str| {
        let mut names: Vec<String> = std::fs::read_dir(proj.join(dir))
            .map(|d| {
                d.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names.join(" ")
    };
    let vex = |label: &str| {
        let out = root.join("vex.json");
        let _ = std::fs::remove_file(&out);
        let (code, stdout, stderr) = scratch_plain(
            &proj,
            &m2,
            &["vex", "--json", "--cwd", &cwd, "--offline", "--product", PRODUCT, "-O", out.to_str().unwrap()],
        );
        let env: serde_json::Value = serde_json::from_str(&stdout).unwrap_or(serde_json::Value::Null);
        let statuses = std::fs::read(&out)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .map(|d| {
                d["statements"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|s| s["status"].as_str().unwrap_or("?").to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_else(|| "no document".into());
        let codes: Vec<String> = env["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|w| w["code"].as_str().unwrap_or("?").to_string())
            .collect();
        println!("ROW {label}: vex exit={code:?} statements={statuses} warnings={codes:?}  local repository: {}", versions(&m2));
        if env.is_null() {
            println!("ROW   stdout={stdout} stderr={stderr}");
        }
        codes.iter().any(|c| c == "vendored_tree_out_of_sync")
    };

    println!("ROW before vendoring: local repository: {}", versions(&m2));
    let (orig, patched) = patched_member(&jar, UUID);
    stage_manifest(&proj, &orig, &patched);
    let (code, env, stderr) = socket(&proj, &m2, &["vendor", "--json", "--cwd", &cwd]);
    println!("ROW vendor: exit={code:?} applied={} failed={}", env["summary"]["applied"], env["summary"]["failed"]);
    if code != Some(0) { println!("ROW   {env} {stderr}"); }
    let wired = std::fs::read_to_string(proj.join("pom.xml")).unwrap_or_default();
    println!("ROW pom: {} suffixed version(s), {} base version(s)", wired.matches("1.10.0-socket.").count(), wired.matches(">1.10.0<").count());

    let a = vex("1 after vendor, before any build");
    let out = mvn.copy_dependencies(&proj, &m2, &settings, "target/a");
    println!("ROW mvn dependency:copy-dependencies: ok={} {}", ok(&out), jars("target/a"));
    let b = vex("2 after the build");
    // The remedy the warning names: run the install again.
    let out = mvn.copy_dependencies(&proj, &m2, &settings, "target/b");
    println!("ROW mvn again: ok={} {}", ok(&out), jars("target/b"));
    let c = vex("3 after the install again");
    let out = mvn.run(&proj, &m2, &settings, &["-B", "-q", "-U", "dependency:resolve"]);
    println!("ROW mvn -U dependency:resolve: ok={}", ok(&out));
    let d = vex("4 after mvn -U");
    let out = mvn.run(&proj, &m2, &settings, &["-B", "-q", "package"]);
    println!("ROW mvn package: ok={}", ok(&out));
    let e = vex("5 after mvn package");
    // The plain text of the warning.
    let (code, stdout, stderr) = scratch_plain(&proj, &m2, &["vex", "--cwd", &cwd, "--offline", "--product", PRODUCT, "-O", root.join("plain.json").to_str().unwrap()]);
    println!("ROW plain vex: exit={code:?}\n--stdout--\n{stdout}--stderr--\n{stderr}--");
    let (code, stdout, stderr) = scratch_plain(&proj, &m2, &["vendor", "--check", "--cwd", &cwd]);
    println!("ROW plain vendor --check: exit={code:?}\n--stdout--\n{stdout}--stderr--\n{stderr}--");
    // What does clear it: the registry's own jar gone from the local repository.
    std::fs::remove_dir_all(repo_dir(&m2, VERSION)).unwrap();
    let f = vex("6 the base release removed from the local repository");
    let out = mvn.copy_dependencies(&proj, &m2, &settings, "target/c");
    println!("ROW mvn after the removal: ok={} {}", ok(&out), jars("target/c"));
    let g = vex("7 after that build");
    println!("ROW out of sync: 1={a} 2={b} 3={c} 4={d} 5={e} 6={f} 7={g}");
    // Who asked Maven for the base release again: the poms of the local
    // repository that name the artifact.
    fn poms(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                poms(&p, out);
            } else if p.extension().is_some_and(|x| x == "pom") {
                out.push(p);
            }
        }
    }
    let mut all = Vec::new();
    poms(&m2, &mut all);
    all.sort();
    for p in all {
        let text = std::fs::read_to_string(&p).unwrap_or_default();
        if text.contains("<artifactId>commons-text</artifactId>") && !p.to_string_lossy().contains("/commons-text/") {
            let at = text.find("<artifactId>commons-text</artifactId>").unwrap();
            let tail: String = text[at..].chars().take(120).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ");
            println!("ROW names commons-text: {} :: {tail}", p.strip_prefix(&m2).unwrap().display());
        }
    }
    let (code, env, _) = socket(&proj, &m2, &["vendor", "--revert", "--json", "--cwd", &cwd]);
    println!("ROW vendor --revert: exit={code:?} status={}", env["status"]);
}

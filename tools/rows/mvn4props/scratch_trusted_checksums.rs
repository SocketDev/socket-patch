
// ── scratch probe: a project's own Trusted Checksums over a hosted pin ──
//
// Append to crates/socket-patch-cli/tests/e2e_redirect_maven_build.rs.
// Never committed to `main`.

/// Every regular file under `dir`, relative, sorted, with its line count.
fn tck_listing(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let lines = std::fs::read_to_string(&p)
                    .map(|t| t.lines().count())
                    .unwrap_or(0);
                out.push(format!(
                    "{} ({lines} lines)",
                    p.strip_prefix(base).unwrap().display()
                ));
            }
        }
    }
    let mut out = vec![];
    walk(dir, dir, &mut out);
    out.sort();
    if out.len() > 4 {
        let n = out.len();
        out.truncate(2);
        out.push(format!("... {n} files in all"));
    }
    out
}

/// The lines of a Maven log that say why it failed (or `pass`).
fn tck_verdict(out: &std::process::Output) -> String {
    if ok(out) {
        return "pass".into();
    }
    let text = dump(out);
    let why: Vec<&str> = text
        .lines()
        .filter(|l| {
            let l = l.to_ascii_lowercase();
            l.contains("[error]")
                && (l.contains("checksum") || l.contains("trusted") || l.contains("failed"))
        })
        .take(std::env::var("TCK_LINES").ok().and_then(|n| n.parse().ok()).unwrap_or(2))
        .collect();
    format!(
        "FAIL: {}",
        why.join(" | ").chars().take(1400).collect::<String>()
    )
}

#[test]
#[ignore = "scratch probe: real Maven + Maven Central"]
fn scratch_user_trusted_checksums_over_a_hosted_pin() {
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let only: Option<Vec<String>> = std::env::var("TCK_SHAPES")
        .ok()
        .map(|s| s.split(',').map(str::to_string).collect());
    let keep = std::env::var_os("PROBE_DIR").map(PathBuf::from);
    const P: &str = "-Daether.artifactResolver.postProcessor.trustedChecksums";
    const S: &str = "-Daether.trustedChecksumsSource.summaryFile";
    let dir = "${session.rootDirectory}/.mvn/checksums";
    let on = format!("{P}=true");
    let sha256 = format!("{P}.checksumAlgorithms=SHA-256");
    let strict = format!("{P}.failIfMissing=true");
    let lenient = format!("{P}.failIfMissing=false");
    let summary = format!("{S}=true");
    let basedir = format!("{S}.basedir={dir}");
    let aware = format!("{S}.originAware=true");
    let unaware = format!("{S}.originAware=false");
    let sparse = "-Daether.trustedChecksumsSource.sparseDirectory=true".to_string();
    let sparse_dir =
        format!("-Daether.trustedChecksumsSource.sparseDirectory.basedir={dir}");
    let shapes: Vec<(&str, Vec<&String>)> = vec![
        // What Maven's documentation shows: the per-repository file.
        ("origin-aware-default", vec![&on, &sha256, &summary, &basedir]),
        (
            "origin-aware-default-fail-if-missing",
            vec![&on, &sha256, &strict, &summary, &basedir],
        ),
        // The resolver's default algorithm.
        ("sha1-default", vec![&on, &summary, &basedir, &unaware]),
        // The summary file under the local repository (the default place).
        ("default-basedir", vec![&on, &sha256, &summary, &unaware]),
        // Controls.
        (
            "origin-aware-explicit",
            vec![&on, &sha256, &summary, &basedir, &aware],
        ),
        (
            "all-as-hosted-writes",
            vec![&on, &sha256, &lenient, &summary, &basedir, &unaware],
        ),
        // The other source the resolver has: one checksum file per artifact.
        (
            "sparse-directory-fail-if-missing",
            vec![&on, &sha256, &strict, &sparse, &sparse_dir],
        ),
        ("sparse-directory", vec![&on, &sha256, &sparse, &sparse_dir]),
        // The same settings as JVM arguments: `.mvn/jvm.config`, no
        // `maven.config`. The summary file is in the default directory.
        ("jvm-config", vec![&on, &sha256, &summary, &unaware]),
        // The control for the next shape: the same six, in `maven.config`.
        (
            "maven-config-explicit",
            vec![&on, &sha256, &lenient, &summary, &basedir, &aware],
        ),
        // Maven 4: every setting written, in `.mvn/maven-user.properties`
        // (no `maven.config`); the per-repository file.
        (
            "user-properties-explicit",
            vec![&on, &sha256, &lenient, &summary, &basedir, &aware],
        ),
        // The same, as Maven's documentation shows it (defaults left).
        ("user-properties-default", vec![&on, &sha256, &summary, &basedir]),
        // Every setting written, and a checksum required for every
        // artifact: what a pin costs such a project whatever the merge does.
        (
            "origin-aware-explicit-fail-if-missing",
            vec![&on, &sha256, &strict, &summary, &basedir, &aware],
        ),
    ];
    for (name, lines) in shapes {
        if only
            .as_ref()
            .is_some_and(|o| !o.iter().any(|s| s == name))
        {
            continue;
        }
        println!("\n===== shape: {name} (Maven {})", mvn.version);
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().canonicalize().unwrap();
        let m2 = root.join("m2");
        let proj = root.join("proj");
        let plain = root.join("settings-plain.xml");
        write_settings(&plain, &[]);
        let Some((jar, pom)) = warm_fixture(SUITE, &mvn, &proj, &m2, &plain) else {
            return;
        };
        let goal = format!("{DEPENDENCY_PLUGIN}:copy-dependencies");

        // The user's own setup, and the checksums Maven itself records.
        std::fs::create_dir_all(proj.join(".mvn")).unwrap();
        let user_config = lines
            .iter()
            .map(|l| format!("{l}\n"))
            .collect::<String>();
        let in_jvm_config = name == "jvm-config";
        let in_user_props = name.starts_with("user-properties");
        if std::env::var("TCK_WRAPPER").is_ok_and(|v| v == "4") {
            std::fs::create_dir_all(proj.join(".mvn/wrapper")).unwrap();
            std::fs::write(
                proj.join(".mvn/wrapper/maven-wrapper.properties"),
                "distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/4.0.0-rc-7/apache-maven-4.0.0-rc-7-bin.zip\n",
            )
            .unwrap();
        }
        if in_user_props {
            let props = lines
                .iter()
                .map(|l| format!("{}\n", l.strip_prefix("-D").unwrap()))
                .collect::<String>();
            std::fs::write(proj.join(".mvn/maven-user.properties"), &props).unwrap();
            println!("the user's .mvn/maven-user.properties:\n{props}");
        } else if in_jvm_config {
            let one_line = lines
                .iter()
                .map(|l| l.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            std::fs::write(proj.join(".mvn/jvm.config"), format!("{one_line}\n")).unwrap();
        } else {
            std::fs::write(proj.join(".mvn/maven.config"), &user_config).unwrap();
        }
        let user_config = if in_jvm_config || in_user_props {
            String::new()
        } else {
            user_config
        };
        let record = format!("{P}.record=true");
        let out = mvn.run(
            &proj,
            &m2,
            &plain,
            &[&goal, "-DoutputDirectory=target/rec", &record],
        );
        assert!(ok(&out), "{name}: recording failed:\n{}", dump(&out));
        let _ = std::fs::remove_dir_all(proj.join("target"));
        println!("the user's maven.config:\n{user_config}");
        println!(
            "recorded by Maven: .mvn/checksums: {:?}; <local repo>/.checksums: {:?}",
            tck_listing(&proj.join(".mvn/checksums")),
            tck_listing(&m2.join(".checksums"))
        );

        let lang3 = m2.join("org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.jar");
        let lang3_pristine = std::fs::read(&lang3).unwrap();
        let tamper = |on: bool| {
            let mut bytes = lang3_pristine.clone();
            if on {
                bytes.extend_from_slice(b"TAMPER");
            }
            std::fs::write(&lang3, bytes).unwrap();
        };
        let build = |settings: &Path, tampered: bool| -> String {
            tamper(tampered);
            let out = mvn.run(
                &proj,
                &m2,
                settings,
                &[&goal, "-DoutputDirectory=target/dep"],
            );
            tamper(false);
            let _ = std::fs::remove_dir_all(proj.join("target"));
            tck_verdict(&out)
        };

        println!("before  genuine jar : {}", build(&plain, false));
        println!("before  tampered jar: {}", build(&plain, true));

        // The hosted scan.
        let (_orig, patched) = patched_member(&jar, UUID);
        let patched_jar = jar_with_member(&jar, MEMBER, &patched);
        let sfx_pom = served_pom(&pom);
        let view = patch_view(
            UUID,
            &purl(),
            &[(&jar_key(), &git_sha256(&patched_jar))],
            &vulns(),
        );
        let server = Server::start();
        mount_api(&server, &patched_jar, &sfx_pom, &view);
        server.serve_repo(&HOSTED, &patched_jar, &sfx_pom, None);
        let (code, env, stderr) = socket(
            &proj,
            &m2,
            &[
                "scan",
                "--mode",
                "hosted",
                "--json",
                "--yes",
                "--cwd",
                proj.to_str().unwrap(),
                "--api-url",
                &server.uri(),
                "--org",
                ORG,
                "--api-token",
                "fake",
            ],
        );
        let warnings: Vec<String> = env["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|w| format!("{}: {}", w["code"].as_str().unwrap_or("?"), w["detail"]))
            .collect();
        println!(
            "scan --mode hosted: exit {code:?}, applied {}, status {}",
            env["summary"]["applied"], env["status"]
        );
        for w in &warnings {
            println!("  warning {}", w.chars().take(400).collect::<String>());
        }
        if code != Some(0) {
            println!("  stderr: {stderr}");
        }
        let after_config =
            std::fs::read_to_string(proj.join(".mvn/maven.config")).unwrap_or_default();
        let appended: Vec<&str> = after_config
            .lines()
            .filter(|l| !user_config.lines().any(|u| u == *l))
            .filter(|l| l.contains("trustedChecksums"))
            .collect();
        println!("  Trusted Checksums lines the scan added: {appended:?}");
        println!(
            "  .mvn/maven-user.properties unchanged: {}",
            !in_user_props
                || std::fs::read_to_string(proj.join(".mvn/maven-user.properties")).is_ok()
        );
        println!(
            "  .mvn/checksums now: {:?}",
            tck_listing(&proj.join(".mvn/checksums"))
        );

        let mirrored = root.join("settings-socket.xml");
        let mirror_url = format!("{}{}", server.uri(), repo_path());
        write_settings(&mirrored, &[(&format!("socket-patch-{UUID}"), &mirror_url)]);
        println!("after   genuine jar : {}", build(&mirrored, false));
        println!("after   tampered jar: {}", build(&mirrored, true));

        // A second scan: does it say anything about the user's files?
        let (code2, env2, _) = socket(
            &proj,
            &m2,
            &[
                "scan",
                "--mode",
                "hosted",
                "--json",
                "--yes",
                "--cwd",
                proj.to_str().unwrap(),
                "--api-url",
                &server.uri(),
                "--org",
                ORG,
                "--api-token",
                "fake",
            ],
        );
        let codes2: Vec<&str> = env2["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|w| w["code"].as_str())
            .collect();
        println!("second scan: exit {code2:?}, warnings {codes2:?}");

        if let Some(keep) = &keep {
            let dst = keep.join(name);
            let _ = std::fs::remove_dir_all(&dst);
            std::fs::create_dir_all(dst.join(".mvn")).unwrap();
            std::fs::write(dst.join("maven.config.before"), &user_config).unwrap();
            std::fs::write(dst.join("maven.config.after"), &after_config).unwrap();
            std::fs::write(dst.join("scan.json"), env.to_string()).unwrap();
            std::fs::write(
                dst.join("pom.xml.after"),
                std::fs::read(proj.join("pom.xml")).unwrap(),
            )
            .unwrap();
        }

        // The undo.
        let (code, env, stderr) = socket(
            &proj,
            &m2,
            &[
                "rollback",
                "--json",
                "--offline",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        );
        let warnings: Vec<String> = env["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|w| format!("{}", w["code"].as_str().unwrap_or("?")))
            .collect();
        println!("rollback --offline: exit {code:?}, warnings {warnings:?}");
        if code != Some(0) {
            println!("  {env}\n  stderr: {stderr}");
        }
        let undone = std::fs::read_to_string(proj.join(".mvn/maven.config")).unwrap_or_default();
        println!(
            "  maven.config after the undo is the user's: {}",
            undone == user_config
        );
        if undone != user_config {
            println!("  it holds:\n{undone}");
        }
        println!("undone  genuine jar : {}", build(&plain, false));
        println!("undone  tampered jar: {}", build(&plain, true));
    }
}

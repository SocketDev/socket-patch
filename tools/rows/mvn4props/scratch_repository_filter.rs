
// ── scratch probe: a project's own repository prefix filter over a hosted pin ──
#[test]
#[ignore = "scratch probe: real Maven + Maven Central"]
fn scratch_user_repository_filter_over_a_hosted_pin() {
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let only: Option<Vec<String>> = std::env::var("RRF_SHAPES")
        .ok()
        .map(|s| s.split(',').map(str::to_string).collect());
    const F: &str = "aether.remoteRepositoryFilter.prefixes";
    let settings_lines = [
        format!("{F}=true"),
        format!("{F}.basedir=${{session.rootDirectory}}/.mvn/rrf"),
    ];
    for name in ["maven-config", "user-properties"] {
        if only.as_ref().is_some_and(|o| !o.iter().any(|s| s == name)) {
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
        std::fs::create_dir_all(proj.join(".mvn/rrf")).unwrap();
        if std::env::var("TCK_WRAPPER").is_ok_and(|v| v == "4") {
            std::fs::create_dir_all(proj.join(".mvn/wrapper")).unwrap();
            std::fs::write(
                proj.join(".mvn/wrapper/maven-wrapper.properties"),
                "distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/4.0.0-rc-7/apache-maven-4.0.0-rc-7-bin.zip\n",
            )
            .unwrap();
        }
        // The project's own filter: Central may serve commons-text only.
        // Every artifact directory the warmed local repository holds,
        // but commons-lang3.
        fn artifact_dirs(base: &Path, dir: &Path, out: &mut std::collections::BTreeSet<String>) {
            let Ok(rd) = std::fs::read_dir(dir) else {
                return;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    artifact_dirs(base, &p, out);
                } else if p.extension().is_some_and(|x| x == "pom") {
                    let artifact = p.parent().unwrap().parent().unwrap();
                    out.insert(format!(
                        "/{}/",
                        artifact.strip_prefix(base).unwrap().display()
                    ));
                }
            }
        }
        let mut allowed = std::collections::BTreeSet::new();
        artifact_dirs(&m2, &m2, &mut allowed);
        allowed.retain(|p| !p.contains("commons-lang3"));
        println!("the project's prefixes-central.txt: {} prefixes, none for commons-lang3", allowed.len());
        std::fs::write(
            proj.join(".mvn/rrf/prefixes-central.txt"),
            format!(
                "## repository-prefixes/2.0\n{}\n",
                allowed.into_iter().collect::<Vec<_>>().join("\n")
            ),
        )
        .unwrap();
        let user_config = if name == "maven-config" {
            let text: String = settings_lines.iter().map(|l| format!("-D{l}\n")).collect();
            std::fs::write(proj.join(".mvn/maven.config"), &text).unwrap();
            text
        } else {
            let text: String = settings_lines.iter().map(|l| format!("{l}\n")).collect();
            std::fs::write(proj.join(".mvn/maven-user.properties"), &text).unwrap();
            println!("the user's .mvn/maven-user.properties:\n{text}");
            String::new()
        };
        println!("the user's maven.config:\n{user_config}");
        let lang3_dir = m2.join("org/apache/commons/commons-lang3/3.12.0");
        // A build that has to fetch commons-lang3 3.12.0 from Central again.
        let build = |settings: &Path| -> String {
            let _ = std::fs::remove_dir_all(&lang3_dir);
            let out = mvn.run(&proj, &m2, settings, &[&goal, "-DoutputDirectory=target/dep"]);
            let _ = std::fs::remove_dir_all(proj.join("target"));
            if ok(&out) {
                return format!(
                    "pass (commons-lang3 fetched: {})",
                    lang3_dir.join("commons-lang3-3.12.0.jar").is_file()
                );
            }
            let text = dump(&out);
            let why: Vec<&str> = text
                .lines()
                .filter(|l| l.contains("[ERROR]"))
                .filter(|l| {
                    let l = l.to_ascii_lowercase();
                    l.contains("prefix") || l.contains("filter") || l.contains("not allowed") || l.contains("failed")
                })
                .take(2)
                .collect();
            format!("FAIL: {}", why.join(" | ").chars().take(700).collect::<String>())
        };
        println!("before  : {}", build(&plain));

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
        let scan_args = [
            "scan", "--mode", "hosted", "--json", "--yes", "--cwd", proj.to_str().unwrap(),
            "--api-url", &server.uri(), "--org", ORG, "--api-token", "fake",
        ];
        let (code, env, stderr) = socket(&proj, &m2, &scan_args);
        println!(
            "scan --mode hosted: exit {code:?}, applied {}, status {}",
            env["summary"]["applied"], env["status"]
        );
        for w in env["warnings"].as_array().into_iter().flatten() {
            println!(
                "  warning {}: {}",
                w["code"].as_str().unwrap_or("?"),
                w["detail"].to_string().chars().take(330).collect::<String>()
            );
        }
        if code != Some(0) {
            println!("  stderr: {stderr}");
        }
        let after_config =
            std::fs::read_to_string(proj.join(".mvn/maven.config")).unwrap_or_default();
        let appended: Vec<&str> = after_config
            .lines()
            .filter(|l| !user_config.lines().any(|u| u == *l))
            .filter(|l| l.contains("remoteRepositoryFilter"))
            .collect();
        println!("  repository filter lines the scan added: {appended:?}");
        let mirrored = root.join("settings-socket.xml");
        let mirror_url = format!("{}{}", server.uri(), repo_path());
        write_settings(&mirrored, &[(&format!("socket-patch-{UUID}"), &mirror_url)]);
        println!("after   : {}", build(&mirrored));
        let (code, env, _stderr) = socket(
            &proj,
            &m2,
            &["rollback", "--json", "--offline", "--cwd", proj.to_str().unwrap()],
        );
        let warnings: Vec<&str> = env["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|w| w["code"].as_str())
            .collect();
        println!("rollback --offline: exit {code:?}, warnings {warnings:?}");
        let undone = std::fs::read_to_string(proj.join(".mvn/maven.config")).unwrap_or_default();
        println!("  maven.config after the undo is the user's: {}", undone == user_config);
        println!("undone  : {}", build(&plain));
    }
}

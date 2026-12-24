
    // Scratch row for the `mediation` module of
    // `crates/socket-patch-cli/tests/e2e_redirect_maven_build.rs`: drop the
    // file's last `}` and append this file (it ends with that brace).
    //
    //   <test binary> scratch_reinstall_note_after_a_hosted_maven_rollback --ignored --nocapture
    //
    // What `rollback` says of installed trees after a hosted Maven pin, and
    // what the next build takes, offline, with no step in between.
    #[test]
    #[ignore = "scratch"]
    fn scratch_reinstall_note_after_a_hosted_maven_rollback() {
        use fixture::Property;
        let Some(mvn) = Mvn::detect(SUITE) else {
            return;
        };
        let bench = Bench::new();
        let proj = bench.root.join("note");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(
            proj.join("pom.xml"),
            fixture::property_pom(Property::Own, &bench.server),
        )
        .unwrap();
        let Some(before) =
            fixture::resolve(SUITE, &mvn, &proj, &bench.m2, &bench.plain, "target/before")
        else {
            return;
        };
        let base_jar = fixture::victim_jar_name(fixture::BASE);
        let patched_jar = fixture::victim_jar_name(&bench.suffixed);
        let upstream_bytes = before.get(&base_jar).cloned().unwrap();
        let (code, env, stderr) = bench.scan(&proj);
        println!("scan: exit {code:?} applied {}", env["summary"]["applied"]);
        assert_eq!(code, Some(0), "{env}\n{stderr}");
        let after =
            fixture::resolve_warm(&mvn, &proj, &bench.m2, &bench.mirrored, "target/after", &[]);
        println!(
            "build after the scan: holds {patched_jar}: {}, holds {base_jar}: {}",
            after.contains_key(&patched_jar),
            after.contains_key(&base_jar)
        );
        let versions = |m2: &Path| -> Vec<String> {
            let mut found = Vec::new();
            let mut stack = vec![m2.to_path_buf()];
            while let Some(dir) = stack.pop() {
                for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.extension().is_some_and(|x| x == "jar")
                        && p.file_name()
                            .is_some_and(|n| n.to_string_lossy().starts_with("victim-"))
                    {
                        let bytes = std::fs::read(&p).unwrap();
                        found.push(format!(
                            "{} ({})",
                            p.strip_prefix(m2).unwrap().display(),
                            if bytes == upstream_bytes {
                                "upstream bytes"
                            } else if bytes == bench.patched_jar {
                                "patched bytes"
                            } else {
                                "other bytes"
                            }
                        ));
                    }
                }
            }
            found.sort();
            found
        };
        println!("local repository before the rollback: {:#?}", versions(&bench.m2));
        for json in [true, false] {
            let mut cmd = hermetic::command(&binary());
            hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv]);
            let mut args = vec!["rollback", "--offline", "--cwd", proj.to_str().unwrap()];
            if json {
                args.extend(["--json", "--dry-run"]);
            }
            let out = cmd
                .args(&args)
                .current_dir(&proj)
                .env("MAVEN_REPO_LOCAL", &bench.m2)
                .env_remove("M2_HOME")
                .env_remove("MAVEN_HOME")
                .output()
                .unwrap();
            println!("{}: exit {:?}", args.join(" "), out.status.code());
            let stdout = String::from_utf8_lossy(&out.stdout);
            if json {
                let env: serde_json::Value = serde_json::from_str(&stdout).unwrap();
                println!("    warnings: {}", env["warnings"]);
            } else {
                for line in stdout
                    .lines()
                    .chain(String::from_utf8_lossy(&out.stderr).lines())
                {
                    if !line.trim().is_empty() {
                        println!("    | {line}");
                    }
                }
            }
        }
        println!("local repository after the rollback: {:#?}", versions(&bench.m2));
        let offline = fixture::resolve_warm(
            &mvn,
            &proj,
            &bench.m2,
            &bench.plain,
            "target/offline",
            &["-o"],
        );
        println!(
            "mvn -o right after the rollback: holds {base_jar} with upstream bytes: {}, holds {patched_jar}: {}",
            offline.get(&base_jar) == Some(&upstream_bytes),
            offline.contains_key(&patched_jar)
        );
    }
}

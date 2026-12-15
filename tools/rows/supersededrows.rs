// Rows for #2884 (L791, L792): an agent-mode record of patch A, then a hosted
// pin of patch B of the same release. Not a crate: two tests to append to
// suites of the main repository, run, and remove.
//
// Cargo: append the first test to crates/socket-patch-cli/tests/mode_migration_cargo.rs
//   cargo test -p socket-patch-cli --test mode_migration_cargo scratch_l791 -- --nocapture --test-threads=1
// Maven: append the second to crates/socket-patch-cli/tests/e2e_redirect_maven_build.rs
//   cargo test -p socket-patch-cli --test e2e_redirect_maven_build scratch_l792 -- --ignored --nocapture --test-threads=1
// SCRATCH_ROWS=rollback,remove narrows the rows. Each prints `ROW [...]` lines.
// Another binary (an older main): copy it over target/debug/socket-patch and
// start the built test binary under target/debug/deps/ from crates/socket-patch-cli.

/// SCRATCH (L791, never committed): agent mode patches the shared registry
/// cache copy under patch A; a hosted run then pins patch B of the same
/// release. What is left of record A, its blobs and the cache copy.
#[tokio::test(flavor = "multi_thread")]
async fn scratch_l791_hosted_pin_of_a_newer_patch_over_an_agent_cargo_record() {
    let rows: Vec<String> = std::env::var("SCRATCH_ROWS")
        .unwrap_or_else(|_| "rollback,rollback-purl,remove,repair,prune,none,same-patch".into())
        .split(',')
        .map(str::to_string)
        .collect();
    for follow in rows.iter().map(String::as_str) {
        let tmp = tempfile::tempdir().unwrap();
        let Some((proj, cargo_home, version, crate_dir)) = stage_fixture(tmp.path()) else {
            panic!("no fixture");
        };
        let purl = format!("pkg:cargo/{DEP}@{version}");
        let lib = crate_dir.join("src/lib.rs");
        let orig = std::fs::read(&lib).unwrap();
        let patched_a: Vec<u8> = [orig.as_slice(), PATCH_SUFFIX.as_bytes()].concat();
        let patched_b: Vec<u8> = [
            orig.as_slice(),
            b"\n/// Patch B marker.\npub fn socket_patched_b() -> u32 { 2 }\n".as_slice(),
        ]
        .concat();
        let state = |lib: &Path| {
            let now = std::fs::read(lib).unwrap();
            if now == orig {
                "ORIGINAL"
            } else if now == patched_a {
                "PATCHED-A"
            } else if now == patched_b {
                "PATCHED-B"
            } else {
                "OTHER"
            }
        };
        let blobs = |proj: &Path| {
            let mut names: Vec<String> = std::fs::read_dir(proj.join(".socket/blobs"))
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .map(|e| e.file_name().to_string_lossy()[..8].to_string())
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            names
        };
        let record = |proj: &Path| {
            std::fs::read_to_string(proj.join(".socket/manifest.json"))
                .map(|m| {
                    if m.contains(UUID_V) {
                        "record A kept"
                    } else {
                        "record A GONE"
                    }
                })
                .unwrap_or("no manifest")
        };

        // Agent mode: record A (UUID_V), both blobs, the cache copy patched.
        stage_patch(&proj, &purl, &orig, &patched_a);
        std::fs::write(proj.join(".socket/blobs").join(git_sha256(&orig)), &orig).unwrap();
        let (code, stdout, stderr) = run_socket(&proj, &["apply", "--offline"], &cargo_home);
        assert_eq!(code, 0, "apply failed: {stdout}\n{stderr}");
        println!(
            "ROW [{follow}] after agent apply: exit={code} copy={} {} blobs={:?}",
            state(&lib),
            record(&proj),
            blobs(&proj)
        );

        // Hosted mode pins patch B (UUID_H) of the same release.
        let lock_pristine = std::fs::read(proj.join("Cargo.lock")).unwrap();
        let server = MockServer::start().await;
        let index =
            mount_crates_index(&server, &version, &String::from_utf8_lossy(&lock_pristine)).await;
        let crate_bytes =
            build_patched_crate(&tmp.path().join("stage"), &crate_dir, &version, &patched_b);
        if follow == "same-patch" {
            // Control: the hosted pin names the patch the record names.
            let same =
                build_patched_crate(&tmp.path().join("stage-a"), &crate_dir, &version, &patched_a);
            mount_patch_mocks(&server, UUID_V, &purl, &version, &same, &orig, &patched_a).await;
        } else {
            mount_hosted_mocks(&server, &purl, &version, &crate_bytes, &orig, &patched_b).await;
        }
        let uri = server.uri();
        let hosted_args = [
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            &uri,
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            &uri,
        ];
        let get_args = [
            "get",
            purl.as_str(),
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            &uri,
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            &uri,
        ];
        // `get-rollback`: the pin lands through `get <purl> --mode hosted`.
        let (code, stdout, stderr) = if follow.starts_with("get") {
            run_socket(&proj, &get_args, &cargo_home)
        } else {
            run_socket(&proj, &hosted_args, &cargo_home)
        };
        let env: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_default();
        let warnings: Vec<String> = env["warnings"]
            .as_array()
            .map(|w| {
                w.iter()
                    .map(|w| {
                        format!(
                            "{}: {}",
                            w["code"].as_str().unwrap_or("?"),
                            w["detail"].as_str().unwrap_or("?")
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        println!(
            "ROW [{follow}] after the hosted pin: exit={code} status={} pinned={} copy={} {} blobs={:?}",
            env["status"],
            hosted_pinned(&env),
            state(&lib),
            record(&proj),
            blobs(&proj)
        );
        for w in &warnings {
            println!("ROW [{follow}]   warning {w}");
        }
        if code != 0 || env.is_null() {
            println!("ROW [{follow}]   stdout={stdout}\nstderr={stderr}");
        }
        println!(
            "ROW [{follow}]   manifest={}",
            std::fs::read_to_string(proj.join(".socket/manifest.json"))
                .unwrap_or_default()
                .replace('\n', " ")
                .chars()
                .take(300)
                .collect::<String>()
        );

        let online = [
            "--api-url",
            uri.as_str(),
            "--org",
            ORG,
            "--api-token",
            "fake",
            "--patch-server-url",
            uri.as_str(),
        ];
        let head: Vec<&str> = match follow {
            "rollback" | "same-patch" | "get-rollback" => vec!["rollback", "--yes", "--json"],
            "rollback-purl" => vec!["rollback", purl.as_str(), "--yes", "--json"],
            "remove" => vec!["remove", purl.as_str(), "--yes", "--json"],
            "repair" => vec!["repair", "--json"],
            "prune" => vec!["scan", "--mode", "hosted", "--prune", "--yes", "--json"],
            _ => vec![],
        };
        let step: Vec<&str> = if head.is_empty() {
            vec![]
        } else {
            head.iter().copied().chain(online).collect()
        };
        if !step.is_empty() {
            let (code, stdout, stderr) = run_socket_env(
                &proj,
                &step,
                &cargo_home,
                &[("SOCKET_CRATES_INDEX", index.as_str())],
            );
            println!(
                "ROW [{follow}] after `{}`: exit={code} copy={} {} blobs={:?}",
                step.join(" ").replace(&uri, "<api>").replace(&purl, "<purl>"),
                state(&lib),
                record(&proj),
                blobs(&proj)
            );
            println!(
                "ROW [{follow}]   stdout={}",
                stdout.replace('\n', " ").chars().take(1500).collect::<String>()
            );
            println!(
                "ROW [{follow}]   stderr={}",
                stderr.replace('\n', " ").chars().take(600).collect::<String>()
            );
        }

        // A sibling project on the same machine (the same CARGO_HOME) that
        // depends on the crates.io release: which source does it compile?
        let sib = tmp.path().join("sibling");
        std::fs::create_dir_all(sib.join("src")).unwrap();
        std::fs::write(
            sib.join("Cargo.toml"),
            format!(
                "[package]\nname = \"sibling\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n{DEP} = \"={version}\"\n"
            ),
        )
        .unwrap();
        std::fs::write(
            sib.join("src/main.rs"),
            "fn main() { println!(\"marker {}\", cfg_if::socket_patched()); }\n",
        )
        .unwrap();
        let out = cargo(&sib, &["run", "-q", "--offline"], &cargo_home);
        println!(
            "ROW [{follow}] sibling project (crates.io {DEP} ={version}) calling patch A's function: build {} stdout={:?}",
            if out.status.success() { "OK" } else { "fails" },
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }
}

/// SCRATCH (L792, never committed): agent mode patches a file of the
/// release in the shared local repository under patch A; a hosted run then
/// pins patch B of the same release. What is left of record A and the file.
#[test]
#[ignore = "scratch"]
fn scratch_l792_hosted_pin_of_a_newer_patch_over_an_agent_maven_record() {
    const UUID_A: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let rows = std::env::var("SCRATCH_ROWS").unwrap_or_else(|_| "rollback,remove,none".into());
    for follow in rows.split(',') {
        let Some(mvn) = Mvn::detect(SUITE) else {
            panic!("no mvn");
        };
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().canonicalize().unwrap();
        let m2 = root.join("m2");
        let proj = root.join("proj");
        let plain = root.join("settings-plain.xml");
        write_settings(&plain, &[]);
        let Some((jar, pom)) = warm_fixture(SUITE, &mvn, &proj, &m2, &plain) else {
            panic!("no fixture");
        };
        let pom_leaf = format!("{ARTIFACT}-{VERSION}.pom");
        let member_key = format!("package/{pom_leaf}");
        let cached = repo_dir(&m2, VERSION).join(&pom_leaf);
        let orig_member = std::fs::read(&cached).unwrap();
        let patched_a: Vec<u8> = [orig_member.as_slice(), b"<!-- patch A -->\n".as_slice()].concat();
        let state = |cached: &Path| {
            let now = std::fs::read(cached).unwrap();
            if now == orig_member {
                "ORIGINAL"
            } else if now == patched_a {
                "PATCHED-A"
            } else {
                "OTHER"
            }
        };
        let record = |proj: &Path| {
            std::fs::read_to_string(proj.join(".socket/manifest.json"))
                .map(|m| {
                    if m.contains(UUID_A) {
                        "record A kept"
                    } else {
                        "record A GONE"
                    }
                })
                .unwrap_or("no manifest")
        };
        let blobs = |proj: &Path| {
            std::fs::read_dir(proj.join(".socket/blobs"))
                .map(|rd| rd.count())
                .unwrap_or(0)
        };

        // Agent mode: record A over a jar member, both blobs.
        let manifest = serde_json::json!({ "patches": { purl(): {
            "uuid": UUID_A,
            "exportedAt": "2026-01-01T00:00:00Z",
            "files": { member_key.as_str(): {
                "beforeHash": git_sha256(&orig_member),
                "afterHash": git_sha256(&patched_a),
            } },
            "vulnerabilities": { GHSA: {
                "cves": [CVE], "summary": "s", "severity": "high", "description": "d"
            } },
            "description": "agent record", "license": "MIT", "tier": "free",
        } } });
        std::fs::create_dir_all(proj.join(".socket/blobs")).unwrap();
        std::fs::write(
            proj.join(".socket/manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        for bytes in [&orig_member, &patched_a] {
            std::fs::write(proj.join(".socket/blobs").join(git_sha256(bytes)), bytes).unwrap();
        }
        let (code, env, stderr) = socket(
            &proj,
            &m2,
            &["apply", "--json", "--offline", "--cwd", proj.to_str().unwrap()],
        );
        println!(
            "ROW [{follow}] after agent apply: exit={code:?} status={} pom={} {} blobs={}",
            env["status"],
            state(&cached),
            record(&proj),
            blobs(&proj)
        );
        if code != Some(0) {
            println!("ROW [{follow}]   {env}\n{stderr}");
        }

        // Hosted mode pins patch B (UUID).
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
        let uri = server.uri();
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
                &uri,
                "--org",
                ORG,
                "--api-token",
                "fake",
            ],
        );
        println!(
            "ROW [{follow}] after scan --mode hosted: exit={code:?} status={} applied={} pom={} {} blobs={}",
            env["status"],
            env["summary"]["applied"],
            state(&cached),
            record(&proj),
            blobs(&proj)
        );
        for w in env["warnings"].as_array().into_iter().flatten() {
            println!(
                "ROW [{follow}]   warning {}: {}",
                w["code"].as_str().unwrap_or("?"),
                w["detail"].as_str().unwrap_or("?").chars().take(400).collect::<String>()
            );
        }
        if code != Some(0) {
            println!("ROW [{follow}]   {env}\n{stderr}");
        }

        let purl = purl();
        let step: Vec<&str> = match follow {
            "rollback" => vec!["rollback", "--json", "--offline", "--yes"],
            "remove" => vec!["remove", purl.as_str(), "--json", "--offline", "--yes"],
            _ => vec![],
        };
        if !step.is_empty() {
            let args: Vec<&str> = step
                .iter()
                .copied()
                .chain(["--cwd", proj.to_str().unwrap()])
                .collect();
            let (code, env, stderr) = socket(&proj, &m2, &args);
            println!(
                "ROW [{follow}] after `{}`: exit={code:?} status={} pom={} {} blobs={}",
                step.join(" "),
                env["status"],
                state(&cached),
                record(&proj),
                blobs(&proj)
            );
            println!(
                "ROW [{follow}]   events={} warnings={} gc={}",
                env["events"], env["warnings"], env["gc"]
            );
            let _ = stderr;
        }
    }
}

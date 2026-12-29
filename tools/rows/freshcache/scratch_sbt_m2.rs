// ── scratch rows (never committed) ──────────────────────────────────────
fn scratch_line(label: &str, code: i32, env: &Value) {
    let events: Vec<String> = env["events"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|e| {
                    format!(
                        "{}/{}",
                        e["action"].as_str().unwrap_or("?"),
                        e["errorCode"].as_str().unwrap_or("-")
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let mut warnings = codes_in(&env["warnings"]);
    warnings.extend(codes_in(&env["vex"]["warnings"]));
    println!(
        "    {label}: exit {code} status {} events {events:?} warnings {warnings:?}",
        env["status"]
    );
}

#[test]
#[ignore]
fn zz_scratch_sbt_m2_rows() {
    // (name, build.sbt extra, m2 copy, coursier copy)
    let rows: &[(&str, &str, Option<&[u8]>, Option<&[u8]>)] = &[
        ("sbt, no Resolver.mavenLocal; m2 pristine; Coursier cold", "", Some(ORIGINAL), None),
        ("sbt, no Resolver.mavenLocal; m2 PATCHED; Coursier cold", "", Some(PATCHED), None),
        ("sbt, no Resolver.mavenLocal; m2 PATCHED; Coursier pristine", "", Some(PATCHED), Some(ORIGINAL)),
        ("sbt, no Resolver.mavenLocal; no m2; Coursier cold", "", None, None),
        ("sbt, Resolver.mavenLocal; m2 pristine; Coursier cold", "resolvers += Resolver.mavenLocal\n", Some(ORIGINAL), None),
    ];
    for (name, extra, m2_bytes, coursier_bytes) in rows {
        let fx = fixture();
        if !extra.is_empty() {
            let build = fx.project.join("build.sbt");
            let mut text = std::fs::read_to_string(&build).unwrap();
            text.push_str(extra);
            std::fs::write(&build, text).unwrap();
        }
        let m2 = fx.home.m2().join("org/slf4j/slf4j-api/1.7.36");
        if let Some(bytes) = m2_bytes {
            std::fs::create_dir_all(&m2).unwrap();
            std::fs::write(m2.join(JAR), bytes).unwrap();
            std::fs::write(m2.join("slf4j-api-1.7.36.pom"), SLF4J.pom()).unwrap();
        }
        let coursier = coursier_bytes
            .map(|bytes| write_coursier_artifact(&fx.home.coursier_cache(), CENTRAL, SLF4J, bytes));
        stage_manifest(&fx.project, SLF4J);
        let manifest_path = fx.project.join(".socket/manifest.json");
        let mut manifest: Value =
            serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        manifest["patches"][SLF4J.purl()]["vulnerabilities"] = serde_json::json!({
            "GHSA-5b7a-0000-0001": { "cves": ["CVE-2026-0001"], "summary": "s", "severity": "high", "description": "d" }
        });
        std::fs::write(&manifest_path, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
        println!("== {name}");
        let (code, env, _) = run(&fx, &["apply", "--check", "--offline", "--json"], &[]);
        scratch_line("apply --check", code, &env);
        let (statements, env) = vex_statements(&fx, &[]);
        scratch_line(&format!("vex ({statements} statements)"), 0, &env);
        let (code, env, stderr) = run(&fx, &["apply", "--offline", "--json"], &[]);
        scratch_line("apply", code, &env);
        if !stderr.trim().is_empty() {
            println!("      stderr: {}", stderr.trim().replace('\n', " | "));
        }
        let (code, env, _) = run(&fx, &["apply", "--check", "--offline", "--json"], &[]);
        scratch_line("apply --check after", code, &env);
        let (statements, env) = vex_statements(&fx, &[]);
        scratch_line(&format!("vex after ({statements} statements)"), 0, &env);
        let state = |p: &Path| match std::fs::read(p.join(JAR)) {
            Ok(b) if b == PATCHED => "PATCHED",
            Ok(_) => "pristine",
            Err(_) => "absent",
        };
        println!(
            "    copies: m2 {}; Coursier {}",
            state(&m2),
            coursier.as_deref().map(state).unwrap_or("absent")
        );
    }
}

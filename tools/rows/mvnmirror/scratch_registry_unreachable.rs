
// ── scratch (never committed): #1069 on today's main ────────────────────
// A vendored Maven run while the maven2 registry cannot be reached (a
// network that sees Central only through a mirror), then `vendor --check`.
// ROW_REGISTRY: standin (the control: the suite's registry answers),
// closed (SOCKET_MAVEN_REGISTRY at a closed port), offline (SOCKET_OFFLINE=1).
fn scratch_socket(
    cwd: &Path,
    m2: &Path,
    args: &[&str],
    registry: &str,
) -> (Option<i32>, String, String) {
    let mut cmd = hermetic::command(&binary());
    hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv]);
    let _fixture = prebuilt_common::prepare_command(
        &mut cmd,
        cwd,
        args,
        &[("MAVEN_REPO_LOCAL", m2.to_str().unwrap())],
    );
    match registry {
        "standin" => {}
        "closed" => {
            cmd.env("SOCKET_MAVEN_REGISTRY", "http://127.0.0.1:9/maven2");
        }
        "offline" => {
            cmd.env("SOCKET_OFFLINE", "1");
        }
        other => panic!("ROW_REGISTRY={other}"),
    }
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

fn scratch_upstream_op(proj: &Path) -> String {
    let state: serde_json::Value = match std::fs::read(proj.join(".socket/vendor/state.json")) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap(),
        Err(_) => return "no ledger".into(),
    };
    let mut ops = Vec::new();
    for entry in state["entries"].as_object().into_iter().flat_map(|m| m.values()) {
        for w in entry["wiring"].as_array().into_iter().flatten() {
            if w["key"] == "upstream" {
                ops.push(w["new"]["op"].as_str().unwrap_or("?").to_string());
            }
        }
    }
    ops.join(",")
}

fn scratch_say(label: &str, registry: &str, proj: &Path, m2: &Path, args: &[&str]) {
    let cwd = proj.to_str().unwrap();
    let mut json = vec![args[0], "--json", "--cwd", cwd];
    json.extend_from_slice(&args[1..]);
    let (code, stdout, stderr) = scratch_socket(proj, m2, &json, registry);
    let env: serde_json::Value = serde_json::from_str(&stdout).unwrap_or(serde_json::Value::Null);
    println!("ROW {label} [{registry}] json: exit={code:?} summary={} ", env["summary"]);
    for w in env["warnings"].as_array().into_iter().flatten() {
        println!("ROW   warning {}: {}", w["code"], w["detail"]);
    }
    for e in env["events"].as_array().into_iter().flatten() {
        println!(
            "ROW   event {} {} {} {}",
            e["action"], e["purl"], e["errorCode"], e["reason"]
        );
    }
    if env.is_null() {
        println!("ROW   stdout: {stdout}\nROW   stderr: {stderr}");
    }
    println!("ROW   ledger upstream: {}", scratch_upstream_op(proj));
    let mut plain = vec![args[0], "--cwd", cwd];
    plain.extend_from_slice(&args[1..]);
    let (code, stdout, stderr) = scratch_socket(proj, m2, &plain, registry);
    println!("ROW {label} [{registry}] plain: exit={code:?}");
    for line in stdout.lines().chain(stderr.lines()) {
        println!("ROW   | {line}");
    }
}

#[test]
#[ignore = "scratch"]
fn zz_scratch_registry_unreachable() {
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let first = std::env::var("ROW_REGISTRY").unwrap_or_else(|_| "standin".into());
    let tmp = tempfile::tempdir().unwrap();
    let root: PathBuf = tmp.path().canonicalize().unwrap();
    let m2 = root.join("m2");
    let proj = root.join("proj");
    let settings = root.join("settings.xml");
    write_settings(&settings, &[]);
    let Some((jar, _pom)) = warm_fixture(SUITE, &mvn, &proj, &m2, &settings) else {
        return;
    };
    let (orig, patched) = patched_member(&jar, UUID);
    stage_manifest(&proj, &orig, &patched);

    scratch_say("1 vendor", &first, &proj, &m2, &["vendor"]);
    scratch_say("2 vendor --check", &first, &proj, &m2, &["vendor", "--check"]);
    // The remedy the warning prints: vendor again, online, on the same network.
    scratch_say("3 vendor again", &first, &proj, &m2, &["vendor"]);
    scratch_say("4 vendor --check", &first, &proj, &m2, &["vendor", "--check"]);
    // The registry answers (SOCKET_MAVEN_REGISTRY at a mirror that serves checksums).
    scratch_say("5 vendor, registry reachable", "standin", &proj, &m2, &["vendor"]);
    scratch_say("6 vendor --check", "standin", &proj, &m2, &["vendor", "--check"]);
    // The build still resolves the vendored jar.
    let out = mvn.copy_dependencies_with(&proj, &m2, &settings, "target/after", &[]);
    println!(
        "ROW 7 mvn copy-dependencies: ok={} files={:?}",
        ok(&out),
        std::fs::read_dir(proj.join("target/after"))
            .map(|d| d.flatten().map(|e| e.file_name()).collect::<Vec<_>>())
    );
}

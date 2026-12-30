
// Scratch (not for main): appended to crates/socket-patch-cli/tests/e2e_sbt_build.rs.
// A project pinned (hosted) under the sbt of SOCKET_PATCH_SBT_E2E_VERSION, then moved to
// SCRATCH_SBT_TO (default 2.1.4) by editing project/build.properties, as an sbt upgrade does.
// The seed must hold both releases. Prints ROW lines; asserts nothing after the wiring.
#[test]
#[ignore = "scratch row"]
fn zz_scratch_sbt_upgrade_after_pin() {
    let to = std::env::var("SCRATCH_SBT_TO").unwrap_or_else(|_| "2.1.4".to_string());
    let Some((mut sbt, ws, server)) = wired("") else {
        return;
    };
    let origin = server.origin(&sbt);
    let api = server.api();
    let names = |sbt: &Sbt, ws: &Workspace| -> String {
        let tasks: Vec<String> = ["root", "a"]
            .iter()
            .map(|p| format!("export {}", sbt.classpath_task(p)))
            .collect();
        let tasks: Vec<&str> = tasks.iter().map(String::as_str).collect();
        let run = sbt.run(ws, &tasks);
        if !run.ok() {
            let why: Vec<&str> = run
                .output
                .lines()
                .filter(|l| l.contains("[error]") || l.contains("socket-patch"))
                .take(6)
                .collect();
            return format!("sbt exited {:?}: {}", run.code, why.join(" | "));
        }
        let mut v: Vec<String> = run
            .classpath_jars_in(ws)
            .into_iter()
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("lib-")))
            .map(|p| {
                let marker = std::fs::read(&p).map(|b| {
                    if b == patched() { "PATCHED" } else if b == jar_bytes("ORIGINAL") { "ORIGINAL" } else { "other" }
                }).unwrap_or("unreadable");
                format!("{} ({marker})", p.file_name().unwrap().to_string_lossy())
            })
            .collect();
        v.sort();
        v.dedup();
        v.join(", ")
    };
    let vex_path = ws.root.join("vex.json");
    let vex = |what: &str| {
        let _ = std::fs::remove_file(&vex_path);
        let (code, json, _out) = socket(
            &ws,
            &[
                "vex", "--json", "--cwd", ws.project.to_str().unwrap(),
                "--output", vex_path.to_str().unwrap(),
                "--product", "pkg:maven/dev.socket.test/app@1.0.0",
                "--patch-server-url", &origin, "--api-url", &api, "--org", ORG, "--api-token", "fake",
            ],
        );
        let statements = std::fs::read_to_string(&vex_path)
            .ok()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
            .map(|d| d["statements"].as_array().map_or(0, |a| a.len()));
        let details: Vec<String> = json["warnings"]
            .as_array()
            .map(|w| w.iter().filter_map(|x| x["detail"].as_str().map(|s| s.chars().take(260).collect())).collect())
            .unwrap_or_default();
        println!("ROW {what}: vex exit {code}; statements {statements:?}; codes {:?}", all_codes(&json));
        for d in details {
            println!("ROW     warning: {d}");
        }
    };

    // The resolution records on disk: path, size, first two bytes.
    let records = |ws: &Workspace, what: &str| {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            let Ok(rd) = std::fs::read_dir(dir) else { return };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() { walk(&p, out); }
                else if p.file_name().is_some_and(|n| n == "output") && p.to_string_lossy().contains("update_cache") && !p.to_string_lossy().contains("/streams/") { out.push(p); }
            }
        }
        let mut found = Vec::new();
        walk(&ws.project, &mut found);
        found.sort();
        for p in found {
            let b = std::fs::read(&p).unwrap_or_default();
            let kind = if b.starts_with(&[0x1f, 0x8b]) { "gzip" } else if b.starts_with(b"{") { "plain JSON" } else { "other" };
            println!("ROW     record {what}: {} ({} bytes, {kind})", p.strip_prefix(&ws.project).unwrap().display(), b.len());
        }
    };
    println!("ROW pinned under sbt {}: socket-patch.sbt written", sbt.version);
    println!("ROW   classpath under sbt {}: {}", sbt.version, names(&sbt, &ws));
    sbt.run(&ws, &["update"]).expect_ok("update under the first sbt");
    vex(&format!("under sbt {}", sbt.version));
    records(&ws, "before the move");

    ws.write("project/build.properties", &format!("sbt.version={to}\n"));
    sbt.version = to.clone();
    let up = sbt.run(&ws, &["update"]);
    let errs: Vec<&str> = up.output.lines().filter(|l| l.contains("[error]") || l.contains("socket-patch")).take(5).collect();
    let welcome: Vec<&str> = up.output.lines().filter(|l| l.contains("welcome to sbt")).collect();
    println!("ROW after the move to sbt {to}: `sbt update` exit {:?}; {}; {}", up.code, welcome.join(" "), errs.join(" | "));
    records(&ws, "after the move");
    println!("ROW   classpath under sbt {to}: {}", names(&sbt, &ws));
    vex(&format!("under sbt {to}"));

    let (code, json, _out) = socket(
        &ws,
        &[
            "get", UUID, "--mode", "hosted", "--json", "--yes", "--cwd", ws.project.to_str().unwrap(),
            "--api-url", &api, "--org", ORG, "--api-token", "fake",
        ],
    );
    println!("ROW `get <uuid> --mode hosted` again under sbt {to}: exit {code}; summary {}; codes {:?}; socket-patch.sbt present: {}",
        json["summary"], all_codes(&json), ws.project.join(HOSTED_FILE).is_file());
    println!("ROW   classpath after it: {}", names(&sbt, &ws));

    let (code, json, _out) = socket(
        &ws,
        &[
            "rollback", "--json", "--yes", "--offline", "--cwd", ws.project.to_str().unwrap(),
            "--patch-server-url", &origin,
        ],
    );
    println!("ROW rollback under sbt {to}: exit {code}; summary {}; codes {:?}; socket-patch.sbt present: {}",
        json["summary"], all_codes(&json), ws.project.join(HOSTED_FILE).is_file());
    println!("ROW   classpath after the undo: {}", names(&sbt, &ws));
}

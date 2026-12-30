
// Scratch (not for main): appended to crates/socket-patch-cli/tests/e2e_sbt_build.rs.
// Stale evidence after an sbt upgrade. Under the sbt of SOCKET_PATCH_SBT_E2E_VERSION the
// build resolves lib 1.0.0 (through top 1.0.0) and `sbt update` runs. Then the build moves
// to SCRATCH_SBT_TO (default 2.1.4; the same release = no move, the control) AND to
// top 2.0.0, which needs lib 1.1.0; `sbt update` runs again. Then `get <uuid> --mode hosted`
// for the patch of lib 1.0.0, a release the build no longer resolves.
#[test]
#[ignore = "scratch row"]
fn zz_scratch_sbt_stale_evidence_after_upgrade() {
    let to = std::env::var("SCRATCH_SBT_TO").unwrap_or_else(|_| "2.1.4".to_string());
    let Some(mut sbt) = Sbt::detect(SUITE) else {
        return;
    };
    let from = sbt.version.clone();
    let ws = Workspace::new(&sbt);
    ws.publish("lib", BASE, "ORIGINAL", &[]);
    ws.publish("lib", "1.1.0", "NEWER", &[]);
    ws.publish("top", "1.0.0", "TOP", &[("lib", BASE)]);
    ws.publish("top", "2.0.0", "TOP2", &[("lib", "1.1.0")]);
    let build = |sbt: &Sbt, top: &str| {
        let projects: Vec<ProjectSpec<'_>> = vec![("root", ".", &[("top", "1.0.0")]), ("a", "a", &[("top", "1.0.0")])];
        build_sbt(sbt, &ws, &projects, "").replace("\"top\" % \"1.0.0\"", &format!("\"top\" % \"{top}\""))
    };
    let names = |sbt: &Sbt| -> String {
        let tasks: Vec<String> = ["root", "a"].iter().map(|p| format!("export {}", sbt.classpath_task(p))).collect();
        let tasks: Vec<&str> = tasks.iter().map(String::as_str).collect();
        let run = sbt.run(&ws, &tasks);
        if !run.ok() {
            let why: Vec<&str> = run.output.lines().filter(|l| l.contains("[error]") || l.contains("socket-patch")).take(6).collect();
            return format!("sbt exited {:?}: {}", run.code, why.join(" | "));
        }
        let mut v: Vec<String> = run
            .classpath_jars_in(&ws)
            .into_iter()
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("lib-")))
            .map(|p| {
                let marker = std::fs::read(&p).map(|b| {
                    if b == patched() { "PATCHED 1.0.0" } else if b == jar_bytes("ORIGINAL") { "upstream 1.0.0" } else if b == jar_bytes("NEWER") { "upstream 1.1.0" } else { "other" }
                }).unwrap_or("unreadable");
                format!("{} ({marker})", p.file_name().unwrap().to_string_lossy())
            })
            .collect();
        v.sort();
        v.dedup();
        v.join(", ")
    };
    let records = |what: &str| {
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
            let text = if kind == "plain JSON" { String::from_utf8_lossy(&b).into_owned() } else { String::new() };
            let says = if kind != "plain JSON" { "" } else if text.contains("\"name\":\"lib\",\"revision\":\"1.1.0\"") { ", names lib 1.1.0" } else if text.contains("\"name\":\"lib\",\"revision\":\"1.0.0\"") { ", names lib 1.0.0" } else { "" };
            println!("ROW     record {what}: {} ({} bytes, {kind}{says})", p.strip_prefix(&ws.project).unwrap().display(), b.len());
        }
    };
    ws.write("build.sbt", &build(&sbt, "1.0.0"));
    ws.write("project/build.properties", &format!("sbt.version={from}\n"));
    sbt.run(&ws, &["update"]).expect_ok("first update");
    println!("ROW [{from} -> {to}] sbt {from}, top 1.0.0: classpath {}", names(&sbt));

    ws.write("build.sbt", &build(&sbt, "2.0.0"));
    ws.write("project/build.properties", &format!("sbt.version={to}\n"));
    sbt.version = to.clone();
    let up = sbt.run(&ws, &["update"]);
    let welcome: Vec<&str> = up.output.lines().filter(|l| l.contains("welcome to sbt")).collect();
    println!("ROW [{from} -> {to}] build moved to top 2.0.0 (needs lib 1.1.0): `sbt update` exit {:?}; {}", up.code, welcome.join(" "));
    println!("ROW [{from} -> {to}]   classpath {}", names(&sbt));
    records("before the scan");

    let server = Server::start();
    server.grant(&sbt, UUID, "lib", BASE, &patched(), &patched());
    let api = server.api();
    let (code, json, _out) = socket(
        &ws,
        &[
            "get", UUID, "--mode", "hosted", "--json", "--yes", "--cwd", ws.project.to_str().unwrap(),
            "--api-url", &api, "--org", ORG, "--api-token", "fake",
        ],
    );
    println!("ROW [{from} -> {to}] `get <uuid of the lib 1.0.0 patch> --mode hosted`: exit {code}; status {}; summary applied={} skipped={}; codes {:?}; socket-patch.sbt written: {}",
        json["status"], json["summary"]["applied"], json["summary"]["skipped"], all_codes(&json), ws.project.join(HOSTED_FILE).is_file());
    for w in json["warnings"].as_array().into_iter().flatten() {
        println!("ROW       warning {}: {}", w["code"], w["detail"].as_str().unwrap_or_default().chars().take(300).collect::<String>());
    }
    let after = sbt.run(&ws, &["update"]);
    let errs: Vec<&str> = after.output.lines().filter(|l| l.contains("[error]")).take(4).collect();
    println!("ROW [{from} -> {to}] `sbt update` after it: exit {:?} {}", after.code, errs.join(" | "));
    println!("ROW [{from} -> {to}]   classpath {}", names(&sbt));
    let origin = server.origin(&sbt);
    let vex_path = ws.root.join("vex.json");
    let (code, json, _out) = socket(
        &ws,
        &[
            "vex", "--json", "--cwd", ws.project.to_str().unwrap(), "--output", vex_path.to_str().unwrap(),
            "--product", "pkg:maven/dev.socket.test/app@1.0.0", "--patch-server-url", &origin,
            "--api-url", &api, "--org", ORG, "--api-token", "fake",
        ],
    );
    let doc = std::fs::read_to_string(&vex_path).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
    let statements: Vec<String> = doc
        .as_ref()
        .and_then(|d| d["statements"].as_array())
        .map(|a| a.iter().map(|s| format!("{} {}", s["status"].as_str().unwrap_or("?"), s["products"][0]["subcomponents"][0]["@id"].as_str().unwrap_or("?"))).collect())
        .unwrap_or_default();
    println!("ROW [{from} -> {to}] vex: exit {code}; statements {statements:?}; codes {:?}", all_codes(&json));
}

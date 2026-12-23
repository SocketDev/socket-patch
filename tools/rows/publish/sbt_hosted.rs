// SCRATCH (never committed): what an sbt build publishes after a hosted pin, and what `rollback` says.
// For the end of crates/socket-patch-cli/tests/e2e_sbt_build.rs. SCRATCH_VARIANT: unset, rollback (#3045's note).

fn scratch_pom_summary(pom: &str) -> String {
    let mut out = String::new();
    for block in ["dependencies", "repositories"] {
        let (open, close) = (format!("<{block}>"), format!("</{block}>"));
        match (pom.find(&open), pom.find(&close)) {
            (Some(a), Some(b)) => {
                let text: String = pom[a..b + close.len()]
                    .lines()
                    .map(str::trim)
                    .collect::<Vec<_>>()
                    .join("");
                out.push_str(&format!("    {text}\n"));
            }
            _ => out.push_str(&format!("    (no <{block}>)\n")),
        }
    }
    out
}

fn scratch_find(dir: &Path, suffix: &str, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            scratch_find(&p, suffix, out);
        } else if p.to_string_lossy().ends_with(suffix) {
            out.push(p);
        }
    }
}

fn scratch_sbt(sbt: &Sbt, ws: &Workspace, cmds: &[&str]) -> SbtRun {
    let run = sbt.run(ws, cmds);
    println!("  $ sbt {} -> exit {:?}", cmds.join(" "), run.code);
    if !run.ok() {
        for l in run.output.lines().filter(|l| l.contains("[error]") || l.contains("socket-patch")).take(14) {
            println!("    {l}");
        }
    }
    run
}

fn scratch_publication(sbt: &Sbt, ws: &Workspace, label: &str) {
    println!("== {label}");
    for d in ["target", "a/target"] {
        let _ = std::fs::remove_dir_all(ws.project.join(d));
    }
    let _ = std::fs::remove_dir_all(ws.maven_local().join("com/example"));
    let _ = std::fs::remove_dir_all(ws.ivy_home().join("local"));
    for (proj, dir) in [("a", "a/target"), ("root", "target")] {
        scratch_sbt(sbt, ws, &[&format!("{proj}/makePom")]);
        let mut poms = Vec::new();
        scratch_find(&ws.project.join(dir), ".pom", &mut poms);
        for p in &poms {
            println!("  {proj}/makePom: {}", p.strip_prefix(&ws.root).unwrap().display());
            print!("{}", scratch_pom_summary(&std::fs::read_to_string(p).unwrap()));
        }
    }
    scratch_sbt(sbt, ws, &["a/publishM2"]);
    let mut m2 = Vec::new();
    scratch_find(&ws.maven_local().join("com/example"), ".pom", &mut m2);
    for p in &m2 {
        println!("  a/publishM2: {}", p.strip_prefix(&ws.root).unwrap().display());
        print!("{}", scratch_pom_summary(&std::fs::read_to_string(p).unwrap()));
    }
    scratch_sbt(sbt, ws, &["a/publishLocal"]);
    let mut ivys = Vec::new();
    scratch_find(&ws.ivy_home().join("local"), "ivy.xml", &mut ivys);
    for p in &ivys {
        println!("  a/publishLocal: {}", p.strip_prefix(&ws.root).unwrap().display());
        for l in std::fs::read_to_string(p).unwrap().lines().filter(|l| l.contains("<dependency ") || l.contains("<override ")) {
            println!("    {}", l.trim());
        }
    }
}

#[test]
#[ignore = "scratch"]
fn sbt_hosted_scratch_publish() {
    let Some(sbt) = Sbt::detect(SUITE) else {
        return;
    };
    let variant = std::env::var("SCRATCH_VARIANT").unwrap_or_default();
    let mut extra = String::from(
        "ThisBuild / organization := \"com.example\"\nThisBuild / version := \"1.0.0\"\nThisBuild / crossPaths := false\n",
    );
    if variant == "norepo" {
        extra.push_str("ThisBuild / pomIncludeRepository := { _ => false }\n");
    }
    let ws = fixture(&sbt, &[], &extra);
    println!("sbt {} variant={variant:?}", sbt.version);
    scratch_publication(&sbt, &ws, "before the scan");
    // The publication rows clear `target/`, which holds the resolution evidence the hosted gate reads.
    scratch_sbt(&sbt, &ws, &["update"]);
    let server = Server::start();
    server.grant(&sbt, UUID, "lib", BASE, &patched(), &patched());
    let json = get_hosted(&ws, &server, UUID);
    println!(
        "== get --mode hosted: applied={} codes={:?}",
        json["summary"]["applied"],
        all_codes(&json)
    );
    assert!(ws.project.join(HOSTED_FILE).is_file(), "socket-patch.sbt not written: {json}");
    if variant == "rollback" {
        // #3045's question on hosted sbt: the note, and what the next build resolves.
        sbt.run(&ws, &["update"]).expect_ok("update after the pin");
        assert_patched(&sbt, &ws);
        let origin = server.origin(&sbt);
        let (code, env, _) = socket(
            &ws,
            &["rollback", "--json", "--yes", "--offline", "--cwd", ws.project.to_str().unwrap(), "--patch-server-url", &origin],
        );
        println!("== rollback: exit {code}");
        println!("   warnings: {}", env["warnings"]);
        println!("   socket-patch.sbt exists: {}", ws.project.join(HOSTED_FILE).exists());
        let mut left = Vec::new();
        scratch_find(&ws.root, &format!("lib-{}.jar", sv(UUID, BASE)), &mut left);
        for p in &left {
            println!("   suffixed jar left: {}", p.strip_prefix(&ws.root).unwrap().display());
        }
        let jars = lib_jars(&sbt, &ws, &["root", "a"]);
        for j in &jars {
            println!("   the next build reads: {} (patched bytes: {})", j.strip_prefix(&ws.root).unwrap_or(j).display(), std::fs::read(j).unwrap() == patched());
        }
        return;
    }
    scratch_publication(&sbt, &ws, "after the scan");
    // A consumer on "another machine": the pin repository and the patch service are gone.
    let _ = std::fs::remove_dir_all(ws.ivy_home().join("local"));
    let consumer = Workspace::new(&sbt);
    let _ = std::fs::remove_dir_all(consumer.maven_local());
    std::fs::create_dir_all(consumer.maven_local().parent().unwrap()).unwrap();
    scratch_copy(&ws.maven_local(), &consumer.maven_local());
    scratch_copy(&ws.central, &consumer.central);
    consumer.write(
        "build.sbt",
        &format!(
            "ThisBuild / resolvers += \"fixture-central\" at \"{}\"\nThisBuild / resolvers += Resolver.mavenLocal\nautoScalaLibrary := false\nlibraryDependencies += \"com.example\" % \"a\" % \"1.0.0\"\n",
            consumer.central_url()
        ),
    );
    consumer.write("project/build.properties", &format!("sbt.version={}\n", sbt.version));
    println!("== consumer of com.example:a:1.0.0 published after the scan");
    let run = scratch_sbt(&sbt, &consumer, &["update", "export Compile/dependencyClasspath"]);
    if run.ok() {
        let names: Vec<String> = run.classpath_jars_in(&consumer).iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        println!("    classpath: {names:?}");
    }
}

fn scratch_copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let (p, t) = (e.path(), to.join(e.file_name()));
        if p.is_dir() {
            scratch_copy(&p, &t);
        } else {
            std::fs::copy(&p, &t).unwrap();
        }
    }
}

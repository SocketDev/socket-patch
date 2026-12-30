
// SCRATCH (never committed): the re-lock command the fallback snippet prints
// (`./gradlew dependencies --write-locks`), in a build whose locked project
// is a subproject. Prints rows; asserts nothing about socket-patch.
fn scratch_relock_lock_lines(c: &Cell, what: &str) {
    for (rel, text) in lock_texts(&c.proj) {
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains(VICTIM))
            .collect();
        eprintln!("ROW LOCK[{what}] {rel}: {lines:?}");
    }
}

fn scratch_relock_build(c: &Cell, what: &str) {
    let out = c.build(&[]);
    if !ok(&out) {
        let d = dump(&out);
        let why: Vec<&str> = d
            .lines()
            .filter(|l| {
                l.contains("lock state") || l.contains("Did not resolve") || l.contains("Resolved '")
            })
            .take(4)
            .collect();
        eprintln!("ROW BUILD[{what}] FAILED: {why:?}");
        return;
    }
    let cp = gradle_classpath(&out);
    let names: Vec<String> = cp
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect();
    eprintln!("ROW BUILD[{what}] ok: {names:?}");
}

fn scratch_relock_case(layout: &str) {
    let dsl = Dsl::Groovy;
    let tests = format!("testImplementation '{}:tests'", coordinate());
    let body = format!(
        "plugins {{ id 'java' }}\nrepositories {{ mavenCentral() }}\ndependencies {{\n    {}\n    {tests}\n}}\n{}{}",
        implementation(dsl, &coordinate()),
        locking(dsl, None),
        print_cp_task(dsl, "runtimeClasspath")
    );
    let (files, script, lock_task): (Vec<(String, String)>, &str, &str) = match layout {
        "single" => (
            vec![
                (dsl.settings_file(), "rootProject.name = 'app'\n".to_string()),
                (dsl.build_file(), body),
            ],
            "build.gradle",
            "dependencies",
        ),
        _ => (
            vec![
                (
                    dsl.settings_file(),
                    "rootProject.name = 'root'\ninclude 'app'\n".to_string(),
                ),
                (dsl.build_file(), String::new()),
                (format!("app/{}", dsl.build_file()), body),
            ],
            "app/build.gradle",
            ":app:dependencies",
        ),
    };
    let Some(c) = cell(dsl, &files) else { return };
    eprintln!("ROW ==== layout: {layout} (the locked project's script: {script})");
    let out = c.run(&[lock_task, "--write-locks"]);
    eprintln!("ROW   $ gradle {lock_task} --write-locks  (the project's own first lock): ok={}", ok(&out));
    scratch_relock_lock_lines(&c, "as locked");
    scratch_relock_build(&c, "before the scan");
    c.serve_leaf(&Served::new(true));
    let (code, json) = c.scan_in(&c.proj, &[]);
    eprintln!(
        "ROW   $ socket-patch scan --mode hosted --yes --json: exit {code:?} applied={} codes={:?}",
        json["summary"]["applied"],
        codes(&json)
    );
    let detail = json["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|w| w["code"] == "redirect_gradle_manual_snippet")
        .and_then(|w| w["detail"].as_str())
        .unwrap_or("")
        .to_string();
    let intro: String = detail.split(":\n").next().unwrap_or("").chars().rev().take(230).collect::<String>().chars().rev().collect();
    eprintln!("ROW   the snippet's intro ends: …{intro}:");
    eprintln!(
        "ROW   the snippet's last line: {:?}",
        detail.lines().last().unwrap_or("")
    );
    let snippet = snippet_code(&json);
    std::fs::write(
        c.home.join("gradle.properties"),
        format!(
            "socketPatchRepo_{}={}\n",
            UUID.replace('-', "_"),
            HOSTED.prod_index_url()
        ),
    )
    .unwrap();
    let build = c.proj.join(script);
    let text = std::fs::read_to_string(&build).unwrap();
    std::fs::write(&build, format!("{text}\n{snippet}\n")).unwrap();
    eprintln!("ROW   (the property set, the snippet pasted into {script})");
    scratch_relock_build(&c, "snippet pasted, before any re-lock");
    let out = c.run(&["dependencies", "--write-locks"]);
    eprintln!("ROW   $ gradle dependencies --write-locks  (the command as printed, at the root): ok={}", ok(&out));
    scratch_relock_lock_lines(&c, "after the printed command");
    scratch_relock_build(&c, "after the printed command");
    if layout != "single" {
        let out = c.run(&[":app:dependencies", "--write-locks"]);
        eprintln!("ROW   $ gradle :app:dependencies --write-locks: ok={}", ok(&out));
        scratch_relock_lock_lines(&c, "after the subproject's own re-lock");
        scratch_relock_build(&c, "after the subproject's own re-lock");
    }
}

#[test]
#[ignore = "scratch"]
fn gradle_hosted_scratch_relock_printed_command() {
    scratch_relock_case("single");
    scratch_relock_case("multi");
}

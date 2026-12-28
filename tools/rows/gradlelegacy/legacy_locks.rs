
// SCRATCH (never committed): legacy per-configuration lock files read by a
// Gradle that no longer writes them (7.x, 8.x).
fn scratch_legacy_convert(c: &Cell, keep_in_single: &[&str]) {
    let single = c.file("gradle.lockfile");
    let mut per: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut kept: Vec<String> = Vec::new();
    let mut kept_empty: Vec<String> = Vec::new();
    for line in single.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            kept.push(line.to_string());
            continue;
        }
        let (gav, confs) = line.split_once('=').unwrap();
        let mut stay: Vec<&str> = Vec::new();
        for conf in confs.split(',').filter(|c| !c.is_empty()) {
            if keep_in_single.contains(&conf) {
                stay.push(conf);
                continue;
            }
            let e = per.entry(conf.to_string()).or_default();
            if gav != "empty" {
                e.push(gav.to_string());
            }
        }
        if gav == "empty" {
            kept_empty = stay.iter().map(|s| s.to_string()).collect();
        } else if !stay.is_empty() {
            kept.push(format!("{gav}={}", stay.join(",")));
        }
    }
    if keep_in_single.is_empty() {
        std::fs::remove_file(c.proj.join("gradle.lockfile")).unwrap();
    } else {
        kept.push(format!("empty={}", kept_empty.join(",")));
        std::fs::write(c.proj.join("gradle.lockfile"), kept.join("\n") + "\n").unwrap();
    }
    let dir = c.proj.join("gradle/dependency-locks");
    std::fs::create_dir_all(&dir).unwrap();
    for (conf, gavs) in &per {
        let mut text = String::from("# This is a Gradle generated file for dependency locking.\n# Manual edits can break the build and are not advised.\n# This file is expected to be part of source control.\n");
        for g in gavs {
            text.push_str(g);
            text.push('\n');
        }
        std::fs::write(dir.join(format!("{conf}.lockfile")), text).unwrap();
    }
}

fn scratch_show_locks(c: &Cell, what: &str) {
    for (rel, text) in lock_texts(&c.proj) {
        let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
        eprintln!("LOCK[{what}] {rel}: {lines:?}");
    }
}

fn scratch_build(c: &Cell, what: &str) {
    let out = c.build(&[]);
    if !ok(&out) {
        let d = dump(&out);
        let why: Vec<&str> = d
            .lines()
            .filter(|l| l.contains("lock state") || l.contains("Could not") || l.contains("Did not resolve") || l.contains("Resolved '") || l.contains("What went wrong") || l.contains("> "))
            .take(8)
            .collect();
        eprintln!("BUILD[{what}] FAILED: {why:?}");
        return;
    }
    let cp = gradle_classpath(&out);
    let names: Vec<String> = cp
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect();
    let notice = cp
        .iter()
        .find(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with(&format!("{VICTIM}-"))))
        .and_then(|p| jar_member(&std::fs::read(p).unwrap(), NOTICE))
        .map(|b| {
            if b == patched_notice() {
                "PATCHED"
            } else if b == pristine_notice() {
                "pristine"
            } else {
                "other"
            }
        });
    eprintln!("BUILD[{what}] ok: {names:?} victim={notice:?}");
}


fn scratch_scan(c: &Cell, what: &str) {
    let (code, json) = c.scan_in(&c.proj, &[]);
    eprintln!(
        "{what} exit {code:?} applied={} failed={} codes={:?}",
        json["summary"]["applied"], json["summary"]["failed"], codes(&json)
    );
    for w in json["warnings"].as_array().into_iter().flatten() {
        if w["code"] != "redirect_gradle_detached_configs_unguarded" {
            eprintln!("  WARN {} {}", w["code"], w["message"]);
        }
    }
    if code != Some(0) {
        eprintln!("  JSON {}", json.to_string().chars().take(900).collect::<String>());
    }
}

fn scratch_diff(before: &BTreeMap<String, Vec<u8>>, after: &BTreeMap<String, Vec<u8>>, what: &str) {
    for (rel, bytes) in after {
        match before.get(rel) {
            None => eprintln!("  [{what}] NEW {rel}"),
            Some(b) if b != bytes => eprintln!("  [{what}] CHANGED {rel}"),
            _ => {}
        }
    }
    for rel in before.keys() {
        if !after.contains_key(rel) {
            eprintln!("  [{what}] GONE {rel}");
        }
    }
}


fn scratch_scan_msgs(c: &Cell, what: &str) -> Option<i32> {
    let (code, json) = c.scan_in(&c.proj, &[]);
    eprintln!(
        "{what} exit {code:?} status={} applied={} failed={} skipped={} codes={:?}",
        json["status"], json["summary"]["applied"], json["summary"]["failed"], json["summary"]["skipped"], codes(&json)
    );
    for w in json["warnings"].as_array().into_iter().flatten() {
        if w["code"] != "redirect_gradle_detached_configs_unguarded" {
            eprintln!("  WARN {}", w.to_string().chars().take(700).collect::<String>());
        }
    }
    code
}

/// The fourteen lock files a Gradle 5 `dependencies --write-locks` leaves
/// for a `java` project with one `implementation` dependency (bare GAV
/// lines under the header). Real Gradle 5.6.4 writes these names and
/// bytes (entry 12-28 07Z); Gradle 6.9.4 writes six of them.
fn scratch_gradle5_locks(c: &Cell, version: &str) {
    let dir = c.proj.join("gradle/dependency-locks");
    std::fs::create_dir_all(&dir).unwrap();
    let header = "# This is a Gradle generated file for dependency locking.\n# Manual edits can break the build and are not advised.\n# This file is expected to be part of source control.\n";
    for conf in [
        "annotationProcessor", "archives", "compile", "compileClasspath", "compileOnly", "default", "runtime",
        "runtimeClasspath", "testAnnotationProcessor", "testCompile", "testCompileClasspath", "testCompileOnly",
        "testRuntime", "testRuntimeClasspath",
    ] {
        let holds = !matches!(conf, "annotationProcessor" | "archives" | "testAnnotationProcessor" | "compileOnly" | "testCompileOnly" | "compile" | "runtime" | "testCompile" | "testRuntime") || matches!(conf, "default");
        let body = if holds { format!("{GROUP}:{VICTIM}:{version}\n") } else { String::new() };
        std::fs::write(dir.join(format!("{conf}.lockfile")), format!("{header}{body}")).unwrap();
    }
}


fn scratch_class(c: &Cell, what: &str) {
    let out = c.build(&[]);
    if !ok(&out) {
        let d = dump(&out);
        let why: Vec<&str> = d.lines().filter(|l| l.contains("lock state") || l.contains("Could not") || l.contains("Did not resolve") || l.contains("wrong")).take(6).collect();
        eprintln!("BUILD[{what}] FAILED: {why:?}");
        return;
    }
    let cp = gradle_classpath(&out);
    let jar = cp.iter().find(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with(&format!("{VICTIM}-"))));
    let state = jar.and_then(|p| jar_member(&std::fs::read(p).unwrap(), VICTIM_CLASS_MEMBER)).map(|b| {
        if b == victim_class(VICTIM_VERSION, "patched") { "class PATCHED" } else { "class pristine" }
    });
    eprintln!("BUILD[{what}] ok: {:?} {state:?}", jar.map(|p| p.strip_prefix(&c.root).unwrap_or(p).display().to_string()));
}

fn scratch_vendor(c: &Cell, what: &str) {
    let (code, json) = c.vendor_cmd(None, &[]);
    eprintln!("{what} exit {code:?} status={} summary={}", json["status"], json["summary"]);
    for key in ["warnings", "events"] {
        for w in json[key].as_array().into_iter().flatten() {
            let t = w.to_string();
            if t.contains("lock") || t.contains("degraded") || t.contains("rror") {
                eprintln!("  {key}: {}", t.chars().take(650).collect::<String>());
            }
        }
    }
}

fn scratch_vex(c: &Cell, what: &str, extra: &[&str]) {
    let doc = c.root.join("vex.json");
    let _ = std::fs::remove_file(&doc);
    let mut args = vec!["vex", "-O", doc.to_str().unwrap(), "--product", PRODUCT];
    args.extend_from_slice(extra);
    let (code, json, stderr) = c.socket_in(&c.proj, &args);
    let statuses: Vec<String> = std::fs::read(&doc)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .map(|d| d["statements"].as_array().into_iter().flatten().map(|s| s["status"].to_string()).collect())
        .unwrap_or_default();
    eprintln!("{what} exit {code:?} status={} statements={statuses:?}", json["status"]);
    for key in ["warnings", "events", "error"] {
        for w in json[key].as_array().into_iter().flatten() {
            eprintln!("  {key}: {}", w.to_string().chars().take(650).collect::<String>());
        }
    }
    if json["error"].is_object() || json["error"].is_string() {
        eprintln!("  error: {}", json["error"].to_string().chars().take(650).collect::<String>());
    }
    let _ = stderr;
}

/// `row`: "orphan" (the Gradle 5 files and a bump under this Gradle) or
/// "off" (a `gradle.lockfile` left behind after locking was turned off).
fn scratch_project(dsl: Dsl, row: &str) -> Option<Cell> {
    if row == "orphan" {
        let old = implementation(dsl, &format!("{GROUP}:{VICTIM}:{VICTIM_OLD}"));
        let c = cell(dsl, &single(dsl, &[&old], &locking(dsl, None)))?;
        scratch_gradle5_locks(&c, VICTIM_OLD);
        let build_rel = dsl.build_file();
        let text = c.file(&build_rel).replace(&format!("{VICTIM}:{VICTIM_OLD}"), &format!("{VICTIM}:{VICTIM_VERSION}"));
        std::fs::write(c.proj.join(&build_rel), text).unwrap();
        let out = c.run(&["dependencies", "--write-locks"]);
        eprintln!("the bump: gradle dependencies --write-locks ok={}", ok(&out));
        Some(c)
    } else {
        // Locked at the old release while locking was on...
        let old = implementation(dsl, &format!("{GROUP}:{VICTIM}:{VICTIM_OLD}"));
        let c = cell(dsl, &single(dsl, &[&old], &locking(dsl, None)))?;
        let out = c.run(&["dependencies", "--write-locks"]);
        eprintln!("locked at the old release: ok={}", ok(&out));
        // ...then locking was turned off and the dependency bumped.
        let build_rel = dsl.build_file();
        let text = c
            .file(&build_rel)
            .replace(&format!("{VICTIM}:{VICTIM_OLD}"), &format!("{VICTIM}:{VICTIM_VERSION}"))
            .replace(&locking(dsl, None), "");
        assert!(!text.contains("dependencyLocking"));
        std::fs::write(c.proj.join(&build_rel), text).unwrap();
        Some(c)
    }
}

#[test]
#[ignore = "scratch"]
fn gradle_hosted_scratch_unread_locks() {
    let dsl = Dsl::Groovy;
    for (mode, row) in [("hosted", "off"), ("vendored", "orphan"), ("vendored", "off")] {
        eprintln!("================ {mode} / {row}");
        let Some(c) = scratch_project(dsl, row) else { return };
        eprintln!("gradle {}", c.gradle.version);
        scratch_show_locks(&c, "the project");
        scratch_class(&c, "control");
        let before = snapshot(&c.proj);
        if mode == "hosted" {
            c.serve_leaf(&Served::new(true));
            let _ = scratch_scan_msgs(&c, "SCAN");
            scratch_diff(&before, &snapshot(&c.proj), "scan");
            scratch_build(&c, "after the scan");
            let out = c.run(&["dependencies", "--write-locks"]);
            eprintln!("the remedy: gradle dependencies --write-locks ok={}", ok(&out));
            scratch_diff(&before, &snapshot(&c.proj), "remedy vs before the scan");
            let _ = scratch_scan_msgs(&c, "SCAN after the remedy");
            scratch_build(&c, "after the remedy and the second scan");
        } else {
            stage_manifest(&c.proj);
            let staged = snapshot(&c.proj);
            scratch_vendor(&c, "VENDOR");
            scratch_diff(&staged, &snapshot(&c.proj), "vendor");
            scratch_class(&c, "after vendor");
            scratch_vex(&c, "VEX --offline", &["--offline"]);
            let out = c.run(&["dependencies", "--write-locks"]);
            eprintln!("the remedy (lock the vendored release): gradle dependencies --write-locks ok={}", ok(&out));
            scratch_show_locks(&c, "after the remedy");
            scratch_vendor(&c, "VENDOR after the remedy");
            scratch_vex(&c, "VEX --offline after the remedy", &["--offline"]);
            scratch_class(&c, "after the remedy");
        }
    }
}

#[test]
#[ignore = "scratch"]
fn gradle_hosted_scratch_orphan_legacy_locks() {
    let dsl = Dsl::Groovy;
    // The project as its Gradle 5 days left it: the dependency at the old
    // release, one lock file per configuration.
    let old = implementation(dsl, &format!("{GROUP}:{VICTIM}:{VICTIM_OLD}"));
    let Some(c) = cell(dsl, &single(dsl, &[&old], &locking(dsl, None))) else {
        return;
    };
    eprintln!("gradle {}", c.gradle.version);
    scratch_gradle5_locks(&c, VICTIM_OLD);
    scratch_show_locks(&c, "as Gradle 5 left them");
    let out = c.build(&[]);
    eprintln!("build over the Gradle 5 locks under this Gradle: ok={} {:?}", ok(&out), gradle_classpath(&out).iter().filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())).collect::<Vec<_>>());
    // The bump, under this Gradle: the build file moves to the new release
    // and the locks are written again.
    let build_rel = dsl.build_file();
    let text = c.file(&build_rel).replace(&format!("{VICTIM}:{VICTIM_OLD}"), &format!("{VICTIM}:{VICTIM_VERSION}"));
    std::fs::write(c.proj.join(&build_rel), text).unwrap();
    let out = c.run(&["dependencies", "--write-locks"]);
    eprintln!("the bump: gradle dependencies --write-locks ok={}", ok(&out));
    scratch_show_locks(&c, "after the bump");
    scratch_build(&c, "control: the bumped project");
    let before = snapshot(&c.proj);
    c.serve_leaf(&Served::new(true));
    let _ = scratch_scan_msgs(&c, "SCAN");
    scratch_diff(&before, &snapshot(&c.proj), "scan");
    scratch_build(&c, "after the scan");
    // The remedy the refusal prints.
    let out = c.run(&["dependencies", "--write-locks"]);
    eprintln!("the remedy: gradle dependencies --write-locks ok={}", ok(&out));
    scratch_diff(&before, &snapshot(&c.proj), "remedy vs before the scan");
    let _ = scratch_scan_msgs(&c, "SCAN after the remedy");
    scratch_build(&c, "after the remedy and the second scan");
    let (n, vexjson) = c.vex(&[]);
    eprintln!("VEX statements={n} codes={:?} status={}", codes(&vexjson), vexjson["status"]);
    // What does work: the orphans gone.
    for conf in ["default"] {
        let _ = std::fs::remove_file(c.proj.join(format!("gradle/dependency-locks/{conf}.lockfile")));
    }
    let _ = scratch_scan_msgs(&c, "SCAN with the orphan deleted");
    scratch_show_locks(&c, "after that scan");
    scratch_build(&c, "after that scan");
}

#[test]
#[ignore = "scratch"]
fn gradle_hosted_scratch_legacy_locks() {
    let dsl = Dsl::Groovy;
    for row in ["all-legacy", "mixed", "migrate-after", "stale"] {
        eprintln!("================ row {row}");
        let dep = implementation(dsl, &coordinate());
        let Some(c) = cell(dsl, &single(dsl, &[&dep], &locking(dsl, None))) else {
            return;
        };
        eprintln!("gradle {}", c.gradle.version);
        let out = c.run(&["dependencies", "--write-locks"]);
        eprintln!("write-locks ok={}", ok(&out));
        c.warm();
        scratch_show_locks(&c, "written by gradle");
        match row {
            "mixed" => scratch_legacy_convert(&c, &["compileClasspath"]),
            "all-legacy" | "migrate-after" => scratch_legacy_convert(&c, &[]),
            _ => {
                let dir = c.proj.join("gradle/dependency-locks");
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(
                    dir.join("runtimeClasspath.lockfile"),
                    format!("# stale\n{GROUP}:{VICTIM}:{VICTIM_OLD}\n"),
                )
                .unwrap();
            }
        }
        scratch_show_locks(&c, "converted");
        scratch_build(&c, "control");
        let before = snapshot(&c.proj);
        c.serve_leaf(&Served::new(true));
        scratch_scan(&c, "SCAN");
        scratch_show_locks(&c, "after the scan");
        let after = snapshot(&c.proj);
        scratch_diff(&before, &after, "scan");
        scratch_build(&c, "after the scan");
        if row == "migrate-after" {
            let out = c.run(&["dependencies", "--write-locks"]);
            eprintln!("gradle dependencies --write-locks after the scan: ok={}", ok(&out));
            if !ok(&out) {
                eprintln!("{}", dump(&out).lines().filter(|l| l.contains("> ") || l.contains("wrong")).take(8).collect::<Vec<_>>().join("\n"));
            }
            scratch_show_locks(&c, "after gradle wrote the locks again");
            scratch_diff(&after, &snapshot(&c.proj), "gradle write-locks");
            scratch_build(&c, "after gradle wrote the locks again");
            scratch_scan(&c, "RESCAN");
            scratch_show_locks(&c, "after the rescan");
            scratch_build(&c, "after the rescan");
        }
        if row == "stale" {
            let out = c.run(&["dependencies", "--write-locks"]);
            eprintln!("the remedy: gradle dependencies --write-locks ok={}", ok(&out));
            scratch_diff(&before, &snapshot(&c.proj), "remedy vs before the scan");
            scratch_scan(&c, "SCAN after the remedy");
            scratch_build(&c, "after the remedy and the second scan");
        }
        let (n, vexjson) = c.vex(&[]);
        eprintln!("VEX statements={n} codes={:?} status={}", codes(&vexjson), vexjson["status"]);
        let (code3, rb, _) = c.socket_in(&c.proj, &["rollback", "--yes", "--offline"]);
        let restored = snapshot(&c.proj);
        eprintln!("ROLLBACK exit {code3:?} byte-exact={} codes={:?}", restored == before, codes(&rb));
        scratch_diff(&before, &restored, "rollback vs the start");
        scratch_show_locks(&c, "after the rollback");
        scratch_build(&c, "after the rollback");
    }
}

/// A configuration locked in `gradle.lockfile` and then removed from the
/// build script: Gradle keeps its entry across a re-lock.
#[test]
#[ignore = "scratch"]
fn gradle_hosted_scratch_removed_configuration() {
    let dsl = Dsl::Groovy;
    for mode in ["hosted", "vendored"] {
        eprintln!("================ removed-conf / {mode}");
        let dep = implementation(dsl, &coordinate());
        let conf = format!(
            "configurations {{ extra }}\ndependencies {{ extra '{GROUP}:{VICTIM}:{VICTIM_OLD}' }}\n"
        );
        let extra = format!("{}{conf}", locking(dsl, None));
        let Some(c) = cell(dsl, &single(dsl, &[&dep], &extra)) else {
            return;
        };
        eprintln!("gradle {}", c.gradle.version);
        let out = c.run(&["dependencies", "--write-locks"]);
        eprintln!("locked with the extra configuration: ok={}", ok(&out));
        scratch_show_locks(&c, "with the configuration");
        let build_rel = dsl.build_file();
        let text = c.file(&build_rel).replace(&conf, "");
        assert!(!text.contains("extra"));
        std::fs::write(c.proj.join(&build_rel), text).unwrap();
        let out = c.run(&["dependencies", "--write-locks"]);
        eprintln!("the configuration removed and the locks written again: ok={}", ok(&out));
        scratch_show_locks(&c, "the project");
        scratch_class(&c, "control");
        let before = snapshot(&c.proj);
        let drop_line = |c: &Cell| {
            let lock = c.file("gradle.lockfile");
            let kept: Vec<&str> = lock.lines().filter(|l| !l.ends_with("=extra")).collect();
            std::fs::write(c.proj.join("gradle.lockfile"), kept.join("\n") + "\n").unwrap();
        };
        if mode == "hosted" {
            c.serve_leaf(&Served::new(true));
            let _ = scratch_scan_msgs(&c, "SCAN");
            scratch_diff(&before, &snapshot(&c.proj), "scan");
            let out = c.run(&["dependencies", "--write-locks"]);
            eprintln!("the remedy: gradle dependencies --write-locks ok={}", ok(&out));
            scratch_diff(&before, &snapshot(&c.proj), "remedy vs before the scan");
            let _ = scratch_scan_msgs(&c, "SCAN after the remedy");
            scratch_build(&c, "after the remedy and the second scan");
            drop_line(&c);
            let _ = scratch_scan_msgs(&c, "SCAN with the line deleted");
            scratch_show_locks(&c, "after that scan");
            scratch_build(&c, "after that scan");
        } else {
            stage_manifest(&c.proj);
            scratch_vendor(&c, "VENDOR");
            scratch_class(&c, "after vendor");
            scratch_vex(&c, "VEX --offline", &["--offline"]);
            let locks_before = lock_texts(&c.proj);
            let out = c.run(&["dependencies", "--write-locks"]);
            eprintln!(
                "the remedy: gradle dependencies --write-locks ok={} locks changed={}",
                ok(&out),
                lock_texts(&c.proj) != locks_before
            );
            scratch_vendor(&c, "VENDOR after the remedy");
            scratch_vex(&c, "VEX --offline after the remedy", &["--offline"]);
            drop_line(&c);
            scratch_vendor(&c, "VENDOR with the line deleted");
            scratch_vex(&c, "VEX --offline with the line deleted", &["--offline"]);
            scratch_class(&c, "with the line deleted");
        }
    }
}

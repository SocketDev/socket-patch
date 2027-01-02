/// PROBE (never pushed): the withdrawn rows of the test above, with the
/// build over one of the evidence walk's caps.
#[test]
fn zz_probe_vex_over_a_walk_cap() {
    fn trip(project: &Path, how: &str) {
        match how {
            "none" => {}
            "513 subproject build.sbt" => {
                for i in 0..513 {
                    let dir = project.join(format!("m{i:03}"));
                    std::fs::create_dir_all(&dir).unwrap();
                    std::fs::write(dir.join("build.sbt"), "name := \"m\"\n").unwrap();
                }
            }
            "513 evidence records" => {
                for i in 0..513 {
                    let dir = project.join(format!(
                        "m{i:03}/target/scala-2.12/update/update_cache_2.12"
                    ));
                    std::fs::create_dir_all(&dir).unwrap();
                    std::fs::write(dir.join("output"), "{}").unwrap();
                }
            }
            "200,001 files under docs/" => {
                for d in 0..201 {
                    let dir = project.join(format!("docs/d{d:03}"));
                    std::fs::create_dir_all(&dir).unwrap();
                    for f in 0..1000 {
                        std::fs::write(dir.join(format!("f{f:04}.md")), "").unwrap();
                    }
                }
            }
            "one 9 MiB evidence record" => {
                let dir = project.join("b/target/scala-2.12/update/update_cache_2.12");
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join("output"), vec![b' '; 9 * 1024 * 1024]).unwrap();
            }
            other => panic!("{other}"),
        }
    }
    let only = std::env::var("ZZ_HOW").ok();
    for how in [
        "none",
        "513 subproject build.sbt",
        "513 evidence records",
        "one 9 MiB evidence record",
        "200,001 files under docs/",
    ] {
        if only.as_deref().is_some_and(|o| o != how) {
            continue;
        }
        for edit in [
            None,
            Some("dependencyOverrides := Seq()\n"),
            Some("resolvers := Seq(Resolver.mavenLocal)\nGlobal / onLoad := identity\n"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let home = SbtHome::new(tmp.path());
            let project = committed_project(tmp.path());
            if let Some(edit) = edit {
                let mut build = std::fs::read_to_string(project.join("build.sbt")).unwrap();
                build.push_str(edit);
                std::fs::write(project.join("build.sbt"), build).unwrap();
            }
            write_installed_copy(&project);
            trip(&project, how);
            let scan = socket_patch_core::crawlers::sbt_evidence::scan(&project)
                .map(|e| format!("Ok ({} records, {} sources)", e.files.len(), e.build_sources.len()));
            let (attested, bypassed, json) = vex_verdict(&home, &project);
            let doc = std::fs::read_to_string(project.join("vex.json")).unwrap_or_default();
            let status = if doc.contains("\"not_affected\"") { "not_affected" } else if doc.is_empty() { "no document" } else { "no not_affected" };
            let unverified: Vec<String> = json["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|w| w["code"] == "sbt_resolution_unverified" || w["code"] == "vex_sbt_pin_bypassed")
                .map(|w| format!("{}: {}", w["code"].as_str().unwrap_or(""), w["detail"].as_str().or(w["message"].as_str()).unwrap_or("")))
                .collect();
            println!(
                "ROW how={how:?} edit={:?}\n    scan: {scan:?}\n    vex: status={} attested={attested} bypassed={bypassed} envelope.status={}\n    {}",
                edit.map(|e| e.lines().last().unwrap_or("")),
                status,
                json["status"],
                unverified.join("\n    ")
            );
        }
    }
}

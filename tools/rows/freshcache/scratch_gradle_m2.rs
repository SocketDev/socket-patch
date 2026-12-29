// ── scratch rows (never committed) ──────────────────────────────────────
fn scratch_show(label: &str, out: &Out) {
    let events: Vec<String> = out.json["events"]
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
    println!(
        "    {label}: exit {:?} status {} events {:?} warnings {:?}",
        out.code,
        out.json["status"],
        events,
        out.warning_codes()
    );
}

fn scratch_patched_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![(JAR, patched_jar()), (POM, PATCHED_POM.to_vec())]
}

#[test]
#[ignore]
fn scratch_m2_rows() {
    // (name, repos, m2 copy, gradle copy)
    let rows: &[(&str, &str, Option<bool>, Option<bool>)] = &[
        ("no mavenLocal; m2 pristine; gradle cache cold", CENTRAL, Some(false), None),
        ("no mavenLocal; m2 PATCHED; gradle cache cold", CENTRAL, Some(true), None),
        ("no mavenLocal; m2 PATCHED; gradle pristine", CENTRAL, Some(true), Some(false)),
        ("no mavenLocal; m2 pristine; gradle pristine", CENTRAL, Some(false), Some(false)),
        ("no mavenLocal; m2 pristine; gradle PATCHED", CENTRAL, Some(false), Some(true)),
        ("no mavenLocal; no m2; gradle cache cold", CENTRAL, None, None),
        ("mavenLocal after central; m2 PATCHED; gradle cold", "    mavenCentral()\n    mavenLocal()\n", Some(true), None),
        ("mavenLocal after central; m2 PATCHED; gradle pristine", "    mavenCentral()\n    mavenLocal()\n", Some(true), Some(false)),
    ];
    for (name, repos, m2, gradle) in rows {
        let f = fx(repos);
        if let Some(patched) = m2 {
            let files = if *patched { scratch_patched_files() } else { pristine_files() };
            f.m2(&as_refs(&files));
        }
        if let Some(patched) = gradle {
            let files = if *patched { scratch_patched_files() } else { pristine_files() };
            f.gradle(&as_refs(&files));
        }
        f.leaf_manifest();
        println!("== {name}");
        scratch_show("apply --check", &f.run(&["apply", "--check", "--offline"]));
        let (code, stderr) = f.run_human(&["apply", "--check", "--offline"]);
        println!("    apply --check (human): exit {code:?} {}", stderr.trim().replace('\n', " | "));
        let (out, statements) = f.vex(&[]);
        scratch_show(&format!("vex ({statements} statements)"), &out);
        scratch_show("apply --dry-run", &f.run(&["apply", "--offline", "--dry-run"]));
        let out = f.run(&["apply", "--offline"]);
        scratch_show("apply", &out);
        scratch_show("apply --check after", &f.run(&["apply", "--check", "--offline"]));
        let (out, statements) = f.vex(&[]);
        scratch_show(&format!("vex after ({statements} statements)"), &out);
    }
}

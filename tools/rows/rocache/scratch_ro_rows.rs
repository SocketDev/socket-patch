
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

/// A read-only cache copy in the hash dirs the pristine download names,
/// holding the pristine or the patched bytes (what copying a patched user
/// home's `modules-2` makes).
fn scratch_ro(f: &mut Fx, patched: bool) -> PathBuf {
    f.use_ro = true;
    let dir = f
        .ro
        .join(prebuilt_common::RO_FILES21)
        .join(GROUP)
        .join(ARTIFACT)
        .join(VERSION);
    let names = pristine_files();
    let bytes = if patched { scratch_patched_files() } else { pristine_files() };
    for ((leaf, named), (_, content)) in names.iter().zip(bytes.iter()) {
        let hash = dir.join(sha1_hex(named));
        std::fs::create_dir_all(&hash).unwrap();
        std::fs::write(hash.join(leaf), content).unwrap();
    }
    dir
}

fn scratch_human(f: &Fx, args: &[&str]) -> String {
    let mut cmd = hermetic::command(Path::new(env!("CARGO_BIN_EXE_socket-patch")));
    prebuilt_common::jvm_env::isolate_cli(&mut cmd);
    cmd.args(args)
        .args(["--cwd", f.proj.to_str().unwrap()])
        .env("SOCKET_TELEMETRY_DISABLED", "1")
        .env("SOCKET_NO_CONFIG", "1")
        .env("GRADLE_USER_HOME", &f.home)
        .env("MAVEN_REPO_LOCAL", &f.m2)
        .env_remove("M2_HOME");
    if f.use_ro {
        cmd.env("GRADLE_RO_DEP_CACHE", &f.ro);
    }
    let out = cmd.output().expect("run socket-patch");
    format!(
        "exit {:?} | {} | {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).trim().replace('\n', " | "),
        String::from_utf8_lossy(&out.stderr).trim().replace('\n', " | ")
    )
}

#[test]
#[ignore]
fn scratch_ro_rows() {
    // (name, ro patched?, rw copy)
    let rows: &[(&str, bool, Option<bool>)] = &[
        ("ro pristine; rw absent", false, None),
        ("ro pristine; rw pristine", false, Some(false)),
        ("ro pristine; rw PATCHED", false, Some(true)),
        ("ro PATCHED; rw absent", true, None),
        ("ro PATCHED; rw PATCHED", true, Some(true)),
        ("ro PATCHED; rw pristine", true, Some(false)),
    ];
    for (name, ro_patched, rw) in rows {
        let mut f = fx(CENTRAL);
        let ro = scratch_ro(&mut f, *ro_patched);
        if let Some(patched) = rw {
            // the user-home copy sits in the pristine-named hash dirs too
            let dir = f.gradle(&as_refs(&pristine_files()));
            if *patched {
                for (leaf, bytes) in scratch_patched_files() {
                    for e in std::fs::read_dir(&dir).unwrap().flatten() {
                        let p = e.path().join(leaf);
                        if p.is_file() {
                            std::fs::write(&p, &bytes).unwrap();
                        }
                    }
                }
            }
        }
        f.leaf_manifest();
        println!("== {name}");
        scratch_show("apply --check", &f.run(&["apply", "--check", "--offline"]));
        println!("    apply --check (human): {}", scratch_human(&f, &["apply", "--check", "--offline"]));
        let (out, statements) = f.vex(&[]);
        scratch_show(&format!("vex ({statements} statements)"), &out);
        scratch_show("apply --dry-run", &f.run(&["apply", "--offline", "--dry-run"]));
        let out = f.run(&["apply", "--offline"]);
        scratch_show("apply", &out);
        println!("    apply (human, 2nd): {}", scratch_human(&f, &["apply", "--offline"]));
        scratch_show("apply --check after", &f.run(&["apply", "--check", "--offline"]));
        println!("    apply --check after (human): {}", scratch_human(&f, &["apply", "--check", "--offline"]));
        let (out, statements) = f.vex(&[]);
        scratch_show(&format!("vex after ({statements} statements)"), &out);
        println!("    ro jar patched now: {}", hash_copies(&ro, JAR)[0].1 == patched_jar());
    }
}

fn scratch_rw_patched(f: &Fx) -> PathBuf {
    let dir = f.gradle(&as_refs(&pristine_files()));
    for (leaf, bytes) in scratch_patched_files() {
        for e in std::fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path().join(leaf);
            if p.is_file() {
                std::fs::write(&p, &bytes).unwrap();
            }
        }
    }
    dir
}

fn scratch_trio(f: &Fx, when: &str) {
    scratch_show(&format!("apply --check {when}"), &f.run(&["apply", "--check", "--offline"]));
    println!("    apply --check {when} (human): {}", scratch_human(f, &["apply", "--check", "--offline"]));
    let (out, statements) = f.vex(&[]);
    scratch_show(&format!("vex {when} ({statements} statements)"), &out);
}

#[test]
#[ignore]
fn scratch_ro_more_rows() {
    // A: undo over a patched read-only copy
    for cmd in [vec!["rollback", "--offline"], vec!["remove", PURL, "--offline"]] {
        for rw in [true, false] {
            let mut f = fx(CENTRAL);
            let ro = scratch_ro(&mut f, true);
            let rwdir = if rw { Some(scratch_rw_patched(&f)) } else { None };
            f.leaf_manifest();
            println!("== A: ro PATCHED; rw {}; {:?}", if rw { "PATCHED" } else { "absent" }, cmd);
            let out = f.run(&cmd);
            scratch_show("undo", &out);
            println!("    undo (human, 2nd): {}", scratch_human(&f, &cmd));
            println!("    ro jar still patched: {}", hash_copies(&ro, JAR)[0].1 == patched_jar());
            if let Some(d) = &rwdir {
                println!("    rw jar patched: {}", hash_copies(d, JAR)[0].1 == patched_jar());
            }
            println!("    manifest: {}", std::fs::read_to_string(f.proj.join(".socket/manifest.json")).map(|s| s.contains(PURL)).unwrap_or(false));
            scratch_trio(&f, "after undo");
        }
    }

    // B: one hash dir patched, one of other bytes
    {
        let f = fx(CENTRAL);
        scratch_rw_patched(&f);
        let other = jar(&[(NOTICE, b"some other build\n")]);
        f.gradle(&[(JAR, &other)]);
        f.leaf_manifest();
        println!("== B: hash dir patched + hash dir of other bytes");
        scratch_trio(&f, "before");
        scratch_show("apply", &f.run(&["apply", "--offline"]));
        scratch_trio(&f, "after");
    }

    // C: patched copy, then the build turns on dependency verification
    {
        let f = fx(CENTRAL);
        scratch_rw_patched(&f);
        std::fs::create_dir_all(f.proj.join("gradle")).unwrap();
        std::fs::write(
            f.proj.join("gradle/verification-metadata.xml"),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<verification-metadata xmlns=\"https://schema.gradle.org/dependency-verification\">\n   <configuration>\n      <verify-metadata>true</verify-metadata>\n      <verify-signatures>false</verify-signatures>\n   </configuration>\n   <components/>\n</verification-metadata>\n",
        )
        .unwrap();
        f.leaf_manifest();
        println!("== C: rw PATCHED + verification-metadata.xml");
        scratch_trio(&f, "before");
        scratch_show("apply", &f.run(&["apply", "--offline"]));
        println!("    apply (human): {}", scratch_human(&f, &["apply", "--offline"]));
        scratch_trio(&f, "after");
    }

    // D: patched copy + a transform copy of the pristine jar
    {
        let f = fx(CENTRAL);
        scratch_rw_patched(&f);
        let stale = f.home.join("caches/transforms-4/0f1e2d3c/transformed").join(JAR);
        std::fs::create_dir_all(stale.parent().unwrap()).unwrap();
        std::fs::write(&stale, pristine_jar()).unwrap();
        f.leaf_manifest();
        println!("== D: rw PATCHED + stale transform copy");
        scratch_trio(&f, "before");
        scratch_show("apply", &f.run(&["apply", "--offline"]));
        scratch_trio(&f, "after");
    }
}

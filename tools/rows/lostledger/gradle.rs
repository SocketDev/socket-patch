// Append to crates/socket-patch-cli/tests/e2e_vendor_gradle_build.rs (never
// commit), then:
//   SOCKET_PATCH_GRADLE_E2E_REQUIRED=1 cargo test -p socket-patch-cli \
//     --test e2e_vendor_gradle_build zz_scratch -- --ignored --nocapture
// LOSE=victim (default) or LOSE=consumer picks the ledger entry to drop.

fn zz_victim_state(out: &Output) -> String {
    if !ok(out) {
        let d = dump(out);
        let line = d
            .lines()
            .find(|l| l.contains("Could not") || l.contains("FAILED") || l.contains("What went wrong"))
            .unwrap_or("?");
        return format!("BUILD FAILED: {line}");
    }
    let main = format!("{VICTIM}-{VICTIM_VERSION}.jar");
    let hits: Vec<PathBuf> = gradle_classpath(out)
        .into_iter()
        .filter(|p| p.file_name().is_some_and(|n| n == main.as_str()))
        .collect();
    let consumer: Vec<PathBuf> = gradle_classpath(out)
        .into_iter()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("consumer-"))
        })
        .collect();
    let mut s = String::new();
    for h in &hits {
        let jar = std::fs::read(h).unwrap();
        let got = jar_member(&jar, VICTIM_CLASS_MEMBER).unwrap();
        let state = if got == victim_member("patched") { "PATCHED" } else { "pristine" };
        s.push_str(&format!("victim {state} from {}; ", h.display()));
    }
    for c in &consumer {
        let jar = std::fs::read(c).unwrap();
        let got = jar_member(&jar, NOTICE).unwrap();
        let state = if got.ends_with(b"SOCKET-PATCH-SECOND\n") { "PATCHED" } else { "pristine" };
        s.push_str(&format!("consumer {state} from {}; ", c.display()));
    }
    s
}

fn zz_brief(env: &serde_json::Value) -> String {
    let mut s = format!("status={} error={}", env["status"], env["error"]);
    for e in env["events"].as_array().into_iter().flatten() {
        s.push_str(&format!(
            "\n      event {} {} code={} err={}",
            e["action"],
            e["purl"],
            e["errorCode"],
            e["error"].as_str().unwrap_or("").chars().take(200).collect::<String>()
        ));
    }
    for w in env["warnings"].as_array().into_iter().flatten() {
        s.push_str(&format!(
            "\n      warning {}",
            w.to_string().chars().take(240).collect::<String>()
        ));
    }
    s
}

#[test]
#[ignore = "scratch"]
fn zz_scratch_gradle_lost_entry() {
    let Some(world) = World::new("e2e_vendor_gradle_build::zz") else {
        panic!("no gradle");
    };
    let proj = world.root.join("proj");
    write_project(
        &proj,
        &[
            ("settings.gradle", "rootProject.name = 'app'\n"),
            (
                "build.gradle",
                &groovy_app(&format!(
                    "    implementation '{DEP}'\n    implementation 'com.socketfixture:consumer:2.0'\n"
                )),
            ),
        ],
    );
    prepare(&world, &proj, "printRuntimeClasspath");
    let consumer_jar = generate()[&repo_path(CONSUMER, CONSUMER_VERSION, None, "jar")].clone();
    let before = jar_member(&consumer_jar, NOTICE).unwrap();
    let after = [before.as_slice(), b"SOCKET-PATCH-SECOND\n"].concat();
    stage_patch(
        &proj,
        &format!("pkg:maven/{GROUP}/{CONSUMER}@{CONSUMER_VERSION}"),
        UUID_2,
        NOTICE,
        &before,
        &after,
    );
    world.vendor(&proj);
    let out = world.build(&proj, &["printRuntimeClasspath"]);
    println!("ZZ vendored build: {}", zz_victim_state(&out));

    // a merge that kept one side of state.json: one entry is gone
    let which = std::env::var("LOSE").unwrap_or_else(|_| "victim".into());
    let rt = tokio::runtime::Runtime::new().unwrap();
    let state = rt
        .block_on(socket_patch_core::vendor::load_state(&proj))
        .unwrap();
    let mut ledger = serde_json::to_value(&state).unwrap();
    let entries = ledger["entries"].as_object_mut().unwrap();
    println!("ZZ ledger entries: {:?}", entries.keys().collect::<Vec<_>>());
    let purl = entries
        .keys()
        .find(|p| p.contains(&format!("/{which}@")))
        .unwrap()
        .clone();
    entries.remove(&purl);
    std::fs::write(
        proj.join(".socket/vendor/state.json"),
        serde_json::to_vec_pretty(&ledger).unwrap(),
    )
    .unwrap();
    println!("ZZ dropped {purl}");

    let (code, env) = world.socket(&proj, &["vendor"]);
    println!("ZZ vendor (with the manifest): exit {code:?} {}", zz_brief(&env));
    let (code, env) = world.socket(&proj, &["vendor", "--check"]);
    println!("ZZ vendor --check (with the manifest): exit {code:?} {}", zz_brief(&env));

    std::fs::remove_file(proj.join(".socket/manifest.json")).unwrap();
    std::fs::remove_dir_all(proj.join(".socket/blobs")).unwrap();
    let (code, env) = world.socket(&proj, &["vendor", "--check"]);
    println!("ZZ vendor --check: exit {code:?} {}", zz_brief(&env));
    let (code, env) = world.socket(&proj, &["rollback", "--yes"]);
    println!("ZZ rollback: exit {code:?} {}", zz_brief(&env));
    let out = world.build(&proj, &["printRuntimeClasspath"]);
    println!("ZZ build after rollback: {}", zz_victim_state(&out));
    let left: Vec<String> = snapshot(&proj)
        .into_iter()
        .map(|(rel, _)| rel)
        .filter(|rel| {
            rel.starts_with(".socket/") || rel.ends_with(".gradle") || rel.contains("verification")
        })
        .collect();
    println!("ZZ files left: {left:?}");
    for rel in ["settings.gradle", "build.gradle"] {
        println!(
            "ZZ --- {rel}\n{}",
            std::fs::read_to_string(proj.join(rel)).unwrap_or_default()
        );
    }
    let (code, env) = world.socket(&proj, &["vendor", "--check"]);
    println!("ZZ vendor --check after: exit {code:?} {}", zz_brief(&env));
    let (code, env) = world.socket(&proj, &["rollback", "--yes"]);
    println!("ZZ rollback again: exit {code:?} {}", zz_brief(&env));
    let (code, env) = world.socket(&proj, &["vendor", "--revert"]);
    println!("ZZ vendor --revert: exit {code:?} {}", zz_brief(&env));
}

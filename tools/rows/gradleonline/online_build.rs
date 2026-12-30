
// SCRATCH (never committed): the "one online build (`./gradlew dependencies`)"
// that `vendor_jvm_upstream_unavailable: classifier_unavailable` names, run
// with real Gradle. Prints rows; asserts nothing about socket-patch.
fn scratch_online_cached(world: &World) -> Vec<String> {
    let mut names = Vec::new();
    let dir = world
        .home
        .join("caches/modules-2/files-2.1/com.socketfixture/victim/1.10.0");
    for sha in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        for f in std::fs::read_dir(sha.path()).into_iter().flatten().flatten() {
            names.push(f.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    names
}

fn scratch_online_vendor(world: &World, proj: &Path, what: &str) {
    let (code, env) = world.socket(proj, &["vendor", "--offline"]);
    let failed: Vec<String> = env["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["action"] == "failed")
        .map(|e| {
            format!(
                "{} {}",
                e["errorCode"].as_str().unwrap_or(""),
                e["error"].as_str().unwrap_or("")
            )
        })
        .collect();
    eprintln!(
        "ROW   $ socket-patch vendor --offline --json  [{what}]: exit {code:?} status={} summary={} failed={failed:?}",
        env["status"], env["summary"]
    );
}

#[test]
#[ignore = "scratch"]
fn gradle_vendor_scratch_online_build_remedy() {
    let Some(world) = World::new("e2e_vendor_gradle_build::scratch_online") else {
        return;
    };
    let proj = world.root.join("proj");
    let build = format!(
        "plugins {{ id 'java' }}\nrepositories {{ mavenCentral() }}\ndependencies {{\n    implementation '{DEP}'\n    testImplementation '{DEP}:tests'\n}}\n{}tasks.register('readTestClasspath') {{\n    def socketTestFiles = configurations.testRuntimeClasspath\n    doLast {{ socketTestFiles.files.each {{ println('TESTCP ' + it.name) }} }}\n}}\n",
        print_cp_task(Dsl::Groovy, "runtimeClasspath")
    );
    write_project(
        &proj,
        &[
            ("settings.gradle", "rootProject.name = 'app'\n"),
            ("build.gradle", &build),
        ],
    );
    let out = world.build(&proj, &["printRuntimeClasspath"]);
    eprintln!("ROW   $ gradle printRuntimeClasspath  (a build that never read the test classpath): ok={}", ok(&out));
    eprintln!("ROW     Gradle's cache holds of victim 1.10.0: {:?}", scratch_online_cached(&world));
    stage_victim(&proj);
    scratch_online_vendor(&world, &proj, "first");
    let out = world.build(&proj, &["dependencies"]);
    eprintln!("ROW   $ gradle dependencies  (the command as printed): ok={}", ok(&out));
    eprintln!("ROW     Gradle's cache holds of victim 1.10.0: {:?}", scratch_online_cached(&world));
    scratch_online_vendor(&world, &proj, "after the printed command");
    let out = world.build(&proj, &["readTestClasspath"]);
    eprintln!("ROW   $ gradle readTestClasspath  (a task that reads the test classpath's files): ok={}", ok(&out));
    eprintln!("ROW     Gradle's cache holds of victim 1.10.0: {:?}", scratch_online_cached(&world));
    scratch_online_vendor(&world, &proj, "after a build that reads the files");
}

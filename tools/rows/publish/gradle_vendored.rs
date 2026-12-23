// SCRATCH (never committed): what `maven-publish` emits after a vendored pin.
#[test]
#[ignore = "scratch"]
fn gradle_vendor_scratch_publish() {
    const SUITE: &str = "e2e_vendor_gradle_build::scratch_publish";
    let Some(world) = World::new(SUITE) else {
        return;
    };
    let proj = world.root.join("proj");
    let build = format!(
        "{}apply plugin: 'maven-publish'\ngroup = 'com.example'\nversion = '1.0'\npublishing {{ publications {{ maven(MavenPublication) {{ from components.java\nversionMapping {{ usage('java-api') {{ fromResolutionOf('runtimeClasspath') }}\n usage('java-runtime') {{ fromResolutionResult() }} }}\n}} }} }}\n",
        groovy_app(&format!("    implementation '{DEP}'\n"))
    );
    write_project(
        &proj,
        &[
            ("settings.gradle", "rootProject.name = 'app'\n"),
            ("build.gradle", &build),
        ],
    );
    prepare(&world, &proj, "printRuntimeClasspath");
    let gen = |what: &str| {
        let out = world.build(
            &proj,
            &[
                "generatePomFileForMavenPublication",
                "generateMetadataFileForMavenPublication",
            ],
        );
        eprintln!("=== vendored: {what}: gradle exit {:?}", out.status.code());
        if !ok(&out) {
            eprintln!("{}", dump(&out));
        }
        let pom = std::fs::read_to_string(proj.join("build/publications/maven/pom-default.xml"))
            .unwrap_or_default();
        for l in pom
            .lines()
            .filter(|l| l.contains("<version>") || l.contains("<artifactId>"))
        {
            eprintln!("POM  {}", l.trim());
        }
        let module = std::fs::read_to_string(proj.join("build/publications/maven/module.json"))
            .unwrap_or_default();
        let v: serde_json::Value = serde_json::from_str(&module).unwrap_or_default();
        for variant in v["variants"].as_array().into_iter().flatten() {
            eprintln!("MODULE {} deps={}", variant["name"], variant["dependencies"]);
        }
    };
    gen("before vendor");
    let env = world.vendor(&proj);
    eprintln!("=== vendored: warnings {}", env["warnings"]);
    let out = world.build(&proj, &["printRuntimeClasspath"]);
    assert_victim(&out, "patched", Some(&proj), "after vendor");
    gen("after vendor");
}

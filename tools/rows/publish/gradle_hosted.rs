// SCRATCH (never committed): what `maven-publish` emits after a hosted pin.
#[test]
#[ignore = "scratch"]
fn gradle_hosted_scratch_publish() {
    let dsl = Dsl::Groovy;
    let mappings: [(&str, &str); 4] = [
        ("none", ""),
        (
            "allVariants",
            "versionMapping { allVariants { fromResolutionResult() } }",
        ),
        (
            "docs",
            "versionMapping { usage('java-api') { fromResolutionOf('runtimeClasspath') }\n usage('java-runtime') { fromResolutionResult() } }",
        ),
        ("lockonly", ""),
    ];
    for (name, mapping) in mappings {
        let lock = if name == "lockonly" {
            "dependencyLocking { lockAllConfigurations() }\n"
        } else {
            ""
        };
        let extra = format!(
            "apply plugin: 'maven-publish'\ngroup = 'com.example'\nversion = '1.0'\n{lock}publishing {{ publications {{ maven(MavenPublication) {{ from components.java\n{mapping}\n}} }} }}\n"
        );
        let files = single(dsl, &[&implementation(dsl, &coordinate())], &extra);
        let Some(c) = cell(dsl, &files) else { return };
        let gen = |what: &str| {
            let out = c.run(&[
                "generatePomFileForMavenPublication",
                "generateMetadataFileForMavenPublication",
            ]);
            eprintln!("=== {name}: {what}: gradle exit {:?}", out.status.code());
            if !ok(&out) {
                eprintln!("{}", dump(&out));
                return;
            }
            let pom = std::fs::read_to_string(c.proj.join("build/publications/maven/pom-default.xml"))
                .unwrap_or_default();
            for l in pom.lines().filter(|l| l.contains("<version>") || l.contains("<artifactId>")) {
                eprintln!("POM  {}", l.trim());
            }
            let module = std::fs::read_to_string(c.proj.join("build/publications/maven/module.json"))
                .unwrap_or_default();
            let v: serde_json::Value = serde_json::from_str(&module).unwrap_or_default();
            for variant in v["variants"].as_array().into_iter().flatten() {
                eprintln!(
                    "MODULE {} deps={}",
                    variant["name"],
                    variant["dependencies"]
                );
            }
        };
        if name == "lockonly" {
            let out = c.run(&["dependencies", "--write-locks"]);
            eprintln!("=== {name}: write-locks exit {:?}", out.status.code());
        }
        gen("before the scan");
        let json = wire_and_build(&c, &Served::new(true), "publish");
        eprintln!("=== {name}: scan codes {:?}", codes(&json));
        let stderr_scan = c.socket_in(&c.proj, &{
            let api = c.api_args();
            let mut a: Vec<String> = vec!["scan".into(), "--mode".into(), "hosted".into(), "--yes".into()];
            a.extend(api);
            a
        }.iter().map(String::as_str).collect::<Vec<_>>());
        eprintln!("=== {name}: rescan exit {:?} warnings {:?}", stderr_scan.0, codes(&stderr_scan.1));
        gen("after the scan");
    }
}

// SCRATCH (never committed): a consumer of what `maven-publish` published.
#[test]
#[ignore = "scratch"]
fn gradle_hosted_scratch_consumer() {
    let dsl = Dsl::Groovy;
    for scanned in [false, true] {
        let extra = "apply plugin: 'maven-publish'\ngroup = 'com.example'\nversion = '1.0'\npublishing { publications { maven(MavenPublication) { from components.java\nversionMapping { usage('java-api') { fromResolutionOf('runtimeClasspath') }\n usage('java-runtime') { fromResolutionResult() } }\n} }\n repositories { maven { name = 'out'; url = uri(\"${rootDir}/../released\") } } }\n";
        let files = single(dsl, &[&implementation(dsl, &coordinate())], extra);
        let Some(c) = cell(dsl, &files) else { return };
        if scanned {
            let json = wire_and_build(&c, &Served::new(true), "publish");
            eprintln!("=== scanned: scan codes {:?}", codes(&json));
        } else {
            c.warm();
        }
        let out = c.run(&["publishMavenPublicationToOutRepository"]);
        eprintln!("=== scanned={scanned}: publish exit {:?}", out.status.code());
        if !ok(&out) {
            eprintln!("{}", dump(&out));
        }
        let released = c.root.join("released");
        let pom = std::fs::read_to_string(released.join("com/example/app/1.0/app-1.0.pom")).unwrap_or_default();
        for l in pom.lines().filter(|l| l.contains("<version>") || l.contains("<artifactId>") || l.contains("repositor")) {
            eprintln!("PUBLISHED POM  {}", l.trim());
        }
        // The consumer: its own project, the release repository and Central.
        let consumer = c.root.join("consumer");
        let build = format!(
            "plugins {{ id 'java' }}\nrepositories {{ maven {{ url = uri('{}') }}\n mavenCentral() }}\ndependencies {{ implementation 'com.example:app:1.0' }}\n{}",
            released.display(),
            print_cp_task(dsl, "runtimeClasspath")
        );
        gradle_build_common::write_project(
            &consumer,
            &[("settings.gradle", "rootProject.name = 'consumer'\n"), ("build.gradle", &build)],
        );
        let out = c.run_in(&consumer, &["printRuntimeClasspath"]);
        eprintln!("=== scanned={scanned}: consumer exit {:?}", out.status.code());
        let all = dump(&out);
        for l in all.lines().filter(|l| l.contains("victim") || l.contains("Could not") || l.contains("Searched") || l.contains("BUILD")) {
            eprintln!("CONSUMER  {}", l.trim());
        }
    }
}

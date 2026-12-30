
// ---- scratch (not for main): the production groups against their own serial chain ----
fn scratch_extras() -> Vec<(&'static str, Vec<(&'static str, &'static str)>)> {
    vec![
        ("gradle", vec![
            ("settings.gradle", "rootProject.name = 'x'\n"),
            ("build.gradle", "plugins { id 'java' }\nrepositories { mavenCentral() }\ndependencies { implementation 'org.slf4j:slf4j-api:1.7.36' }\n"),
            ("gradle.lockfile", "# This is a Gradle generated file for dependency locking.\n# Manual edits can break the build and are not advised.\n# This file is expected to be part of source control.\norg.slf4j:slf4j-api:1.7.36=compileClasspath,runtimeClasspath\nempty=\n"),
        ]),
        ("sbt", vec![
            ("build.sbt", "libraryDependencies += \"org.slf4j\" % \"slf4j-api\" % \"1.7.36\"\n"),
            ("project/build.properties", "sbt.version=1.10.0\n"),
        ]),
        ("mill", vec![("build.mill", "package build\n")]),
        ("scala-cli", vec![("project.scala", "//> using dep org.slf4j:slf4j-api:1.7.36\n")]),
        ("bazel", vec![
            ("MODULE.bazel", "module(name = \"x\")\nbazel_dep(name = \"rules_jvm_external\", version = \"6.7\")\nmaven = use_extension(\"@rules_jvm_external//:extensions.bzl\", \"maven\")\nmaven.install(artifacts = [\"org.slf4j:slf4j-api:1.7.36\"], lock_file = \"//:maven_install.json\")\nuse_repo(maven, \"maven\")\n"),
            ("maven_install.json", "{\n  \"artifacts\": {\n    \"org.slf4j:slf4j-api\": {\n      \"shasums\": {\n        \"jar\": \"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"\n      },\n      \"version\": \"1.7.36\"\n    }\n  },\n  \"dependencies\": {},\n  \"repositories\": {\n    \"https://repo1.maven.org/maven2/\": [\"org.slf4j:slf4j-api\"]\n  },\n  \"version\": \"2\"\n}\n"),
            (".bazelversion", "8.2.1\n"),
        ]),
        ("pipenv", vec![
            ("Pipfile", "[packages]\nsix = \"==1.16.0\"\n"),
            ("Pipfile.lock", "{\n    \"_meta\": {\"hash\": {\"sha256\": \"x\"}, \"pipfile-spec\": 6, \"requires\": {}, \"sources\": [{\"name\": \"pypi\", \"url\": \"https://pypi.org/simple\", \"verify_ssl\": true}]},\n    \"default\": {\n        \"six\": {\"hashes\": [\"sha256:aaaa\"], \"index\": \"pypi\", \"version\": \"==1.16.0\"}\n    },\n    \"develop\": {}\n}\n"),
        ]),
        ("pdm", vec![
            ("pdm.lock", "[metadata]\ngroups = [\"default\"]\nstrategy = [\"inherit_metadata\"]\nlock_version = \"4.5.0\"\ncontent_hash = \"sha256:x\"\n\n[[package]]\nname = \"six\"\nversion = \"1.16.0\"\ngroups = [\"default\"]\nfiles = [\n    {file = \"six-1.16.0-py2.py3-none-any.whl\", hash = \"sha256:aaaa\"},\n]\n"),
        ]),
        ("poetry", vec![
            ("poetry.lock", "[[package]]\nname = \"six\"\nversion = \"1.16.0\"\ndescription = \"\"\noptional = false\npython-versions = \"*\"\nfiles = [\n    {file = \"six-1.16.0-py2.py3-none-any.whl\", hash = \"sha256:aaaa\"},\n]\n\n[metadata]\nlock-version = \"2.1\"\npython-versions = \"*\"\ncontent-hash = \"x\"\n"),
        ]),
        ("no-pypi-wiring", vec![("setup.py", "from setuptools import setup\nsetup()\n")]),
    ]
}

fn scratch_six() -> DepOverride {
    DepOverride {
        ecosystem: "pypi".into(),
        name: "six".into(),
        namespace: None,
        version: "1.16.0".into(),
        token: String::new(),
        patch_uuid: "six-uuid".into(),
        artifact_url: "https://patch.test/six-1.16.0-py2.py3-none-any.whl".into(),
        npm_registry_url: None,
        registry_override: None,
        integrity: Integrity {
            sha256: Some("b".repeat(64)),
            ..Default::default()
        },
    }
}

/// (merged == serial, fell back, what the groups did) for one input.
fn scratch_compare(
    label: &str,
    files: &BTreeMap<String, String>,
    overrides: &[DepOverride],
    seen: &mut std::collections::BTreeSet<String>,
) -> (usize, usize) {
    let (mut same, mut fell_back) = (0, 0);
    for (pipenv_major, bun_lockb_present) in [(None, false), (Some(2026), false), (None, true)] {
        let mut prefix = RewriteResult::default();
        let overrides = withhold_pypi_platform_wheels(overrides, &mut prefix);
        let overrides: &[DepOverride] = &overrides;
        if pdm_drives(files) {
            pdm::rewrite(files, overrides, &mut prefix);
        }
        let overrides = withhold(overrides, &prefix.refused_pdm_uuids);
        pipenv::rewrite(files, &overrides, pipenv_major, &mut prefix);
        let overrides = withhold(&overrides, &prefix.refused_pipenv_uuids);
        let none = std::collections::BTreeSet::new();
        let outer = yarnrc::OuterYarnMirror::default();
        let no_metadata = BTreeMap::new();
        let groups = rewriter_groups(
            files,
            &overrides,
            bun_lockb_present,
            &no_metadata,
            &none,
            &outer,
            &CratesIoSource::Registry,
            None,
        );
        let serial = rewrite_groups_serial(prefix.clone(), &groups);
        for w in &serial.warnings {
            seen.insert(format!("warning {}", w.code));
        }
        for e in &serial.edits {
            seen.insert(format!("edit {}", e.path));
        }
        if !serial.confirmed_gradle_uuids.is_empty() { seen.insert("confirmed gradle".into()); }
        if !serial.confirmed_sbt_uuids.is_empty() { seen.insert("confirmed sbt".into()); }
        if !serial.confirmed_bazel_maven_uuids.is_empty() { seen.insert("confirmed bazel maven".into()); }
        if !serial.maven_reactor_uuids.is_empty() { seen.insert("maven reactor".into()); }
        match merge_group_outputs(&prefix, run_groups_concurrently(&prefix, &groups)) {
            Some(merged) => {
                assert_eq!(merged, serial, "{label} (pipenv {pipenv_major:?}, bun {bun_lockb_present})");
                same += 1;
            }
            None => {
                eprintln!("FELL BACK: {label}");
                fell_back += 1;
            }
        }
    }
    (same, fell_back)
}

#[test]
fn scratch_production_groups_merge_as_their_own_serial_chain() {
    let mut dirs = Vec::new();
    for root in fixture_roots() {
        cases(&root, &mut dirs);
    }
    let mut all: Vec<Case> = Vec::new();
    for case in &dirs {
        let Ok(overrides) = serde_json::from_str::<Vec<DepOverride>>(
            &std::fs::read_to_string(case.join("overrides.json")).unwrap(),
        ) else {
            continue;
        };
        all.push((read_tree(&case.join("input")), overrides));
    }
    let maven_basic = all
        .iter()
        .find(|(f, o)| f.contains_key("pom.xml") && o.iter().any(|d| d.name == "slf4j-api"))
        .unwrap()
        .1
        .clone();
    let extras = scratch_extras();
    let (mut same, mut fell_back, mut inputs) = (0, 0, 0);
    let mut seen = std::collections::BTreeSet::new();
    // every golden case alone, then with each extra set, then with all of them
    for (i, (files, overrides)) in all.iter().enumerate() {
        let mut variants: Vec<(String, BTreeMap<String, String>)> = vec![(format!("case {i}"), files.clone())];
        for (name, set) in &extras {
            let mut f = files.clone();
            for (k, v) in set {
                f.entry(k.to_string()).or_insert_with(|| v.to_string());
            }
            variants.push((format!("case {i} + {name}"), f));
        }
        let mut f = files.clone();
        for (_, set) in &extras {
            for (k, v) in set {
                f.entry(k.to_string()).or_insert_with(|| v.to_string());
            }
        }
        variants.push((format!("case {i} + all"), f));
        let mut ov = overrides.clone();
        ov.extend(maven_basic.iter().cloned());
        ov.push(scratch_six());
        for (label, f) in variants {
            let (s, fb) = scratch_compare(&label, &f, &ov, &mut seen);
            same += s;
            fell_back += fb;
            inputs += 1;
        }
    }
    // the extras with no golden case under them
    for (name, set) in &extras {
        let f: BTreeMap<String, String> = set.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let mut ov = maven_basic.clone();
        ov.push(scratch_six());
        let (s, fb) = scratch_compare(&format!("{name} alone"), &f, &ov, &mut seen);
        same += s;
        fell_back += fb;
        inputs += 1;
    }
    eprintln!("SCRATCH inputs={inputs} merged-equal={same} fell-back={fell_back}");
    for s in &seen {
        eprintln!("SCRATCH saw {s}");
    }
}


#[test]
fn zz_scratch_shapes() {
    for (label, shape) in [("reactor", Shape::Reactor), ("gradle", Shape::Gradle)] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fixture(root, shape, &[("foo", FOO_UUID)]);
        ok(root, &["vendor"]);
        println!("ROW {label}: m2 warm: {:?}", out_of_sync_warnings(root).len());
        // the base jar patched in place (an agent-mode apply earlier)
        let after = b"NOTICE foo\nPATCHED\n";
        std::fs::write(root.join("m2/org/example/foo/1.0/foo-1.0.jar"), jar(after)).unwrap();
        println!("ROW {label}: m2 copy patched: {:?}", out_of_sync_warnings(root).len());
        std::fs::remove_dir_all(root.join("m2/org/example/foo/1.0")).unwrap();
        println!("ROW {label}: m2 copy gone: {:?}", out_of_sync_warnings(root).len());
        // a Gradle files-2.1 copy
        let state: serde_json::Value = serde_json::from_slice(&std::fs::read(root.join("proj/.socket/vendor/state.json")).unwrap()).unwrap();
        println!("ROW {label}: ledger: {}", serde_json::to_string(&state).unwrap().chars().take(900).collect::<String>());
    }
}

#[test]
fn zz_scratch_gradle_maven_local() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fixture(root, Shape::Gradle, &[("foo", FOO_UUID)]);
    let build = root.join("proj/app/build.gradle");
    let text = std::fs::read_to_string(&build).unwrap();
    std::fs::write(&build, text.replace("repositories { mavenCentral() }", "repositories { mavenLocal(); mavenCentral() }")).unwrap();
    let (code, env) = socket(root, &["vendor"]);
    println!("ROW gradle+mavenLocal vendor: exit={code:?} summary={} events={:?}", env["summary"], events(&env));
    if code == Some(0) {
        println!("ROW gradle+mavenLocal: m2 warm: {:?}", out_of_sync_warnings(root));
    }
}

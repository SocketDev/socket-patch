// SCRATCH (never committed; tools/rows/reinstallnote/gradle_vendored.rs): #3045's reinstall note on
// vendored Gradle. For the end of crates/socket-patch-cli/tests/e2e_vendor_gradle_build.rs.
#[test]
#[ignore = "scratch"]
fn gradle_vendor_scratch_rollback_note() {
    const SUITE: &str = "e2e_vendor_gradle_build::scratch_rollback_note";
    let Some(world) = World::new(SUITE) else {
        return;
    };
    let proj = world.root.join("proj");
    simple_project(&proj);
    prepare(&world, &proj, "printRuntimeClasspath");
    let env = world.vendor(&proj);
    eprintln!("=== vendor: applied {} warnings {}", env["summary"]["applied"], env["warnings"]);
    let out = world.build(&proj, &["printRuntimeClasspath"]);
    assert_victim(&out, "patched", Some(&proj), "after vendor");
    let (code, env) = world.socket(&proj, &["rollback", "--offline"]);
    eprintln!("=== rollback: exit {code:?} warnings {}", env["warnings"]);
    eprintln!("=== rollback: summary {}", env["summary"]);
    eprintln!("=== .socket/vendor exists: {}", proj.join(".socket/vendor").exists());
    let out = world.build(&proj, &["printRuntimeClasspath"]);
    let jar = assert_victim(&out, "pristine", None, "after rollback");
    eprintln!("=== the next build reads {}", jar.strip_prefix(&world.root).unwrap_or(&jar).display());
}

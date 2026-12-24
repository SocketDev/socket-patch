
// ── scratch (never committed): what `rollback` says of installed trees
// after a hosted Gradle pin, and what the next build takes ──
//
//   <test binary> scratch_reinstall_note_after_a_hosted_gradle_rollback --ignored --nocapture
#[test]
#[ignore = "scratch: real Gradle"]
fn scratch_reinstall_note_after_a_hosted_gradle_rollback() {
    for_each_dsl(|dsl| {
        let dep = implementation(dsl, &coordinate());
        let Some(c) = cell(dsl, &single(dsl, &[&dep], &locking(dsl, None))) else {
            return;
        };
        let jar_of = |out: &Output| -> String {
            if !ok(out) {
                return format!("BUILD FAILED\n{}", dump(out));
            }
            gradle_classpath(out)
                .iter()
                .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
                .filter(|n| n.starts_with(&format!("{VICTIM}-")))
                .collect::<Vec<_>>()
                .join(", ")
        };
        println!("\n=== {dsl:?}");
        let out = c.build(&["--write-locks"]);
        println!("  before the scan: {}", jar_of(&out));
        c.serve_leaf(&Served::new(true));
        let (code, json) = c.scan_in(&c.proj, &[]);
        println!(
            "  scan --mode hosted: exit {code:?}, applied {}",
            json["summary"]["applied"]
        );
        let out = c.build(&[]);
        println!("  build after the scan: {}", jar_of(&out));
        let (code, json, _) =
            c.socket_in(&c.proj, &["rollback", "--yes", "--offline", "--dry-run"]);
        println!("  rollback --dry-run --json: exit {code:?} warnings {}", json["warnings"]);
        let mut cmd = hermetic::command(Path::new(env!("CARGO_BIN_EXE_socket-patch")));
        prebuilt_common::jvm_env::isolate_cli(&mut cmd);
        let out = cmd
            .args(["rollback", "--yes", "--offline", "--cwd", c.proj.to_str().unwrap()])
            .env("SOCKET_TELEMETRY_DISABLED", "1")
            .env("SOCKET_NO_CONFIG", "1")
            .env("GRADLE_USER_HOME", &c.home)
            .env_remove("M2_HOME")
            .output()
            .unwrap();
        println!("  rollback --yes --offline: exit {:?}", out.status.code());
        for line in String::from_utf8_lossy(&out.stdout)
            .lines()
            .chain(String::from_utf8_lossy(&out.stderr).lines())
        {
            if !line.trim().is_empty() {
                println!("      | {line}");
            }
        }
        let out = c.build(&["--offline"]);
        println!("  gradle --offline right after the rollback: {}", jar_of(&out));
    });
}

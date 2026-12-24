
// ── scratch (never committed): failOnVersionConflict() over a hosted pin ──
/// A build that fails on any version conflict declares the victim and an
/// artifact that depends on it at the same version. It must build before
/// the hosted scan and after it.
#[test]
#[ignore = "scratch: real Gradle"]
fn scratch_gradle_hosted_fail_on_version_conflict() {
    for_each_dsl(|dsl| {
        let consumer = format!("{GROUP}:{CONSUMER}:{CONSUMER_VERSION}");
        let files = single(
            dsl,
            &[&implementation(dsl, &coordinate()), &implementation(dsl, &consumer)],
            "configurations.all { resolutionStrategy { failOnVersionConflict() } }\n",
        );
        let Some(c) = cell(dsl, &files) else { return };
        let brief = |out: &Output| -> String {
            let text = dump(out);
            let lines: Vec<&str> = text
                .lines()
                .filter(|l| {
                    l.contains("BUILD ") || l.contains("onflict") || l.contains("victim")
                })
                .take(12)
                .collect();
            format!("exit {:?}\n      {}", out.status.code(), lines.join("\n      "))
        };
        println!("\n=== {dsl:?}");
        let before = c.build(&[]);
        println!("  before: {}", brief(&before));
        c.serve_leaf(&Served::new(true));
        let (code, json) = c.scan_in(&c.proj, &[]);
        println!(
            "  scan --mode hosted: exit {code:?}, applied {}, warnings {:?}",
            json["summary"]["applied"],
            codes(&json)
        );
        let after = c.build(&[]);
        println!("  after: {}", brief(&after));
    });
}

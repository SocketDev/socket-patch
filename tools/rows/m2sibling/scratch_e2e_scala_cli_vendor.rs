
#[cfg(not(windows))]
#[test]
fn zz_scratch_scala_cli_vex() {
    for evidence in [None, Some("1.0")] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let home = fixture(root, &[("foo", FOO_UUID)], evidence);
        let (code, env) = socket(root, &home, &["vendor"]);
        println!("ROW scala-cli (evidence {evidence:?}) vendor: exit={code:?} {}", env["summary"]);
        let vex = root.join("vex.json");
        let (code, env) = socket(
            root,
            &home,
            &["vex", "--offline", "-O", vex.to_str().unwrap(), "--product", "pkg:generic/x@1"],
        );
        let statuses = std::fs::read(&vex)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .map(|d| {
                d["statements"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|s| s["status"].as_str().unwrap_or("?").to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_else(|| "no document".into());
        println!("ROW scala-cli (evidence {evidence:?}): vex exit={code:?} statements={statuses}");
        for w in env["warnings"].as_array().into_iter().flatten() {
            println!(
                "ROW    {}: {}",
                w["code"].as_str().unwrap_or("?"),
                w["detail"].as_str().unwrap_or("").chars().take(300).collect::<String>()
            );
        }
    }
}

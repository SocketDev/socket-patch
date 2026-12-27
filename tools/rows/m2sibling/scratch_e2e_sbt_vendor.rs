
#[test]
fn zz_scratch_sbt_vex() {
    let tmp = tempfile::tempdir().unwrap();
    let fx = Fixture::new(tmp.path(), &[(GSON, GSON_UUID)]);
    let env = fx.ok(&["vendor"]);
    println!("ROW sbt vendor: {}", env["summary"]);
    for label in ["before sbt update", "after sbt update"] {
        let vex = tmp.path().join("vex.json");
        let _ = std::fs::remove_file(&vex);
        let (code, env) = fx.run(&[
            "vex",
            "--offline",
            "-O",
            vex.to_str().unwrap(),
            "--product",
            "pkg:generic/x@1",
        ]);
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
        let warnings: Vec<String> = env["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|w| {
                format!(
                    "{}: {}",
                    w["code"].as_str().unwrap_or("?"),
                    w["detail"].as_str().unwrap_or("").chars().take(260).collect::<String>()
                )
            })
            .collect();
        println!("ROW sbt {label}: vex exit={code:?} statements={statuses}");
        for w in warnings {
            println!("ROW    {w}");
        }
        if label == "before sbt update" {
            fx.sbt_update(&[(GSON, GSON_UUID)]);
        }
    }
    let cache = fx.home.coursier_cache();
    let mut jars: Vec<String> = files_under(&cache)
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "jar"))
        .map(|p| p.strip_prefix(&cache).unwrap().to_string_lossy().into_owned())
        .collect();
    jars.sort();
    println!("ROW sbt coursier cache jars: {jars:?}");
}

fn scratch_socket(
    cwd: &Path,
    m2: &Path,
    args: &[&str],
    registry: &str,
) -> (Option<i32>, String, String) {
    let mut cmd = hermetic::command(&binary());
    hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv]);
    let _fixture = prebuilt_common::prepare_command(
        &mut cmd,
        cwd,
        args,
        &[("MAVEN_REPO_LOCAL", m2.to_str().unwrap())],
    );
    match registry {
        "standin" => {}
        "closed" => {
            cmd.env("SOCKET_MAVEN_REGISTRY", "http://127.0.0.1:9/maven2");
        }
        "offline" => {
            cmd.env("SOCKET_OFFLINE", "1");
        }
        other => panic!("ROW_REGISTRY={other}"),
    }
    let out = cmd
        .current_dir(cwd)
        .env("MAVEN_REPO_LOCAL", m2)
        .env_remove("M2_HOME")
        .output()
        .expect("run socket-patch");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

// ── scratch (never committed): #715, one declaration in several markup
// shapes through vendored Maven, against what real Maven then builds.
#[test]
#[ignore = "scratch"]
fn zz_scratch_pom_shapes() {
    let Some(mvn) = Mvn::detect(SUITE) else {
        return;
    };
    let plain = "    <dependency>\n      <groupId>org.apache.commons</groupId>\n      \
<artifactId>commons-text</artifactId>\n      <version>1.10.0</version>\n    </dependency>";
    let shapes: Vec<(&str, String)> = vec![
        ("control", plain.to_string()),
        ("comment-in", "    <dependency>\n      <groupId>org.apache.commons</groupId> <!-- <groupId>org.other</groupId> -->\n      <!-- <version>1.9</version> held back -->\n      <artifactId>commons-text</artifactId>\n      <version>1.10.0</version> <!-- was 1.9 -->\n    </dependency>".to_string()),
        ("commented-out", format!("    <!--\n{plain}\n    -->\n{plain}")),
        ("exclusions-first", "    <dependency>\n      <exclusions>\n        <exclusion><groupId>org.example</groupId><artifactId>other</artifactId></exclusion>\n      </exclusions>\n      <version>1.10.0</version>\n      <artifactId>commons-text</artifactId>\n      <groupId>org.apache.commons</groupId>\n    </dependency>".to_string()),
        ("multiline", "    <dependency>\n      <groupId>\n        org.apache.commons\n      </groupId>\n      <artifactId>\n        commons-text\n      </artifactId>\n      <version>\n        1.10.0\n      </version>\n    </dependency>".to_string()),
        ("cdata", "    <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version><![CDATA[1.10.0]]></version></dependency>".to_string()),
        ("twice", format!("{plain}\n{plain}")),
        ("one-line", "    <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.10.0</version></dependency>".to_string()),
    ];
    let only = std::env::var("ROW_SHAPE").ok();
    for (name, block) in shapes {
        if only.as_deref().is_some_and(|o| o != name) {
            continue;
        }
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().canonicalize().unwrap();
        let m2 = root.join("m2");
        let proj = root.join("proj");
        let settings = root.join("settings.xml");
        write_settings(&settings, &[]);
        let Some((jar, _pom)) = warm_fixture(SUITE, &mvn, &proj, &m2, &settings) else {
            return;
        };
        let mut pom = consumer_pom(VERSION);
        assert!(pom.contains(plain), "fixture pom changed");
        pom = pom.replace(plain, &block);
        if std::env::var_os("ROW_BOM_CRLF").is_some() {
            pom = format!("\u{feff}{}", pom.replace('\n', "\r\n"));
        }
        std::fs::write(proj.join("pom.xml"), &pom).unwrap();
        let before = mvn.copy_dependencies(&proj, &m2, &settings, "target/before");
        let jars = |dir: &str| {
            let mut names: Vec<String> = std::fs::read_dir(proj.join(dir))
                .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
                .unwrap_or_default();
            names.sort();
            names.join(" ")
        };
        println!("ROW == {name}: maven before: ok={} {}", ok(&before), jars("target/before"));
        let _ = std::fs::remove_dir_all(proj.join("target"));
        let (orig, patched) = patched_member(&jar, UUID);
        stage_manifest(&proj, &orig, &patched);
        let cwd = proj.to_str().unwrap();
        let (code, stdout, stderr) = scratch_socket(&proj, &m2, &["vendor", "--json", "--cwd", cwd], "standin");
        let env: serde_json::Value = serde_json::from_str(&stdout).unwrap_or(serde_json::Value::Null);
        let codes: Vec<String> = env["events"].as_array().into_iter().flatten()
            .map(|e| format!("{}:{}", e["action"].as_str().unwrap_or("?"), e["errorCode"].as_str().unwrap_or("-")))
            .filter(|c| !c.contains("vendor_jvm_degraded") && !c.contains("vendor_prebuilt_downloaded"))
            .collect();
        println!("ROW    vendor: exit={code:?} applied={} failed={} events={codes:?}", env["summary"]["applied"], env["summary"]["failed"]);
        for e in env["events"].as_array().into_iter().flatten() {
            if e["action"] == "failed" || e["errorCode"] == "vendor_jvm_note" {
                println!("ROW      {} {} {}", e["errorCode"], e["reason"], e["error"]);
            }
        }
        if env.is_null() { println!("ROW    stdout={stdout} stderr={stderr}"); }
        let wired = std::fs::read_to_string(proj.join("pom.xml")).unwrap_or_default();
        println!("ROW    pom: {} suffixed version(s), {} base version(s), bytes {} -> {}",
            wired.matches("1.10.0-socket.").count(), wired.matches(">1.10.0<").count() + wired.matches("[1.10.0]").count(), pom.len(), wired.len());
        let after = mvn.copy_dependencies(&proj, &m2, &settings, "target/after");
        println!("ROW    maven after:  ok={} {}", ok(&after), jars("target/after"));
        if !ok(&after) {
            let text = String::from_utf8_lossy(&after.stdout);
            for line in text.lines().filter(|l| l.contains("ERROR")).take(4) { println!("ROW      {line}"); }
        }
        let _ = std::fs::remove_dir_all(proj.join("target"));
        let (code, stdout, _) = scratch_socket(&proj, &m2, &["vendor", "--check", "--json", "--cwd", cwd], "standin");
        let env: serde_json::Value = serde_json::from_str(&stdout).unwrap_or(serde_json::Value::Null);
        println!("ROW    vendor --check: exit={code:?} verified={} failed={} warnings={}", env["summary"]["verified"], env["summary"]["failed"],
            env["warnings"].as_array().map(|w| w.iter().map(|w| w["code"].as_str().unwrap_or("?").to_string()).collect::<Vec<_>>().join(",")).unwrap_or_default());
        let vex = root.join("vex.json");
        let (code, _, stderr) = scratch_socket(&proj, &m2, &["vex", "--cwd", cwd, "--offline", "--product", PRODUCT, "-O", vex.to_str().unwrap()], "standin");
        let statuses = std::fs::read(&vex).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .map(|d| d["statements"].as_array().into_iter().flatten().map(|s| s["status"].as_str().unwrap_or("?").to_string()).collect::<Vec<_>>().join(","))
            .unwrap_or_else(|| "no document".into());
        println!("ROW    vex: exit={code:?} {statuses} {}", stderr.lines().filter(|l| l.contains("Warning") || l.contains("Error")).take(2).collect::<Vec<_>>().join(" | ").chars().take(300).collect::<String>());
        let (code, _, _) = scratch_socket(&proj, &m2, &["vendor", "--revert", "--json", "--cwd", cwd], "standin");
        let back = std::fs::read_to_string(proj.join("pom.xml")).unwrap_or_default();
        println!("ROW    vendor --revert: exit={code:?} pom byte-identical to the original: {}", back == pom);
    }
}

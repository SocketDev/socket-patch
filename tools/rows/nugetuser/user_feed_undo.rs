// Scratch rows for `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`:
// append this file to the suite, run it, take it out again.
//
//   SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
//   cargo test -p socket-patch-cli --test e2e_nuget_dotnet_build -- \
//       --ignored scratch_user_config_feed_undo --nocapture
//
// Where a second package source is declared, and what the hosted undo then
// does with the lock's contentHash. `corp` is a folder feed that holds its
// own build of Newtonsoft.Json 13.0.3 (README.md differs, so the content
// hash differs from nuget.org's). Per row: the configs, a real restore
// (which feed's hash the lock takes), the hosted scan, the config it
// writes, `rollback --yes --json`, the lock's hash afterwards, and a locked
// restore of the result on a cold packages folder, beside a control: the
// locked restore of the files as they were before the scan.
//
// USER_ROWS=a,b picks rows by label; USER_UNDO="remove <purl> --yes" (words)
// replaces the undo; USER_CORP=same makes corp a faithful proxy (it holds
// nuget.org's own package).

fn scratch_repack(upstream: &[u8], member: &str, extra: &[u8]) -> Vec<u8> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(upstream)).unwrap();
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let mut touched = false;
        for i in 0..archive.len() {
            let mut f = archive.by_index(i).unwrap();
            let name = f.name().unwrap().into_owned();
            if name == ".signature.p7s" || f.is_dir() {
                continue;
            }
            let mut bytes = Vec::new();
            f.read_to_end(&mut bytes).unwrap();
            if name == member {
                bytes.extend_from_slice(extra);
                touched = true;
            }
            w.start_file(name, opts).unwrap();
            w.write_all(&bytes).unwrap();
        }
        assert!(touched, "upstream nupkg has no {member}");
        w.finish().unwrap();
    }
    buf.into_inner()
}

#[test]
#[ignore = "scratch"]
fn scratch_user_config_feed_undo() {
    let only: Option<Vec<String>> = std::env::var("USER_ROWS")
        .ok()
        .map(|v| v.split(',').map(str::to_string).collect());
    let undo_words: Vec<String> = std::env::var("USER_UNDO")
        .ok()
        .map(|v| v.split_whitespace().map(str::to_string).collect())
        .unwrap_or_else(|| vec!["rollback".into(), "--yes".into()]);
    // (label, the user config's sources, the project config's sources)
    // `C` = <clear />, `O` = nuget.org, `P` = corp; None = no such file.
    let rows: [(&str, Option<&str>, Option<&str>); 6] = [
        ("control-default", None, None),
        ("project-corp-only", None, Some("CP")),
        ("project-org-and-corp", None, Some("COP")),
        ("user-corp-only", Some("CP"), None),
        ("user-org-and-corp", Some("OP"), None),
        ("user-corp-project-org", Some("CP"), Some("O")),
    ];
    for (label, user, project) in rows {
        if only.as_ref().is_some_and(|o| !o.iter().any(|l| l == label)) {
            continue;
        }
        let sb = Sandbox::new();
        let Some(dn) = Dotnet::probe("scratch", &sb) else {
            return;
        };
        let home = sb.root().join("home");
        std::fs::create_dir_all(&home).unwrap();

        // nuget.org's package, through a helper project with its own home.
        let helper_sb = Sandbox::new();
        let helper = helper_sb.dir("helper");
        let store_h = helper_sb.dir("store-helper");
        restore_fixture(&dn, &helper_sb, &helper, &store_h);
        let upstream = std::fs::read(pkg_dir(&store_h).join(NUPKG_NAME)).unwrap();
        let pristine = std::fs::read(pkg_dir(&store_h).join(FILE_KEY)).unwrap();
        let org_hash = {
            let lock = std::fs::read_to_string(helper.join("packages.lock.json")).unwrap();
            let v: Value = serde_json::from_str(&lock).unwrap();
            scratch_hash(&v)
        };

        // corp's own build of the same id and version.
        let corp_feed = sb.dir("corp-feed");
        // USER_CORP=same: corp is a faithful proxy (nuget.org's own bytes).
        let corp_nupkg = if std::env::var("USER_CORP").as_deref() == Ok("same") {
            upstream.clone()
        } else {
            scratch_repack(&upstream, "README.md", b"\ncorp build\n")
        };
        std::fs::write(corp_feed.join(NUPKG_NAME), &corp_nupkg).unwrap();

        let config = |spec: &str| -> String {
            let mut s = String::from(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <packageSources>\n",
            );
            for c in spec.chars() {
                match c {
                    'C' => s.push_str("    <clear />\n"),
                    'O' => s.push_str(
                        "    <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n",
                    ),
                    'P' => s.push_str(&format!(
                        "    <add key=\"corp\" value=\"{}\" />\n",
                        corp_feed.display()
                    )),
                    _ => unreachable!(),
                }
            }
            s.push_str("  </packageSources>\n</configuration>\n");
            s
        };
        if let Some(spec) = user {
            let dir = home.join(".nuget/NuGet");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("NuGet.Config"), config(spec)).unwrap();
        }
        let repo = sb.dir("repo");
        let store = sb.dir("store");
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .unwrap();
        std::fs::write(repo.join("app.csproj"), dn.csproj()).unwrap();
        if let Some(spec) = project {
            std::fs::write(repo.join("nuget.config"), config(spec)).unwrap();
        }
        dn.restore_ok(&sb, &repo, &store, &[], "row restore");
        let read = |p: &Path| std::fs::read_to_string(p).ok();
        let before_cfg = read(&repo.join("nuget.config"));
        let before_lock = read(&repo.join("packages.lock.json")).unwrap();
        let before_hash = scratch_hash(&serde_json::from_str(&before_lock).unwrap());
        let corp_hash = content_hash(&corp_nupkg);
        let name = |h: &str| -> &str {
            if h == org_hash {
                "nuget.org's"
            } else if h == corp_hash {
                "corp's"
            } else {
                "another"
            }
        };

        let mut patched = pristine.clone();
        patched.extend_from_slice(MARKER);
        let nupkg = patched_nupkg(&upstream, &patched);
        let backend = Backend::start(HOSTED_UUID, &pristine, &patched, Some(&nupkg));
        let uri = backend.uri();
        let run = |args: &[&str]| -> (Option<i32>, Value, String) {
            let mut cmd = hermetic::command(&binary());
            hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv]);
            let out = cmd
                .args(args)
                .current_dir(&repo)
                .env("NUGET_PACKAGES", &store)
                .env("HOME", &home)
                .env("DOTNET_CLI_HOME", &home)
                .output()
                .expect("spawn socket-patch");
            let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
            let env = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
            (out.status.code(), env, stderr)
        };
        let codes = |env: &Value| -> Vec<String> {
            let events = env["events"].as_array().into_iter().flatten().map(|e| {
                format!(
                    "{}:{}",
                    e["action"].as_str().unwrap_or("?"),
                    e["errorCode"].as_str().unwrap_or("-")
                )
            });
            let warnings = env["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|w| format!("warning:{}", w["code"].as_str().unwrap_or("?")));
            let error = env["error"]["code"].as_str().map(|c| format!("error:{c}"));
            events.chain(warnings).chain(error).collect()
        };

        println!("\n=== {label}: user {user:?}, project {project:?}");
        println!("  the lock before the scan holds {} hash", name(&before_hash));
        let (code, env, stderr) = run(&[
            "scan",
            "--mode",
            "hosted",
            "--json",
            "--yes",
            "--api-url",
            &uri,
            "--org",
            ORG,
            "--api-token",
            "fake-token",
            "--patch-server-url",
            &uri,
        ]);
        println!(
            "  scan: exit {code:?} applied {} {:?}",
            env["summary"]["applied"],
            codes(&env)
        );
        if code != Some(0) {
            println!("  scan envelope: {env:#}\n  stderr: {stderr}");
            continue;
        }
        let pinned_cfg = read(&repo.join("nuget.config")).unwrap_or_default();
        println!("  nuget.config after the scan:\n{}", scratch_indent(&pinned_cfg));

        let mut undo: Vec<&str> = undo_words.iter().map(String::as_str).collect();
        undo.extend(["--json", "--patch-server-url", &uri]);
        let (code, env, stderr) = run(&undo);
        println!(
            "  undo {:?}: exit {code:?} summary {} {:?}",
            undo_words,
            env["summary"],
            codes(&env)
        );
        if let Some(msg) = env["error"]["message"].as_str() {
            println!("  undo error: {msg}");
        }
        for w in env["warnings"].as_array().into_iter().flatten() {
            println!("  undo warning: {} {}", w["code"], w["detail"]);
        }
        if env.is_null() {
            println!("  undo stderr: {stderr}");
        }
        let after_cfg = read(&repo.join("nuget.config"));
        let after_lock = read(&repo.join("packages.lock.json")).unwrap();
        let after_hash = scratch_hash(&serde_json::from_str(&after_lock).unwrap());
        println!(
            "  the lock after the undo: {} hash; byte for byte the first lock: {}",
            if after_hash == content_hash(&nupkg) {
                "the patched package's"
            } else {
                name(&after_hash)
            },
            after_lock == before_lock
        );
        println!(
            "  nuget.config after the undo: {}",
            match (&before_cfg, &after_cfg) {
                (b, a) if a == b => "as before the scan".to_string(),
                (_, None) => "gone".to_string(),
                (_, Some(a)) => format!("\n{}", scratch_indent(a)),
            }
        );

        // What the build does with each pair of files, on a cold folder.
        let locked = |tag: &str, cfg: &Option<String>, lock: &str| {
            let dir = sb.dir(&format!("co-{tag}"));
            let cold = sb.dir(&format!("store-{tag}"));
            std::fs::write(dir.join("app.csproj"), dn.csproj()).unwrap();
            if let Some(cfg) = cfg {
                std::fs::write(dir.join("nuget.config"), cfg).unwrap();
            }
            std::fs::write(dir.join("packages.lock.json"), lock).unwrap();
            let out = dn.restore(&sb, &dir, &cold, &["--locked-mode"]);
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let nu: std::collections::BTreeSet<&str> = text
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|w| w.starts_with("NU") && w.len() == 6)
                .collect();
            println!(
                "  dotnet restore --locked-mode, {tag}: exit {:?} {:?}",
                out.status.code(),
                nu
            );
        };
        locked("before-the-scan", &before_cfg, &before_lock);
        locked("after-the-undo", &after_cfg, &after_lock);
    }
}

fn scratch_hash(lock: &Value) -> String {
    let mut found = Vec::new();
    for (_, deps) in lock["dependencies"].as_object().into_iter().flatten() {
        for (id, entry) in deps.as_object().into_iter().flatten() {
            if id.eq_ignore_ascii_case(ID) {
                found.push(entry["contentHash"].as_str().unwrap_or("").to_string());
            }
        }
    }
    found.dedup();
    assert_eq!(found.len(), 1, "one hash for {ID}: {found:?}");
    found.remove(0)
}

fn scratch_indent(text: &str) -> String {
    text.lines()
        .map(|l| format!("      {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

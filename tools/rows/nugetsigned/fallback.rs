// Scratch rows for `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`:
// append this file to the suite, run it, take it out again.
//
//   SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
//   cargo test -p socket-patch-cli --test e2e_nuget_dotnet_build -- \
//       --ignored scratch_fallback_rows --nocapture
//
// A project whose `nuget.config` names a fallback packages folder
// (`<fallbackPackageFolders>`) that already holds the upstream release, as
// a machine-wide offline folder does. NuGet uses a fallback copy in place
// and asks no source for it. Each row: a real restore, one scan, a cold
// `dotnet restore`, which folder the restore resolved the package from and
// what bytes that copy holds, `vex`, the undo.

#[test]
#[ignore = "scratch"]
fn scratch_fallback_rows() {
    let sb = Sandbox::new();
    let Some(dn) = Dotnet::probe("scratch", &sb) else {
        return;
    };
    // The upstream release, extracted once, becomes each row's fallback folder.
    let seed = sb.dir("seed");
    let seed_store = sb.dir("seed-store");
    std::fs::write(seed.join("app.csproj"), dn.csproj()).unwrap();
    std::fs::write(seed.join("nuget.config"), REGISTRY_CONFIG).unwrap();
    dn.restore_ok(&sb, &seed, &seed_store, &[], "seed restore");
    let pristine = std::fs::read(pkg_dir(&seed_store).join(FILE_KEY)).unwrap();
    let mut patched = pristine.clone();
    patched.extend_from_slice(MARKER);
    let upstream = std::fs::read(pkg_dir(&seed_store).join(NUPKG_NAME)).unwrap();
    let nupkg = patched_nupkg(&upstream, &patched);
    let bytes_of = |dir: &Path| match std::fs::read(dir.join(FILE_KEY)).ok() {
        Some(b) if b == patched => "PATCHED",
        Some(b) if b == pristine => "UPSTREAM",
        Some(_) => "OTHER",
        None => "none",
    };
    let first_error = |out: &Output| -> String {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find(|l| l.contains("error"))
            .and_then(|l| l.split(" : ").nth(1))
            .unwrap_or("")
            .trim()
            .chars()
            .take(200)
            .collect()
    };
    for (mode, lock) in [
        ("vendored", true),
        ("vendored", false),
        ("hosted", true),
        ("hosted", false),
        ("agent", true),
    ] {
        let tag = format!("{mode}-{}", if lock { "lock" } else { "lockless" });
        let repo = sb.dir(&tag);
        let fallback = sb.dir(&format!("fallback-{tag}"));
        fs_tree::copy_tree(&seed_store, &fallback);
        let store_fx = sb.dir(&format!("store-{tag}"));
        let config = REGISTRY_CONFIG.replace(
            "</configuration>",
            &format!(
                "  <fallbackPackageFolders>\n    <add key=\"shared\" value=\"{}\" />\n  </fallbackPackageFolders>\n</configuration>",
                fallback.display()
            ),
        );
        std::fs::write(repo.join("nuget.config"), &config).unwrap();
        let csproj = if lock {
            dn.csproj()
        } else {
            dn.csproj().replace(
                "<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>",
                "<RestorePackagesWithLockFile>false</RestorePackagesWithLockFile>",
            )
        };
        std::fs::write(repo.join("app.csproj"), csproj).unwrap();
        dn.restore_ok(&sb, &repo, &store_fx, &[], "row restore");
        // Which folder a restore resolved the package from: the first
        // `packageFolders` entry that holds it.
        let resolved = |repo: &Path| -> String {
            let assets: Value = serde_json::from_str(
                &std::fs::read_to_string(repo.join("obj/project.assets.json")).unwrap_or_default(),
            )
            .unwrap_or(Value::Null);
            let folders: Vec<String> = assets["packageFolders"]
                .as_object()
                .map(|o| o.keys().cloned().collect())
                .unwrap_or_default();
            for f in &folders {
                let dir = pkg_dir(Path::new(f));
                if dir.is_dir() {
                    let which = if Path::new(f).starts_with(&fallback) { "the fallback folder" } else { "the packages folder" };
                    return format!("{which} ({})", bytes_of(&dir));
                }
            }
            "nowhere".to_string()
        };
        println!("\n[{tag}] before the scan the restore reads {}", resolved(&repo));
        let uuid = if mode == "hosted" { HOSTED_UUID } else { VENDORED_UUID };
        let backend = Backend::start(uuid, &pristine, &patched, Some(&nupkg));
        let uri = backend.uri();
        let api = ["--api-url", &uri, "--org", ORG, "--api-token", "fake-token", "--patch-server-url", &uri];
        let codes = |env: &Value| -> Vec<String> {
            let events = env["events"].as_array().into_iter().flatten().map(|e| {
                format!("{}:{}", e["action"].as_str().unwrap_or("?"), e["errorCode"].as_str().unwrap_or("-"))
            });
            let warnings = env["warnings"].as_array().into_iter().flatten()
                .map(|w| format!("warning:{}", w["code"].as_str().unwrap_or("?")));
            let error = env["error"]["code"].as_str().map(|c| format!("error:{c}"));
            events.chain(warnings).chain(error).collect()
        };
        let mut args = vec!["scan", "--mode", mode, "--json", "--yes"];
        args.extend(api);
        if mode == "vendored" {
            args.extend(["--vendor-source", "service"]);
        }
        let (code, env, _) = socket_patch(&repo, &store_fx, &args);
        let wired = std::fs::read_to_string(repo.join("nuget.config")).unwrap().contains("socket-patch-");
        println!("[{tag}] scan exit {code:?} {} {:?}; Socket source wired: {wired}", env["status"], codes(&env));
        for e in env["events"].as_array().into_iter().flatten().chain(env["warnings"].as_array().into_iter().flatten()) {
            let code = e["errorCode"].as_str().or(e["code"].as_str()).unwrap_or("");
            if code.contains("stale") || code.contains("lockless") || code.contains("no_lockfile") {
                println!("[{tag}]   {code}: {}", e["reason"].as_str().or(e["detail"].as_str()).or(e["message"].as_str()).unwrap_or(&e.to_string()));
            }
        }
        // The lockless hosted row keeps the config as the scan wrote it
        // (SDK 8 takes a plain-http source with a warning).
        if mode == "hosted" && wired && lock {
            allow_http_source(&repo.join("nuget.config"), uuid);
        }
        // A cold restore: an empty packages folder, the fallback folder as the machine has it.
        let store = if mode == "agent" { store_fx.clone() } else { sb.dir(&format!("store-after-{tag}")) };
        let _ = std::fs::remove_dir_all(repo.join("obj"));
        let out = dn.restore(&sb, &repo, &store, &[]);
        println!(
            "[{tag}] cold `dotnet restore`: exit {:?}; the restore reads {}; fallback copy {}; {}",
            out.status.code(),
            resolved(&repo),
            bytes_of(&pkg_dir(&fallback)),
            first_error(&out)
        );
        let run = VexRun {
            api_url: Some(uri.clone()),
            api_token: Some("fake-token".into()),
            org: Some(ORG.into()),
            patch_server_url: Some(uri.clone()),
            ..VexRun::default()
        };
        let v = vex_in(&repo, &store, run);
        let statements: Vec<String> = v
            .doc
            .as_ref()
            .and_then(|d| d["statements"].as_array())
            .into_iter()
            .flatten()
            .map(|s| s["status"].as_str().unwrap_or("?").to_string())
            .collect();
        println!("[{tag}] vex: exit {:?} statements {statements:?} {:?}", v.code, codes(&v.envelope));
        for e in v.envelope["warnings"].as_array().into_iter().flatten() {
            println!("[{tag}]   vex warning {}", e.to_string().chars().take(700).collect::<String>());
        }
        for sub in [vec!["rollback", "--yes", "--json"]] {
            let mut a = sub.clone();
            a.extend(api);
            let (code, env, _) = socket_patch(&repo, &store, &a);
            println!("[{tag}]   {}: exit {code:?} {} {:?}; fallback copy {}", sub.join(" "), env["status"], codes(&env), bytes_of(&pkg_dir(&fallback)));
        }
    }
}

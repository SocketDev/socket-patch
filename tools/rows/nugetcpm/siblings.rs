// Scratch rows for `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`:
// two projects under one `nuget.config`, the second on another release of
// the patched package. Append this file to the suite, run it, take it out.
//
//   SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
//   cargo test -p socket-patch-cli --test e2e_nuget_dotnet_build -- \
//       --ignored scratch_sibling_version_rows --nocapture
//
// Each row: `src/App1` on the patched release, `src/App2` on `OTHER`, each
// with or without a lock, a real restore of both, one scan per mode from
// the root, then a cold `dotnet restore` of each project.

#[test]
#[ignore = "scratch"]
fn scratch_sibling_version_rows() {
    const OTHER: &str = "12.0.3";
    let sb = Sandbox::new();
    let Some(dn) = Dotnet::probe("scratch", &sb) else {
        return;
    };
    let csproj = |version: &str, lock: bool, extra: &str| {
        format!(
            "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <TargetFramework>net{}.0</TargetFramework>\n{}    <NuGetAudit>false</NuGetAudit>\n{extra}  </PropertyGroup>\n  <ItemGroup>\n    <PackageReference Include=\"{ID}\" Version=\"{version}\" />\n  </ItemGroup>\n</Project>\n",
            dn.major,
            if lock { "    <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>\n" } else { "" },
        )
    };
    const WERROR: &str = "    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n";
    // (label, App1 keeps a lock, App2 keeps a lock, App2's extra properties, App2's version)
    let rows: [(&str, bool, bool, &str, &str); 6] = [
        ("lock+lock", true, true, "", OTHER),
        ("lockless+lockless", false, false, "", OTHER),
        ("lock+lockless", true, false, "", OTHER),
        ("lockless+lock", false, true, "", OTHER),
        ("lock+lockless-werror", true, false, WERROR, OTHER),
        ("lock+lockless-exact", true, false, "", "[12.0.3]"),
    ];
    let only = std::env::var("ROWS_ONLY").ok();
    for mode in ["vendored", "hosted"] {
        for (label, lock1, lock2, extra2, version2) in rows {
            let tag = format!("{mode}-{label}");
            if only.as_deref().is_some_and(|o| !tag.contains(o)) {
                continue;
            }
            let repo = sb.dir(&tag);
            let store_fx = sb.dir(&format!("store-{tag}"));
            Command::new("git").args(["init", "-q"]).current_dir(&repo).status().unwrap();
            let (app1, app2) = (repo.join("src/App1"), repo.join("src/App2"));
            std::fs::create_dir_all(&app1).unwrap();
            std::fs::create_dir_all(&app2).unwrap();
            std::fs::write(repo.join("nuget.config"), REGISTRY_CONFIG).unwrap();
            std::fs::write(app1.join("app1.csproj"), csproj(VERSION, lock1, "")).unwrap();
            std::fs::write(app2.join("app2.csproj"), csproj(version2, lock2, extra2)).unwrap();
            dn.restore_ok(&sb, &app1, &store_fx, &[], "row restore, App1");
            dn.restore_ok(&sb, &app2, &store_fx, &[], "row restore, App2");
            let versions = |store: &Path| -> Vec<String> {
                let mut v: Vec<String> = std::fs::read_dir(store.join(ID_LOWER))
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                v.sort();
                v
            };
            let resolved = |app: &Path| -> String {
                let text = std::fs::read_to_string(app.join("obj/project.assets.json")).unwrap_or_default();
                serde_json::from_str::<Value>(&text)
                    .ok()
                    .and_then(|doc| {
                        doc["libraries"].as_object()?.keys().find(|k| k.to_ascii_lowercase().starts_with("newtonsoft.json/")).cloned()
                    })
                    .unwrap_or_else(|| "(no restore)".into())
            };
            println!("\n[{tag}] before the scan: App1 resolves {}, App2 resolves {}", resolved(&app1), resolved(&app2));
            let pristine = std::fs::read(pkg_dir(&store_fx).join(FILE_KEY)).unwrap();
            let mut patched = pristine.clone();
            patched.extend_from_slice(MARKER);
            let upstream = std::fs::read(pkg_dir(&store_fx).join(NUPKG_NAME)).unwrap();
            let nupkg = patched_nupkg(&upstream, &patched);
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
            let (code, env, stderr) = socket_patch(&repo, &store_fx, &args);
            let config_after = std::fs::read_to_string(repo.join("nuget.config")).unwrap();
            let wired = config_after.contains("socket-patch-");
            println!("[{tag}] scan exit {code:?} {} {:?}; wired: {wired}", env["status"], codes(&env));
            if std::env::var_os("ROWS_SHOW").is_some() {
                println!("--- nuget.config\n{config_after}\n--- envelope\n{}\n--- stderr\n{stderr}", serde_json::to_string_pretty(&env).unwrap());
            }
            if mode == "hosted" && wired {
                allow_http_source(&repo.join("nuget.config"), uuid);
            }
            for (name, app) in [("App1", &app1), ("App2", &app2)] {
                let _ = std::fs::remove_dir_all(app.join("obj"));
                let store = sb.dir(&format!("after-{name}-{tag}"));
                let out = dn.restore(&sb, app, &store, &[]);
                let text = String::from_utf8_lossy(&out.stdout).into_owned();
                let line: String = text
                    .lines()
                    .find(|l| l.contains("error") || l.contains("warning"))
                    .and_then(|l| l.split(" : ").nth(1))
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(330)
                    .collect();
                let bytes = match std::fs::read(pkg_dir(&store).join(FILE_KEY)).ok() {
                    Some(b) if b == patched => "PATCHED",
                    Some(b) if b == pristine => "UPSTREAM",
                    Some(_) => "OTHER",
                    None => "none",
                };
                println!(
                    "[{tag}] cold `dotnet restore` of {name}: exit {:?}; resolves {}; folder holds {:?} ({VERSION}: {bytes}); {line}",
                    out.status.code(),
                    resolved(app),
                    versions(&store),
                );
            }
        }
    }
}

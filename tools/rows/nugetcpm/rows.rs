// Scratch rows for `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`:
// NuGet central package management. Append this file to the suite, run it,
// take it out again.
//
//   SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
//   cargo test -p socket-patch-cli --test e2e_nuget_dotnet_build -- \
//       --ignored scratch_cpm_rows --nocapture
//
// Each row: a `git init` repository with `Directory.Packages.props` and
// `nuget.config` at its root and `src/App/app.csproj`, a real restore, one
// scan per mode from the root, a cold `dotnet restore` (and one with
// `--locked-mode` where the project keeps a lock), the undo, and a cold
// restore again.

#[test]
#[ignore = "scratch"]
fn scratch_cpm_rows() {
    let sb = Sandbox::new();
    let Some(dn) = Dotnet::probe("scratch", &sb) else {
        return;
    };
    let props = |extra_props: &str, items: &str| {
        format!(
            "<Project>\n  <PropertyGroup>\n    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>\n{extra_props}  </PropertyGroup>\n  <ItemGroup>\n{items}  </ItemGroup>\n</Project>\n"
        )
    };
    let csproj = |lock: bool, extra_props: &str, items: &str| {
        format!(
            "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n    <TargetFramework>net{}.0</TargetFramework>\n{}    <NuGetAudit>false</NuGetAudit>\n{extra_props}  </PropertyGroup>\n  <ItemGroup>\n{items}  </ItemGroup>\n</Project>\n",
            dn.major,
            if lock { "    <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>\n" } else { "" },
        )
    };
    let pv = format!("    <PackageVersion Include=\"{ID}\" Version=\"{VERSION}\" />\n");
    let pr = format!("    <PackageReference Include=\"{ID}\" />\n");
    const WERROR: &str = "    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>\n";
    const PIN: &str = "    <CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled>\n";
    const BSON_PV: &str = "    <PackageVersion Include=\"Newtonsoft.Json.Bson\" Version=\"1.0.2\" />\n";
    const BSON_PR: &str = "    <PackageReference Include=\"Newtonsoft.Json.Bson\" />\n";
    // (label, Directory.Packages.props, app.csproj, keeps a lock)
    let rows: Vec<(&str, Option<String>, String, bool)> = vec![
        ("plain-lock", None, dn.csproj(), true),
        ("cpm-lock", Some(props("", &pv)), csproj(true, "", &pr), true),
        ("cpm-lock-werror", Some(props("", &pv)), csproj(true, WERROR, &pr), true),
        ("cpm-lockless", Some(props("", &pv)), csproj(false, "", &pr), false),
        ("cpm-lockless-werror", Some(props("", &pv)), csproj(false, WERROR, &pr), false),
        (
            "cpm-transitive-pin",
            Some(props(PIN, &format!("{pv}{BSON_PV}"))),
            csproj(true, "", BSON_PR),
            true,
        ),
        (
            "cpm-version-override",
            Some(props("", &format!("    <PackageVersion Include=\"{ID}\" Version=\"13.0.1\" />\n"))),
            csproj(true, "", &format!("    <PackageReference Include=\"{ID}\" VersionOverride=\"{VERSION}\" />\n")),
            true,
        ),
        (
            "multi-target",
            None,
            dn.csproj().replace(
                &format!("<TargetFramework>net{}.0</TargetFramework>", dn.major),
                &format!("<TargetFrameworks>net{}.0;netstandard2.0</TargetFrameworks>", dn.major),
            ),
            true,
        ),
        (
            "runtime-identifiers",
            None,
            dn.csproj().replace(
                "<NuGetAudit>false</NuGetAudit>",
                "<NuGetAudit>false</NuGetAudit>\n    <RuntimeIdentifiers>linux-x64;win-x64</RuntimeIdentifiers>",
            ),
            true,
        ),
        (
            "cpm-global-reference",
            Some(props("", &format!("    <GlobalPackageReference Include=\"{ID}\" Version=\"{VERSION}\" />\n"))),
            csproj(true, "", ""),
            true,
        ),
    ];
    let only = std::env::var("ROWS_ONLY").ok();
    for mode in ["vendored", "hosted"] {
        for (label, props_text, csproj_text, keeps_lock) in &rows {
            let tag = format!("{mode}-{label}");
            if only.as_deref().is_some_and(|o| !tag.contains(o)) {
                continue;
            }
            let repo = sb.dir(&tag);
            let store_fx = sb.dir(&format!("store-{tag}"));
            Command::new("git").args(["init", "-q"]).current_dir(&repo).status().unwrap();
            let app = repo.join("src/App");
            std::fs::create_dir_all(&app).unwrap();
            std::fs::write(repo.join("nuget.config"), REGISTRY_CONFIG).unwrap();
            if let Some(text) = props_text {
                std::fs::write(repo.join("Directory.Packages.props"), text).unwrap();
            }
            std::fs::write(app.join("app.csproj"), csproj_text).unwrap();
            dn.restore_ok(&sb, &app, &store_fx, &[], "row restore");
            let lock_path = app.join("packages.lock.json");
            let read = |p: &Path| std::fs::read_to_string(p).unwrap_or_default();
            let tracked = [
                repo.join("nuget.config"),
                lock_path.clone(),
                repo.join("Directory.Packages.props"),
                app.join("app.csproj"),
            ];
            let before: Vec<String> = tracked.iter().map(|p| read(p)).collect();
            let sections: Vec<String> = serde_json::from_str::<Value>(&before[1])
                .ok()
                .and_then(|doc| {
                    Some(
                        doc["dependencies"]
                            .as_object()?
                            .iter()
                            .map(|(fw, deps)| {
                                let has = deps.as_object().is_some_and(|d| d.keys().any(|k| k.eq_ignore_ascii_case(ID)));
                                format!("{fw}{}", if has { "*" } else { "" })
                            })
                            .collect(),
                    )
                })
                .unwrap_or_default();
            let entry_type = serde_json::from_str::<Value>(&before[1]).ok().and_then(|doc| {
                doc["dependencies"].as_object()?.values().find_map(|fw| {
                    fw.as_object()?.iter().find(|(k, _)| k.eq_ignore_ascii_case(ID)).map(|(_, e)| e["type"].to_string())
                })
            });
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
            let (code, env, _) = socket_patch(&repo, &store_fx, &args);
            let config_after = read(&repo.join("nuget.config"));
            let wired = config_after.contains("socket-patch-");
            let changed: Vec<&str> = ["nuget.config", "lock", "Directory.Packages.props", "app.csproj"]
                .into_iter()
                .zip(tracked.iter().zip(&before))
                .filter(|(_, (p, b))| &read(p) != *b)
                .map(|(n, _)| n)
                .collect();
            println!(
                "\n[{tag}] lock sections {sections:?} (* holds the package); lock entry type {}; scan exit {code:?} {} {:?}; wired: {wired}; mapping: {}; changed: {changed:?}",
                entry_type.as_deref().unwrap_or("(no lock)"),
                env["status"],
                codes(&env),
                config_after.contains("packageSourceMapping"),
            );
            if std::env::var_os("ROWS_SHOW").is_some() {
                println!("--- nuget.config\n{config_after}");
            }
            if mode == "hosted" && wired {
                allow_http_source(&repo.join("nuget.config"), uuid);
            }
            let line = |out: &Output| {
                let text = String::from_utf8_lossy(&out.stdout).into_owned();
                text.lines()
                    .find(|l| l.contains("error") || l.contains("warning"))
                    .and_then(|l| l.split(" : ").nth(1))
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(260)
                    .collect::<String>()
            };
            let installed = |store: &Path| match std::fs::read(pkg_dir(store).join(FILE_KEY)).ok() {
                Some(b) if b == patched => "PATCHED",
                Some(b) if b == pristine => "UPSTREAM",
                Some(_) => "OTHER",
                None => "none",
            };
            let cold = |name: &str, extra: &[&str]| {
                let _ = std::fs::remove_dir_all(app.join("obj"));
                let store = sb.dir(&format!("{name}-{tag}"));
                let out = dn.restore(&sb, &app, &store, extra);
                println!(
                    "[{tag}] cold `dotnet restore {}`: exit {:?}, installed {}; {}",
                    extra.join(" "),
                    out.status.code(),
                    installed(&store),
                    line(&out)
                );
            };
            cold("after", &[]);
            if *keeps_lock {
                cold("locked", &["--locked-mode"]);
            }
            let undo: Vec<&str> = if mode == "hosted" {
                vec!["rollback", "--yes", "--json"]
            } else {
                vec!["vendor", "--revert", "--yes", "--json"]
            };
            let mut a = undo.clone();
            a.extend(api);
            let (code, env, _) = socket_patch(&repo, &store_fx, &a);
            let left: Vec<&str> = ["nuget.config", "lock", "Directory.Packages.props", "app.csproj"]
                .into_iter()
                .zip(tracked.iter().zip(&before))
                .filter(|(_, (p, b))| &read(p) != *b)
                .map(|(n, _)| n)
                .collect();
            println!("[{tag}] {}: exit {code:?} {} {:?}; still differs from before the scan: {left:?}", undo[..1].join(" "), env["status"], codes(&env));
            cold("undone", &[]);
        }
    }
}

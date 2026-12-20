// Scratch rows for `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`
// (#3003, #3005): append this file to the suite, run it, take it out again.
//
//   SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
//   cargo test -p socket-patch-cli --test e2e_nuget_dotnet_build -- \
//       --ignored scratch_lock_path_rows --nocapture
//
// Each row: a `git init` repository with `src/App/app.csproj`, the
// `NuGetLockFilePath` in one file, a real restore, one scan per mode from
// `cwd`, then the undo commands (ROWS_UNDO=1) or a cold `dotnet restore`.

#[test]
#[ignore = "scratch"]
fn scratch_lock_path_rows() {
    const LITERAL: &str = "locks/app.lock.json";
    const EXPR: &str = "$(MSBuildProjectDirectory)/locks/$(MSBuildProjectName).lock.json";
    let sb = Sandbox::new();
    let Some(dn) = Dotnet::probe("scratch", &sb) else {
        return;
    };
    // (label, the file that sets the property ("" = none, "csproj" = the
    // project file), its directory, the value, the scan's cwd, a stale
    // default lock beside the project)
    let rows: [(&str, &str, &str, &str, &str, bool); 8] = [
        ("default", "", "", "", "", false),
        ("csproj-literal", "csproj", "", LITERAL, "", false),
        ("csproj-expr", "csproj", "", EXPR, "", false),
        ("props-root-literal", "Directory.Build.props", "", LITERAL, "", false),
        ("props-root-expr", "Directory.Build.props", "", EXPR, "", false),
        ("props-above-cwd", "Directory.Build.props", "", LITERAL, "src/App", false),
        ("targets-beside", "Directory.Build.targets", "src/App", LITERAL, "src/App", false),
        ("props-stale-default", "Directory.Build.props", "", LITERAL, "", true),
    ];
    let undo = std::env::var_os("ROWS_UNDO").is_some();
    for mode in ["vendored", "hosted"] {
        for (label, file, file_dir, value, cwd_rel, stale_default) in rows {
            let tag = format!("{mode}-{label}");
            let repo = sb.dir(&tag);
            let store_fx = sb.dir(&format!("store-{tag}"));
            Command::new("git").args(["init", "-q"]).current_dir(&repo).status().unwrap();
            let app = repo.join("src/App");
            std::fs::create_dir_all(&app).unwrap();
            let cwd = repo.join(cwd_rel);
            std::fs::write(cwd.join("nuget.config"), REGISTRY_CONFIG).unwrap();
            let property = format!("<NuGetLockFilePath>{value}</NuGetLockFilePath>");
            std::fs::write(app.join("app.csproj"), dn.csproj()).unwrap();
            if stale_default {
                dn.restore_ok(&sb, &app, &store_fx, &[], "restore before the property");
            }
            if file == "csproj" {
                let with = dn.csproj().replace(
                    "<NuGetAudit>false</NuGetAudit>",
                    &format!("<NuGetAudit>false</NuGetAudit>\n    {property}"),
                );
                std::fs::write(app.join("app.csproj"), with).unwrap();
            } else if !file.is_empty() {
                std::fs::write(
                    repo.join(file_dir).join(file),
                    format!("<Project>\n  <PropertyGroup>\n    {property}\n  </PropertyGroup>\n</Project>\n"),
                )
                .unwrap();
            }
            dn.restore_ok(&sb, &app, &store_fx, &[], "row restore");
            let read_lock = if file.is_empty() { app.join("packages.lock.json") } else { app.join(LITERAL) };
            let before = std::fs::read_to_string(&read_lock).unwrap_or_default();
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
            let (code, env, _) = socket_patch(&cwd, &store_fx, &args);
            let wired = std::fs::read_to_string(cwd.join("nuget.config")).unwrap().contains("socket-patch-");
            println!(
                "\n[{tag}] NuGet reads {}; scan exit {code:?} {} {:?}; that lock re-pinned: {}; Socket source wired: {wired}",
                read_lock.strip_prefix(&repo).unwrap().display(),
                env["status"],
                codes(&env),
                std::fs::read_to_string(&read_lock).unwrap_or_default() != before
            );
            if undo {
                for sub in [
                    vec!["list", "--json"],
                    vec!["vendor", "--check", "--json"],
                    vec!["rollback", "--yes", "--json"],
                    vec!["vendor", "--revert", "--yes", "--json"],
                ] {
                    let mut a = sub.clone();
                    a.extend(api);
                    let (code, env, _) = socket_patch(&cwd, &store_fx, &a);
                    let wired = std::fs::read_to_string(cwd.join("nuget.config")).unwrap().contains("socket-patch-");
                    println!("[{tag}]   {}: exit {code:?} {:?}; wired: {wired}", sub.join(" "), codes(&env));
                }
                continue;
            }
            if mode == "hosted" && wired {
                allow_http_source(&cwd.join("nuget.config"), uuid);
            }
            let store = sb.dir(&format!("store-after-{tag}"));
            let out = dn.restore(&sb, &app, &store, &[]);
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            let got = match std::fs::read(pkg_dir(&store).join(FILE_KEY)).ok() {
                Some(b) if b == patched => "PATCHED",
                Some(b) if b == pristine => "UPSTREAM",
                Some(_) => "OTHER",
                None => "none",
            };
            println!(
                "[{tag}] cold `dotnet restore`: exit {:?}, installed {got}; {}",
                out.status.code(),
                text.lines().find(|l| l.contains("error")).and_then(|l| l.split(" : ").nth(1)).unwrap_or("").trim()
            );
        }
    }
}

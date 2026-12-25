// Scratch rows for `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`:
// append this file to the suite, run it, take it out again.
//
//   SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
//   <test binary> scratch_project_file_of_another_type --ignored --nocapture
//
// One repository, a root `nuget.config`, and two projects that lock
// Newtonsoft.Json 13.0.3: `src/App/app.csproj` and a second project whose
// file has another name. NuGet restores `PackageReference`s (and writes a
// `packages.lock.json`) for any MSBuild project file, whatever its
// extension. Per row: both projects restore from nuget.org, the scan runs
// at the root, then which locks carry the patched hash, `vendor --check`
// and `vex`, and a `dotnet restore` (plain and `--locked-mode`, cold
// folder each) of each project in a fresh copy of what would be committed.
//
// PROJ_ROWS=vendored,hosted picks modes; PROJ_KINDS picks the second
// project's kind (proj, notargets, fsproj, csproj; fsonly: one F# project
// at the root; fsoff: the same with DisableImplicitLibraryPacksFolder; addsrc: a C# project with RestoreAdditionalProjectSources);
// PROJ_KEEP=<dir> keeps each output.

#[test]
#[ignore = "scratch"]
fn scratch_project_file_of_another_type() {
    let sb = Sandbox::new();
    let Some(dn) = Dotnet::probe("scratch", &sb) else {
        return;
    };
    let pick = |var: &str, all: &[&str]| -> Vec<String> {
        std::env::var(var).ok().map_or_else(
            || all.iter().map(|s| s.to_string()).collect(),
            |v| v.split(',').map(str::to_string).collect(),
        )
    };
    let modes = pick("PROJ_ROWS", &["vendored", "hosted"]);
    let kinds = pick("PROJ_KINDS", &["proj", "notargets", "fsproj"]);
    let keep = std::env::var_os("PROJ_KEEP").map(PathBuf::from);
    let codes = |text: &str| -> String {
        ["NU1403", "NU1100", "NU1101", "NU1102", "NU1301", "NU1004", "NU1302"]
            .into_iter()
            .filter(|c| text.contains(c))
            .collect::<Vec<_>>()
            .join(",")
    };
    for mode in &modes {
        for kind in &kinds {
            let tag = format!("{mode}-{kind}");
            // The second project: the suite's csproj under another name.
            let (file, text) = match kind.as_str() {
                "proj" => ("tools.proj", dn.csproj()),
                "notargets" => (
                    "build.proj",
                    dn.csproj()
                        .replace("Microsoft.NET.Sdk", "Microsoft.Build.NoTargets/3.7.56"),
                ),
                "fsproj" | "fsonly" => ("lib.fsproj", dn.csproj()),
                "csproj" => ("lib.csproj", dn.csproj()),
                // An F# project that takes FSharp.Core from the config's
                // sources, not from the SDK's own folder.
                "fsoff" => (
                    "lib.fsproj",
                    dn.csproj().replace(
                        "    <NuGetAudit>false</NuGetAudit>\n",
                        "    <NuGetAudit>false</NuGetAudit>\n    <DisableImplicitLibraryPacksFolder>true</DisableImplicitLibraryPacksFolder>\n",
                    ),
                ),
                // A project that adds a folder feed of its own, with a
                // package only that feed has.
                "addsrc" => (
                    "tools.csproj",
                    dn.csproj()
                        .replace(
                            "    <NuGetAudit>false</NuGetAudit>\n",
                            "    <NuGetAudit>false</NuGetAudit>\n    <RestoreAdditionalProjectSources>$(MSBuildThisFileDirectory)../../feed</RestoreAdditionalProjectSources>\n",
                        )
                        .replace(
                            "  </ItemGroup>\n",
                            "    <PackageReference Include=\"Inhouse.Lib\" Version=\"1.0.0\" />\n  </ItemGroup>\n",
                        ),
                ),
                other => panic!("unknown kind {other}"),
            };
            let root = sb.dir(&tag);
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(&root)
                .status()
                .unwrap();
            let store_fx = sb.dir(&format!("store-{tag}"));
            std::fs::write(root.join("nuget.config"), REGISTRY_CONFIG).unwrap();
            let projects: Vec<(&str, &str, String)> = if kind == "fsonly" || kind == "fsoff" {
                vec![(".", file, text)]
            } else {
                vec![("src/App", "app.csproj", dn.csproj()), ("src/Tools", file, text)]
            };
            if kind == "addsrc" {
                let feed = root.join("feed");
                std::fs::create_dir_all(&feed).unwrap();
                let mut buf = std::io::Cursor::new(Vec::new());
                {
                    let mut w = zip::ZipWriter::new(&mut buf);
                    let opts = zip::write::SimpleFileOptions::default();
                    w.start_file("Inhouse.Lib.nuspec", opts).unwrap();
                    w.write_all(b"<?xml version=\"1.0\"?>\n<package xmlns=\"http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd\">\n  <metadata>\n    <id>Inhouse.Lib</id>\n    <version>1.0.0</version>\n    <authors>a</authors>\n    <description>d</description>\n  </metadata>\n</package>\n").unwrap();
                    w.start_file("lib/netstandard2.0/_._", opts).unwrap();
                    w.finish().unwrap();
                }
                std::fs::write(feed.join("inhouse.lib.1.0.0.nupkg"), buf.into_inner()).unwrap();
            }
            for (dir, name, text) in &projects {
                let d = root.join(dir);
                std::fs::create_dir_all(&d).unwrap();
                std::fs::write(d.join(name), text).unwrap();
                dn.restore_ok(&sb, &d, &store_fx, &[], "member restore from nuget.org");
                assert!(d.join("packages.lock.json").is_file(), "{dir}: no lock");
            }
            let save = |name: &str, text: &str| {
                if let Some(dir) = &keep {
                    let d = dir.join(&tag);
                    std::fs::create_dir_all(&d).unwrap();
                    std::fs::write(d.join(name), text).unwrap();
                }
            };

            let pristine = std::fs::read(pkg_dir(&store_fx).join(FILE_KEY)).unwrap();
            let mut patched = pristine.clone();
            patched.extend_from_slice(MARKER);
            println!(
                "\n=== [{tag}] SDK {}: {}",
                dn.version,
                projects
                    .iter()
                    .map(|(dir, name, _)| format!("{dir}/{name}"))
                    .collect::<Vec<_>>()
                    .join(" and ")
            );
            // The control: the same fresh copy before any scan.
            for locked in [false, true] {
                let label = if locked { "--locked-mode" } else { "plain" };
                let checkout = sb.dir(&format!("{tag}-before-{locked}"));
                std::fs::copy(root.join("nuget.config"), checkout.join("nuget.config")).unwrap();
                if root.join("feed").is_dir() {
                    fs_tree::copy_tree(&root.join("feed"), &checkout.join("feed"));
                }
                for (dir, name, _) in &projects {
                    let (from, to) = (root.join(dir), checkout.join(dir));
                    std::fs::create_dir_all(&to).unwrap();
                    for f in [*name, "packages.lock.json"] {
                        std::fs::copy(from.join(f), to.join(f)).unwrap();
                    }
                    let store = sb.dir(&format!("store-{tag}-before-{locked}-{name}"));
                    let extra: &[&str] = if locked { &["--locked-mode"] } else { &[] };
                    let out = dn.restore(&sb, &to, &store, extra);
                    let text = format!(
                        "{}{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    save(&format!("before-{name}-{locked}.txt"), &text);
                    println!(
                        "  before the scan, fresh copy, {dir}/{name}: dotnet restore ({label}): exit {} {}",
                        out.status.code().unwrap_or(-1),
                        codes(&text)
                    );
                }
            }
            let upstream = std::fs::read(pkg_dir(&store_fx).join(NUPKG_NAME)).unwrap();
            let nupkg = patched_nupkg(&upstream, &patched);
            let uuid = if mode == "hosted" { HOSTED_UUID } else { VENDORED_UUID };
            let backend = Backend::start(uuid, &pristine, &patched, Some(&nupkg));
            let uri = backend.uri();
            let api = ["--api-url", &uri, "--org", ORG, "--api-token", "fake-token"];
            let mut scan = vec!["scan", "--mode", mode.as_str(), "--json", "--yes"];
            scan.extend(api);
            if mode == "hosted" {
                scan.extend(["--patch-server-url", &uri]);
            } else {
                scan.extend(["--vendor-source", "service"]);
            }
            let (code, env, stderr) = socket_patch(&root, &store_fx, &scan);
            save("scan.json", &format!("{env:#}\n{stderr}"));
            let warning_codes = |env: &Value| -> String {
                env["warnings"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|w| w["code"].as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            println!(
                "scan --mode {mode}: exit {code:?}, status {}, applied {}, warnings [{}]",
                env["status"],
                env["summary"]["applied"],
                warning_codes(&env)
            );
            let pin = content_hash(&nupkg);
            save("nuget.config.after", &std::fs::read_to_string(root.join("nuget.config")).unwrap());
            for (dir, _, _) in &projects {
                save(
                    &format!("{}.lock.after", dir.replace('/', "_")),
                    &std::fs::read_to_string(root.join(dir).join("packages.lock.json")).unwrap(),
                );
            }
            for (dir, _, _) in &projects {
                let lock = std::fs::read_to_string(root.join(dir).join("packages.lock.json")).unwrap();
                println!(
                    "  {dir}/packages.lock.json: {}",
                    if lock.contains(&pin) { "PATCHED hash" } else { "upstream hash" }
                );
            }
            if mode == "vendored" {
                let (code, env, _) = socket_patch(&root, &store_fx, &["vendor", "--check", "--json"]);
                save("check.json", &format!("{env:#}"));
                println!("vendor --check: exit {code:?}, status {}, warnings [{}]", env["status"], warning_codes(&env));
            }
            let vex_path = root.join("out.vex.json");
            let mut vex = vec!["vex", "--json", "--output", vex_path.to_str().unwrap(), "--product", PRODUCT];
            vex.extend(api);
            if mode == "hosted" {
                vex.extend(["--patch-server-url", &uri]);
            }
            let (code, env, _) = socket_patch(&root, &store_fx, &vex);
            save("vex.json", &format!("{env:#}"));
            let statuses: Vec<String> = std::fs::read(&vex_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .map(|doc| {
                    doc["statements"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|s| s["status"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            println!(
                "vex: exit {code:?}, status {}, statements {statuses:?}, warnings [{}], skipped [{}]",
                env["status"],
                warning_codes(&env),
                env["events"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|e| e["errorCode"].as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            );
            let _ = std::fs::remove_file(&vex_path);

            // What a commit of the scan's writes holds, in a fresh copy.
            for locked in [false, true] {
                let label = if locked { "--locked-mode" } else { "plain" };
                let checkout = sb.dir(&format!("{tag}-checkout-{locked}"));
                std::fs::copy(root.join("nuget.config"), checkout.join("nuget.config")).unwrap();
                if root.join(".socket").is_dir() {
                    fs_tree::copy_tree(&root.join(".socket"), &checkout.join(".socket"));
                    strip_manifest(&checkout);
                    let blobs = checkout.join(".socket/blobs");
                    if blobs.exists() {
                        std::fs::remove_dir_all(blobs).unwrap();
                    }
                }
                if mode == "hosted" && dn.major >= 9 {
                    allow_http_source(&checkout.join("nuget.config"), uuid);
                }
                if root.join("feed").is_dir() {
                    fs_tree::copy_tree(&root.join("feed"), &checkout.join("feed"));
                }
                for (dir, name, _) in &projects {
                    let (from, to) = (root.join(dir), checkout.join(dir));
                    std::fs::create_dir_all(&to).unwrap();
                    for f in [*name, "packages.lock.json"] {
                        std::fs::copy(from.join(f), to.join(f)).unwrap();
                    }
                    let store = sb.dir(&format!("store-{tag}-{locked}-{name}"));
                    let extra: &[&str] = if locked { &["--locked-mode"] } else { &[] };
                    let out = dn.restore(&sb, &to, &store, extra);
                    let text = format!(
                        "{}{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    save(&format!("restore-{name}-{locked}.txt"), &text);
                    let installed = std::fs::read(pkg_dir(&store).join(FILE_KEY)).ok();
                    let what = match installed {
                        Some(bytes) if bytes == patched => "PATCHED",
                        Some(bytes) if bytes == pristine => "upstream",
                        Some(_) => "other bytes",
                        None => "nothing installed",
                    };
                    let after = std::fs::read_to_string(to.join("packages.lock.json")).unwrap();
                    println!(
                        "  fresh copy, {dir}/{name}: dotnet restore ({label}): exit {} {} -> {what}; its lock: {}",
                        out.status.code().unwrap_or(-1),
                        codes(&text),
                        if after.contains(&pin) { "PATCHED hash" } else { "upstream hash" }
                    );
                    for line in text.lines().filter(|l| l.contains("error NU")).take(1) {
                        let msg = line.split("error ").nth(1).unwrap_or(line);
                        println!("      {}", &msg[..msg.len().min(230)]);
                    }
                    if !out.status.success() && !locked {
                        let out = dn.restore(&sb, &to, &store, &["--force-evaluate"]);
                        let text = format!(
                            "{}{}",
                            String::from_utf8_lossy(&out.stdout),
                            String::from_utf8_lossy(&out.stderr)
                        );
                        let relocked = std::fs::read_to_string(to.join("packages.lock.json")).unwrap();
                        let cold = sb.dir(&format!("store-{tag}-relock-{name}"));
                        let again = dn.restore(&sb, &to, &cold, &["--locked-mode"]);
                        let again_text = format!(
                            "{}{}",
                            String::from_utf8_lossy(&again.stdout),
                            String::from_utf8_lossy(&again.stderr)
                        );
                        let installed = std::fs::read(pkg_dir(&cold).join(FILE_KEY)).ok();
                        println!(
                            "      then --force-evaluate: exit {} {}; its lock: {}; a cold --locked-mode restore: exit {} {} -> {}",
                            out.status.code().unwrap_or(-1),
                            codes(&text),
                            if relocked.contains(&pin) { "PATCHED hash" } else { "upstream hash" },
                            again.status.code().unwrap_or(-1),
                            codes(&again_text),
                            match installed {
                                Some(bytes) if bytes == patched => "PATCHED",
                                Some(bytes) if bytes == pristine => "upstream",
                                Some(_) => "other bytes",
                                None => "nothing installed",
                            }
                        );
                    }
                }
            }
        }
    }
}

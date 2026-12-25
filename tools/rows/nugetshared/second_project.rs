// Scratch rows for `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`:
// append this file to the suite, run it, take it out again.
//
//   SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
//   <test binary> scratch_second_project_on_the_machine --ignored --nocapture
//
// One global packages folder (the machine's) and three projects that
// resolve Newtonsoft.Json 13.0.3: A is patched (hosted or vendored), B has
// a lock and is never scanned, C has no lock and is never scanned. A NuGet
// patch keeps the upstream id and version, so the folder has one slot for
// the release. Per row: B and C restore from nuget.org; A restores, is
// scanned, follows the scan's remedy and restores the PATCHED package into
// the folder; then what `dotnet restore` does in B and C; NuGet's remedy
// for NU1403 in a copy of B; B's way out (delete the directory, restore)
// and what that does to A; A's next scan.
//
// SHARED_ROWS=hosted,vendored picks rows; SHARED_KEEP=<dir> keeps output.

#[test]
#[ignore = "scratch"]
fn scratch_second_project_on_the_machine() {
    let sb = Sandbox::new();
    let Some(dn) = Dotnet::probe("scratch", &sb) else {
        return;
    };
    let only: Option<Vec<String>> = std::env::var("SHARED_ROWS")
        .ok()
        .map(|v| v.split(',').map(str::to_string).collect());
    let keep = std::env::var_os("SHARED_KEEP").map(PathBuf::from);
    for mode in ["hosted", "vendored"] {
        if only.as_ref().is_some_and(|o| !o.iter().any(|m| m == mode)) {
            continue;
        }
        let store = sb.dir(&format!("store-{mode}"));
        let project = |name: &str, with_lock: bool| -> PathBuf {
            let repo = sb.dir(&format!("{mode}-{name}"));
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(&repo)
                .status()
                .unwrap();
            let csproj = if with_lock {
                dn.csproj()
            } else {
                dn.csproj().replace(
                    "    <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>\n",
                    "",
                )
            };
            std::fs::write(repo.join("app.csproj"), csproj).unwrap();
            std::fs::write(repo.join("nuget.config"), REGISTRY_CONFIG).unwrap();
            repo
        };
        let save = |name: &str, text: &str| {
            if let Some(dir) = &keep {
                let d = dir.join(mode);
                std::fs::create_dir_all(&d).unwrap();
                std::fs::write(d.join(name), text).unwrap();
            }
        };
        let restore = |tag: &str, repo: &Path, extra: &[&str]| -> String {
            let out = dn.restore(&sb, repo, &store, extra);
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            save(&format!("{tag}-restore{}.txt", extra.join("")), &text);
            let nu: Vec<&str> = ["NU1403", "NU1100", "NU1101", "NU1102", "NU1301", "NU1004"]
                .into_iter()
                .filter(|c| text.contains(c))
                .collect();
            format!("exit {} {}", out.status.code().unwrap_or(-1), nu.join(","))
        };

        println!("\n=== [{mode}] SDK {}", dn.version);
        // The other two projects of the machine, as their developers left them.
        let b = project("b-locked", true);
        let c = project("c-lockless", false);
        println!("B (lock), before A is patched: dotnet restore: {}", restore("b0", &b, &[]));
        println!(
            "B (lock), before A is patched: dotnet restore --locked-mode: {}",
            restore("b0", &b, &["--locked-mode"])
        );
        println!("C (no lock), before A is patched: dotnet restore: {}", restore("c0", &c, &[]));
        let b_lock = std::fs::read_to_string(b.join("packages.lock.json")).unwrap();

        let pristine = std::fs::read(pkg_dir(&store).join(FILE_KEY)).unwrap();
        let mut patched = pristine.clone();
        patched.extend_from_slice(MARKER);
        let upstream = std::fs::read(pkg_dir(&store).join(NUPKG_NAME)).unwrap();
        let nupkg = patched_nupkg(&upstream, &patched);
        let installed = |store: &Path| -> &'static str {
            match std::fs::read(pkg_dir(store).join(FILE_KEY)).ok() {
                Some(b) if b == patched => "PATCHED",
                Some(b) if b == pristine => "upstream",
                Some(_) => "other bytes",
                None => "absent",
            }
        };
        let uuid = if mode == "hosted" {
            HOSTED_UUID
        } else {
            VENDORED_UUID
        };
        let backend = Backend::start(uuid, &pristine, &patched, Some(&nupkg));
        let uri = backend.uri();
        let api = [
            "--api-url",
            &uri,
            "--org",
            ORG,
            "--api-token",
            "fake-token",
            "--patch-server-url",
            &uri,
        ];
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
        let scan = |tag: &str, repo: &Path| {
            let mut args = vec!["scan", "--mode", mode, "--json", "--yes"];
            args.extend(api);
            if mode == "vendored" {
                args.extend(["--vendor-source", "service"]);
            }
            let (code, env, _) = socket_patch(repo, &store, &args);
            save(&format!("{tag}-scan.json"), &env.to_string());
            println!(
                "{tag}: scan --mode {mode}: exit {code:?} applied {} {:?}",
                env["summary"]["applied"],
                codes(&env)
            );
            for w in env["warnings"].as_array().into_iter().flatten() {
                let detail = w["detail"].as_str().unwrap_or_default();
                println!(
                    "    warning {}: {}",
                    w["code"],
                    detail.replace(&*sb.root().to_string_lossy(), "<machine>")
                );
            }
            for e in env["events"].as_array().into_iter().flatten() {
                if e["errorCode"].as_str().is_some_and(|c| c.contains("stale_global")) {
                    println!(
                        "    event {}: {}",
                        e["errorCode"],
                        e["error"]
                            .as_str()
                            .unwrap_or_default()
                            .replace(&*sb.root().to_string_lossy(), "<machine>")
                    );
                }
            }
        };

        // Project A: the patched one.
        let a = project("a-patched", true);
        println!("A: dotnet restore: {}", restore("a0", &a, &[]));
        scan("a1", &a);
        // The remedy the scan names, then the install.
        std::fs::remove_dir_all(pkg_dir(&store)).unwrap();
        if mode == "hosted" && dn.major >= 9 {
            allow_http_source(&a.join("nuget.config"), uuid);
        }
        println!(
            "A: the scan's remedy (delete {ID_LOWER}/{VERSION}), dotnet restore: {}; the folder holds: {}",
            restore("a1", &a, &[]),
            installed(&store)
        );
        println!(
            "A: dotnet restore --locked-mode: {}",
            restore("a1", &a, &["--locked-mode"])
        );

        // The machine's other projects, untouched since their own restore.
        println!(
            "B (lock, never scanned): git status: {:?}; lock unchanged: {}",
            String::from_utf8_lossy(
                &Command::new("git")
                    .args(["status", "--short"])
                    .current_dir(&b)
                    .output()
                    .unwrap()
                    .stdout
            )
            .lines()
            .collect::<Vec<_>>(),
            std::fs::read_to_string(b.join("packages.lock.json")).unwrap() == b_lock
        );
        println!("B: dotnet restore: {}; holds: {}", restore("b1", &b, &[]), installed(&store));
        println!(
            "B: dotnet restore --locked-mode: {}; holds: {}",
            restore("b1", &b, &["--locked-mode"]),
            installed(&store)
        );
        println!(
            "B: dotnet restore --force: {}; holds: {}",
            restore("b1", &b, &["--force"]),
            installed(&store)
        );
        // A new clone of B on the same machine (no obj/).
        let b2 = sb.dir(&format!("{mode}-b-clone"));
        for f in ["app.csproj", "nuget.config", "packages.lock.json"] {
            std::fs::copy(b.join(f), b2.join(f)).unwrap();
        }
        println!("B, a new clone: dotnet restore: {}", restore("b2", &b2, &[]));
        println!(
            "C (no lock, never scanned): dotnet restore: {}; holds: {}",
            restore("c1", &c, &[]),
            installed(&store)
        );
        println!(
            "C: dotnet restore --force: {}; holds: {}",
            restore("c1", &c, &["--force"]),
            installed(&store)
        );
        // What socket-patch says in B, asked there.
        let mut list = vec!["list", "--json"];
        list.extend(api);
        let (code, env, _) = socket_patch(&b, &store, &list);
        println!(
            "B: socket-patch list: exit {code:?} {:?} patches {}",
            codes(&env),
            env["patches"].as_array().map_or(0, Vec::len)
        );

        // NuGet's own remedy for NU1403, on a copy of B.
        let side = sb.dir(&format!("{mode}-b-force-evaluate"));
        for f in ["app.csproj", "nuget.config", "packages.lock.json"] {
            std::fs::copy(b.join(f), side.join(f)).unwrap();
        }
        let out = dn.restore(&sb, &side, &store, &["--force-evaluate"]);
        let lock = std::fs::read_to_string(side.join("packages.lock.json")).unwrap();
        println!(
            "B, a copy: dotnet restore --force-evaluate (NuGet's remedy): exit {}; its lock's contentHash is now {}",
            out.status.code().unwrap_or(-1),
            if lock.contains(&content_hash(&nupkg)) {
                "the PATCHED nupkg's (B names nuget.org alone)"
            } else if lock == b_lock {
                "nuget.org's"
            } else {
                "another"
            }
        );
        if lock.contains(&content_hash(&nupkg)) {
            let cold = sb.dir(&format!("store-cold-{mode}"));
            let out = dn.restore(&sb, &side, &cold, &["--locked-mode"]);
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            println!(
                "    another machine, that lock, dotnet restore --locked-mode: exit {} {}",
                out.status.code().unwrap_or(-1),
                if text.contains("NU1403") { "NU1403" } else { "" }
            );
        }

        // B's way out, and what it does to A.
        std::fs::remove_dir_all(pkg_dir(&store)).unwrap();
        println!(
            "B: after deleting {ID_LOWER}/{VERSION}: dotnet restore: {}; holds: {}",
            restore("b3", &b, &[]),
            installed(&store)
        );
        println!("A: dotnet restore: {}; holds: {}", restore("a2", &a, &[]), installed(&store));
        println!(
            "A: dotnet restore --locked-mode: {}; holds: {}",
            restore("a2", &a, &["--locked-mode"]),
            installed(&store)
        );
        scan("a2", &a);
        drop(backend);
    }
}

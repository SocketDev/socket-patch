// Scratch rows for `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`:
// append this file to the suite, run it, take it out again.
//
//   SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
//   cargo test -p socket-patch-cli --test e2e_nuget_dotnet_build -- \
//       --ignored scratch_undo_on_the_machine_that_restored --nocapture
//
// The undo direction of the stale global packages folder (#352 is the
// forward one). Per row: a real restore from nuget.org, a hosted or
// vendored scan, the remedy the scan prints (delete the upstream copy), a
// real restore that installs the PATCHED package into the same global
// packages folder, one undo command, and then what `dotnet restore` does on
// that machine: plain, `--locked-mode`, `--force`, `--force-evaluate`, and
// after the package directory is deleted by hand.
//
// UNDO_ROWS=a,b picks rows by label; UNDO_KEEP=<dir> keeps each row's
// command output there.

#[test]
#[ignore = "scratch"]
fn scratch_undo_on_the_machine_that_restored() {
    let sb = Sandbox::new();
    let Some(dn) = Dotnet::probe("scratch", &sb) else {
        return;
    };
    let only: Option<Vec<String>> = std::env::var("UNDO_ROWS")
        .ok()
        .map(|v| v.split(',').map(str::to_string).collect());
    let keep = std::env::var_os("UNDO_KEEP").map(PathBuf::from);
    // (mode, a lock file, the undo)
    let rows: [(&str, bool, &[&str]); 9] = [
        ("hosted", true, &["rollback", "--yes"]),
        ("hosted", true, &["remove", PURL, "--yes"]),
        ("hosted", false, &["rollback", "--yes"]),
        ("vendored", true, &["rollback", "--yes"]),
        ("vendored", true, &["remove", PURL, "--yes"]),
        ("vendored", true, &["vendor", "--revert", "--yes"]),
        ("vendored", false, &["rollback", "--yes"]),
        ("hosted", true, &["rollback", "--yes", "--dry-run"]),
        ("vendored", true, &["rollback", "--yes", "--dry-run"]),
    ];
    for (mode, with_lock, undo) in rows {
        let label = format!(
            "{mode}-{}-{}",
            if with_lock { "lock" } else { "lockless" },
            undo.iter()
                .filter(|a| **a != "--yes" && **a != PURL)
                .map(|a| a.trim_start_matches('-'))
                .collect::<Vec<_>>()
                .join("-")
        );
        if only.as_ref().is_some_and(|o| !o.contains(&label)) {
            continue;
        }
        let repo = sb.dir(&label);
        let store = sb.dir(&format!("store-{label}"));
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
        std::fs::write(repo.join("app.csproj"), &csproj).unwrap();
        std::fs::write(repo.join("nuget.config"), REGISTRY_CONFIG).unwrap();
        dn.restore_ok(&sb, &repo, &store, &[], "row restore from nuget.org");
        let lock_path = repo.join("packages.lock.json");
        assert_eq!(lock_path.exists(), with_lock, "{label}: lock presence");
        let files = |repo: &Path| -> (String, String) {
            (
                std::fs::read_to_string(repo.join("nuget.config")).unwrap_or_default(),
                std::fs::read_to_string(repo.join("packages.lock.json")).unwrap_or_default(),
            )
        };
        let before = files(&repo);

        let pristine = std::fs::read(pkg_dir(&store).join(FILE_KEY)).unwrap();
        let mut patched = pristine.clone();
        patched.extend_from_slice(MARKER);
        let upstream = std::fs::read(pkg_dir(&store).join(NUPKG_NAME)).unwrap();
        let nupkg = patched_nupkg(&upstream, &patched);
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
        let installed = |store: &Path| -> &'static str {
            match std::fs::read(pkg_dir(store).join(FILE_KEY)).ok() {
                Some(b) if b == patched => "PATCHED",
                Some(b) if b == pristine => "upstream",
                Some(_) => "other bytes",
                None => "absent",
            }
        };
        let save = |name: &str, text: &str| {
            if let Some(dir) = &keep {
                let d = dir.join(&label);
                std::fs::create_dir_all(&d).unwrap();
                std::fs::write(d.join(name), text).unwrap();
            }
        };
        // A raw run: (exit, stdout, stderr), the human output.
        let raw = |args: &[&str]| -> (Option<i32>, String, String) {
            let mut cmd = hermetic::command(&binary());
            hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv]);
            let out = cmd
                .args(args)
                .current_dir(&repo)
                .env("NUGET_PACKAGES", &store)
                .output()
                .expect("spawn socket-patch");
            (
                out.status.code(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        };
        let restore = |extra: &[&str]| -> String {
            let out = dn.restore(&sb, &repo, &store, extra);
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            save(&format!("restore{}.txt", extra.join("")), &text);
            let nu: Vec<&str> = ["NU1403", "NU1100", "NU1101", "NU1102", "NU1301", "NU1004"]
                .into_iter()
                .filter(|c| text.contains(c))
                .collect();
            format!(
                "exit {} {}",
                out.status.code().unwrap_or(-1),
                if nu.is_empty() {
                    String::new()
                } else {
                    nu.join(",")
                }
            )
        };

        println!("\n=== [{label}] SDK {}", dn.version);
        // The scan.
        let mut args = vec!["scan", "--mode", mode, "--json", "--yes"];
        args.extend(api);
        if mode == "vendored" {
            args.extend(["--vendor-source", "service"]);
        }
        let (code, env, _) = socket_patch(&repo, &store, &args);
        println!(
            "scan --mode {mode}: exit {code:?} applied {} {:?}",
            env["summary"]["applied"],
            codes(&env)
        );
        // The remedy the stale-package warning names, then the install.
        std::fs::remove_dir_all(pkg_dir(&store)).unwrap();
        if mode == "hosted" && dn.major >= 9 {
            allow_http_source(&repo.join("nuget.config"), uuid);
        }
        println!(
            "dotnet restore after the scan: {}; the global packages folder holds: {}",
            restore(&[]),
            installed(&store)
        );
        let scanned = files(&repo);

        // The undo: its human output, then (on a second project state that
        // is the same) nothing else. JSON codes come from a dry run first.
        let mut dry = undo.to_vec();
        if !dry.contains(&"--dry-run") {
            dry.push("--dry-run");
        }
        dry.push("--json");
        dry.extend(api);
        let (code, env, _) = socket_patch(&repo, &store, &dry);
        println!(
            "{} --json: exit {code:?} {:?}",
            dry[..dry.len() - 9].join(" "),
            codes(&env)
        );
        for w in env["warnings"].as_array().into_iter().flatten() {
            println!("    warning {}: {}", w["code"], w["detail"]);
        }
        save("undo-dry.json", &env.to_string());
        let mut wet = undo.to_vec();
        wet.extend(api);
        let (code, out, err) = raw(&wet);
        save("undo.out", &out);
        save("undo.err", &err);
        println!("{}: exit {code:?}", undo.join(" "));
        for line in out.lines().chain(err.lines()) {
            if !line.trim().is_empty() {
                println!("    | {line}");
            }
        }
        let after = files(&repo);
        println!(
            "after the undo: nuget.config {}, packages.lock.json {}",
            if after.0 == before.0 {
                "as before the scan"
            } else if after.0 == scanned.0 {
                "still the scan's"
            } else {
                "other"
            },
            if !with_lock {
                "(none)"
            } else if after.1 == before.1 {
                "as before the scan"
            } else if after.1 == scanned.1 {
                "still the scan's"
            } else {
                "other"
            },
        );
        if undo.contains(&"--dry-run") {
            continue;
        }
        // What the machine that restored the patch does next.
        println!(
            "dotnet restore: {}; holds: {}",
            restore(&[]),
            installed(&store)
        );
        if with_lock {
            println!(
                "dotnet restore --locked-mode: {}; holds: {}",
                restore(&["--locked-mode"]),
                installed(&store)
            );
        }
        println!(
            "dotnet restore --force: {}; holds: {}",
            restore(&["--force"]),
            installed(&store)
        );
        // What the tool says of the project now.
        let mut list = vec!["list", "--json"];
        list.extend(api);
        let (code, env, _) = socket_patch(&repo, &store, &list);
        println!(
            "list: exit {code:?} {:?} patches {}",
            codes(&env),
            env["patches"].as_array().map_or(0, Vec::len)
        );
        if with_lock {
            // NuGet's own remedy for NU1403, on a copy of the project so
            // the row can go on.
            let side = sb.dir(&format!("{label}-force-evaluate"));
            for f in ["app.csproj", "nuget.config", "packages.lock.json"] {
                std::fs::copy(repo.join(f), side.join(f)).unwrap();
            }
            let out = dn.restore(&sb, &side, &store, &["--force-evaluate"]);
            let lock = std::fs::read_to_string(side.join("packages.lock.json")).unwrap();
            println!(
                "dotnet restore --force-evaluate (NuGet's remedy, on a copy): exit {}; the lock's contentHash is now {}",
                out.status.code().unwrap_or(-1),
                if lock.contains(&content_hash(&nupkg)) {
                    "the PATCHED nupkg's (no source in nuget.config serves it)"
                } else if lock == before.1 {
                    "nuget.org's"
                } else {
                    "another"
                }
            );
            if lock.contains(&content_hash(&nupkg)) {
                let cold = sb.dir(&format!("store-cold-{label}"));
                let out = dn.restore(&sb, &side, &cold, &["--locked-mode"]);
                let text = String::from_utf8_lossy(&out.stdout).into_owned();
                println!(
                    "    a fresh machine, that lock, dotnet restore --locked-mode: exit {} {}",
                    out.status.code().unwrap_or(-1),
                    if text.contains("NU1403") { "NU1403" } else { "" }
                );
            }
        }
        // The step that does put the upstream package back.
        std::fs::remove_dir_all(pkg_dir(&store)).unwrap();
        println!(
            "after deleting {}/{}: dotnet restore: {}; holds: {}",
            ID_LOWER,
            VERSION,
            restore(&[]),
            installed(&store)
        );
        drop(backend);
    }
}

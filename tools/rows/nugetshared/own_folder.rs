
// The way out that leaves the machine's folder alone: project A keeps its
// packages in a folder of its own (`globalPackagesFolder` in its
// nuget.config). The machine's folder is the default one here
// (`<home>/.nuget/packages`, no `NUGET_PACKAGES`), as on a developer's
// machine. B has a lock and is never scanned.
//
//   <test binary> scratch_patched_project_with_its_own_folder --ignored --nocapture
#[test]
#[ignore = "scratch"]
fn scratch_patched_project_with_its_own_folder() {
    let sb = Sandbox::new();
    let Some(dn) = Dotnet::probe("scratch", &sb) else {
        return;
    };
    let home = sb.root().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let machine = home.join(".nuget").join("packages");
    // `Dotnet::restore` without NUGET_PACKAGES: the folder is the config's
    // or the default.
    let restore = |repo: &Path, extra: &[&str]| -> String {
        let mut cmd = Command::new(&dn.bin);
        for (key, _) in std::env::vars_os() {
            let k = key.to_string_lossy().to_ascii_uppercase();
            if k.starts_with("NUGET_") || (k.starts_with("DOTNET_") && k != "DOTNET_ROOT") {
                cmd.env_remove(&key);
            }
        }
        cmd.current_dir(repo)
            .args(["restore", "-p:NuGetAudit=false"])
            .args(extra)
            .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
            .env("DOTNET_NOLOGO", "1")
            .env("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1")
            .env("DOTNET_GENERATE_ASPNET_CERTIFICATE", "false")
            .env("DOTNET_MULTILEVEL_LOOKUP", "0")
            .env("DOTNET_CLI_HOME", &home)
            .env("HOME", &home)
            .env("NUGET_HTTP_CACHE_PATH", sb.root().join("http-cache"))
            .env("NUGET_PLUGINS_CACHE_PATH", sb.root().join("plugins-cache"));
        if dn.bin.is_absolute() {
            cmd.env("DOTNET_ROOT", dn.bin.parent().unwrap());
        }
        let out = dotnet_output(&mut cmd).expect("spawn dotnet restore");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let nu: Vec<&str> = ["NU1403", "NU1100", "NU1101", "NU1102", "NU1301", "NU1004"]
            .into_iter()
            .filter(|c| text.contains(c))
            .collect();
        format!("exit {} {}", out.status.code().unwrap_or(-1), nu.join(","))
    };
    let cli = |repo: &Path, args: &[&str]| -> (Option<i32>, Value, String) {
        let mut cmd = hermetic::command(&binary());
        hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv]);
        let out = cmd
            .args(args)
            .current_dir(repo)
            .env_remove("NUGET_PACKAGES")
            .env("HOME", &home)
            .env("DOTNET_CLI_HOME", &home)
            .output()
            .expect("spawn socket-patch");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let env = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "{args:?}: stdout is not one JSON object ({e})\n--- stdout\n{}\n--- stderr\n{stderr}",
                String::from_utf8_lossy(&out.stdout)
            )
        });
        (out.status.code(), env, stderr)
    };
    const OWN_CONFIG: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  \
        <config>\n    <add key=\"globalPackagesFolder\" value=\".nuget/packages\" />\n  </config>\n  \
        <packageSources>\n    <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n  \
        </packageSources>\n</configuration>\n";
    for mode in ["hosted", "vendored"] {
        println!("\n=== [{mode}, A keeps its own packages folder] SDK {}", dn.version);
        let project = |name: &str, config: &str| -> PathBuf {
            let repo = sb.dir(&format!("{mode}-{name}"));
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(&repo)
                .status()
                .unwrap();
            std::fs::write(repo.join("app.csproj"), dn.csproj()).unwrap();
            std::fs::write(repo.join("nuget.config"), config).unwrap();
            repo
        };
        if pkg_dir(&machine).exists() {
            std::fs::remove_dir_all(pkg_dir(&machine)).unwrap();
        }
        let b = project("b-locked", REGISTRY_CONFIG);
        println!("B (lock): dotnet restore: {}", restore(&b, &[]));
        let a = project("a-own-folder", OWN_CONFIG);
        let own = a.join(".nuget").join("packages");
        println!("A: dotnet restore: {}", restore(&a, &[]));
        let pristine = std::fs::read(pkg_dir(&machine).join(FILE_KEY)).unwrap();
        let mut patched = pristine.clone();
        patched.extend_from_slice(MARKER);
        let upstream = std::fs::read(pkg_dir(&machine).join(NUPKG_NAME)).unwrap();
        let nupkg = patched_nupkg(&upstream, &patched);
        let holds = |store: &Path| -> &'static str {
            match std::fs::read(pkg_dir(store).join(FILE_KEY)).ok() {
                Some(b) if b == patched => "PATCHED",
                Some(b) if b == pristine => "upstream",
                Some(_) => "other bytes",
                None => "absent",
            }
        };
        println!(
            "before the scan: A's folder holds {}, the machine's {}",
            holds(&own),
            holds(&machine)
        );
        let uuid = if mode == "hosted" {
            HOSTED_UUID
        } else {
            VENDORED_UUID
        };
        let backend = Backend::start(uuid, &pristine, &patched, Some(&nupkg));
        let uri = backend.uri();
        let mut args = vec!["scan", "--mode", mode, "--json", "--yes"];
        args.extend(["--api-url", &uri, "--org", ORG, "--api-token", "fake-token"]);
        args.extend(["--patch-server-url", &uri]);
        if mode == "vendored" {
            args.extend(["--vendor-source", "service"]);
        }
        let (code, env, _) = cli(&a, &args);
        let root = sb.root().to_string_lossy().into_owned();
        println!(
            "A: scan --mode {mode}: exit {code:?} applied {} scanned {}",
            env["summary"]["applied"], env["scannedPackages"]
        );
        for w in env["warnings"].as_array().into_iter().flatten() {
            let detail = w["detail"].as_str().unwrap_or_default().replace(&root, "<machine>");
            println!("    warning {}: {:.230}", w["code"], detail);
        }
        for e in env["events"].as_array().into_iter().flatten() {
            if let Some(c) = e["errorCode"].as_str() {
                println!("    event {}:{c}: {:.230}", e["action"], e.to_string().replace(&root, "<machine>"));
            }
        }
        // The remedy for the folder A restores from.
        if pkg_dir(&own).exists() {
            std::fs::remove_dir_all(pkg_dir(&own)).unwrap();
        }
        if mode == "hosted" && dn.major >= 9 {
            allow_http_source(&a.join("nuget.config"), uuid);
        }
        println!(
            "A: its own {ID_LOWER}/{VERSION} deleted, dotnet restore: {}; A's folder holds {}, the machine's {}",
            restore(&a, &[]),
            holds(&own),
            holds(&machine)
        );
        println!("A: dotnet restore --locked-mode: {}", restore(&a, &["--locked-mode"]));
        println!(
            "B: dotnet restore: {}; --locked-mode: {}; --force: {}",
            restore(&b, &[]),
            restore(&b, &["--locked-mode"]),
            restore(&b, &["--force"])
        );
        // What the tool says of A now.
        let mut again = args.clone();
        again.push("--dry-run");
        let (code, env, _) = cli(&a, &again);
        let codes: Vec<String> = env["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|w| w["code"].as_str().unwrap_or("?").to_string())
            .chain(
                env["events"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|e| format!("{}:{}", e["action"].as_str().unwrap_or("?"), e["errorCode"].as_str().unwrap_or("-"))),
            )
            .collect();
        println!("A: a second scan (--dry-run): exit {code:?} {codes:?}");
        let out = {
            let mut cmd = hermetic::command(&binary());
            hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Venv]);
            cmd.args(["vex", "--product", PRODUCT, "--api-url", &uri, "--org", ORG, "--api-token", "fake-token", "--patch-server-url", &uri])
                .current_dir(&a)
                .env_remove("NUGET_PACKAGES")
                .env("HOME", &home)
                .env("DOTNET_CLI_HOME", &home)
                .output()
                .unwrap()
        };
        let doc = String::from_utf8_lossy(&out.stdout);
        println!(
            "A: vex: exit {:?}; not_affected statements: {}; stderr: {:.300}",
            out.status.code(),
            doc.matches("not_affected").count(),
            String::from_utf8_lossy(&out.stderr).replace(&root, "<machine>").replace('\n', " | ")
        );
        drop(backend);
    }
}

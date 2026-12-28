// Scratch rows for `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`
// (never commit them): does NuGet's own audit still name a package after a
// scan pins it?
//
//   sed -i 's/13\.0\.3/12.0.3/g' crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs
//   cat nuget_audit.rs >> crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs
//   cargo test -p socket-patch-cli --test e2e_nuget_dotnet_build --no-run
//   SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
//     <test binary> scratch_audit_after_a_pin --ignored --nocapture     (from crates/socket-patch-cli)
//   git checkout -- crates
//
// The `sed` puts the suite on Newtonsoft.Json 12.0.3, which has a live
// advisory (GHSA-5crp-9r3c-p9vr); 13.0.3 has none. Per mode: a project that
// restores from nuget.org with NuGetAudit on; `dotnet restore --force`
// (its NU190x warnings), the same with `-warnaserror`, and `dotnet list
// package --vulnerable` before the scan (the control); the scan; the
// upstream copy deleted from the global packages folder (the remedy the
// scan prints) and a locked restore that installs the patched package; the
// three audit commands again. AUDIT_ROWS=vendored,hosted picks modes.

#[test]
#[ignore = "scratch"]
fn scratch_audit_after_a_pin() {
    let sb = Sandbox::new();
    let Some(dn) = Dotnet::probe("scratch", &sb) else {
        return;
    };
    let modes: Vec<String> = std::env::var("AUDIT_ROWS").ok().map_or_else(
        || vec!["vendored".to_string(), "hosted".to_string()],
        |v| v.split(',').map(str::to_string).collect(),
    );
    // Any dotnet command in the suite's environment, NuGet's audit left on.
    let dotnet = |cwd: &Path, store: &Path, args: &[&str]| -> (Option<i32>, String) {
        let mut cmd = Command::new(&dn.bin);
        for (key, _) in std::env::vars_os() {
            let k = key.to_string_lossy().to_ascii_uppercase();
            if k.starts_with("NUGET_") || (k.starts_with("DOTNET_") && k != "DOTNET_ROOT") {
                cmd.env_remove(&key);
            }
        }
        let home = sb.root().join("home");
        std::fs::create_dir_all(&home).unwrap();
        cmd.current_dir(cwd)
            .args(args)
            .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
            .env("DOTNET_NOLOGO", "1")
            .env("DOTNET_SKIP_FIRST_TIME_EXPERIENCE", "1")
            .env("DOTNET_GENERATE_ASPNET_CERTIFICATE", "false")
            .env("DOTNET_MULTILEVEL_LOOKUP", "0")
            .env("DOTNET_CLI_HOME", &home)
            .env("HOME", &home)
            .env("APPDATA", home.join("appdata"))
            .env("NUGET_PACKAGES", store)
            .env("NUGET_HTTP_CACHE_PATH", sb.root().join("http-cache"))
            .env("NUGET_PLUGINS_CACHE_PATH", sb.root().join("plugins-cache"));
        if dn.bin.is_absolute() {
            cmd.env("DOTNET_ROOT", dn.bin.parent().unwrap());
        }
        let out = dotnet_output(&mut cmd).expect("spawn dotnet");
        (
            out.status.code(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let first = |text: &str, needle: &str| -> String {
        text.lines()
            .find(|l| l.contains(needle))
            .map(|l| l.trim().chars().take(230).collect())
            .unwrap_or_default()
    };
    let audit = |label: &str, cwd: &Path, store: &Path| {
        let (code, text) = dotnet(cwd, store, &["restore", "--force"]);
        println!(
            "  [{label}] dotnet restore --force: exit {code:?}; NU190x lines: {}; {}",
            text.lines().filter(|l| l.contains("NU190")).count(),
            first(&text, "NU190")
        );
        let (code, text) = dotnet(cwd, store, &["restore", "--force", "-warnaserror"]);
        println!(
            "  [{label}] dotnet restore --force -warnaserror: exit {code:?}; {}",
            first(&text, "error")
        );
        let (code, text) = dotnet(
            cwd,
            store,
            &["list", "package", "--vulnerable", "--include-transitive"],
        );
        println!(
            "  [{label}] dotnet list package --vulnerable: exit {code:?}; names {ID}: {}; {}",
            text.lines().any(|l| l.contains(ID) && l.contains("GHSA")),
            text.lines()
                .filter(|l| l.contains("GHSA") || l.contains("no vulnerable") || l.contains("error") || l.contains("warn"))
                .map(|l| l.trim().chars().take(200).collect::<String>())
                .collect::<Vec<_>>()
                .join(" | ")
        );
    };
    for mode in &modes {
        let root = sb.dir(mode);
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&root)
            .status()
            .unwrap();
        let store = sb.dir(&format!("store-{mode}"));
        std::fs::write(
            root.join("app.csproj"),
            dn.csproj().replace(
                "<NuGetAudit>false</NuGetAudit>",
                "<NuGetAudit>true</NuGetAudit>\n    <NuGetAuditMode>all</NuGetAuditMode>",
            ),
        )
        .unwrap();
        std::fs::write(root.join("nuget.config"), REGISTRY_CONFIG).unwrap();
        let (code, text) = dotnet(&root, &store, &["restore"]);
        println!(
            "\n=== [{mode}] SDK {}, {ID} {VERSION}: the first restore from nuget.org: exit {code:?}",
            dn.version
        );
        assert!(root.join("packages.lock.json").is_file(), "no lock: {text}");
        audit("before", &root, &store);

        let pristine = std::fs::read(pkg_dir(&store).join(FILE_KEY)).unwrap();
        let mut patched = pristine.clone();
        patched.extend_from_slice(MARKER);
        let upstream = std::fs::read(pkg_dir(&store).join(NUPKG_NAME)).unwrap();
        let nupkg = patched_nupkg(&upstream, &patched);
        let uuid = if mode == "hosted" { HOSTED_UUID } else { VENDORED_UUID };
        let backend = Backend::start(uuid, &pristine, &patched, Some(&nupkg));
        let uri = backend.uri();
        let mut args = vec!["scan", "--mode", mode.as_str()];
        if mode == "vendored" {
            args.extend(["--vendor-source", "service"]);
        }
        args.extend(["--json", "--yes", "--api-url", &uri, "--org", ORG, "--api-token", "fake-token"]);
        if mode == "hosted" {
            args.extend(["--patch-server-url", &uri]);
        }
        let (code, env, _stderr) = socket_patch(&root, &store, &args);
        println!(
            "  scan --mode {mode}: exit {code:?}; applied {}; warnings {:?}",
            env["summary"]["applied"],
            env["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|w| w["code"].as_str().unwrap_or_default().to_string())
                .collect::<Vec<_>>()
        );
        if mode == "hosted" && dn.major >= 9 {
            allow_http_source(&root.join("nuget.config"), uuid);
        }
        // The remedy the scan prints: delete the upstream copy NuGet would reuse.
        std::fs::remove_dir_all(pkg_dir(&store)).unwrap();
        let out = dn.restore(&sb, &root, &store, &["--locked-mode"]);
        println!(
            "  dotnet restore --locked-mode after the scan: exit {:?}; the installed {FILE_KEY} is {}",
            out.status.code(),
            if std::fs::read(pkg_dir(&store).join(FILE_KEY)).ok().as_deref() == Some(&patched[..]) {
                "PATCHED"
            } else {
                "not the patched file"
            }
        );
        let config = std::fs::read_to_string(root.join("nuget.config")).unwrap();
        println!(
            "  nuget.config: {}",
            config
                .lines()
                .filter(|l| l.contains("<add ") || l.contains("<packageSource ") || l.contains("<package "))
                .map(|l| l.trim().replace(&uri, "<patch server>"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        audit("after", &root, &store);
        drop(backend);
    }
}

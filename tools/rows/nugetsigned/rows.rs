// Scratch rows for `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`:
// append this file to the suite, run it, take it out again.
//
//   SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
//   cargo test -p socket-patch-cli --test e2e_nuget_dotnet_build -- \
//       --ignored scratch_signed_rows --nocapture
//
// A project whose `nuget.config` requires signed packages
// (`signatureValidationMode=require`) and trusts nuget.org's repository
// certificates. Each row: a real restore, one scan, a cold `dotnet restore`
// of the scanned project, the undo, a cold restore again.

const REQUIRE_SIGNED: &str = "  <config>\n    <add key=\"signatureValidationMode\" value=\"require\" />\n  </config>\n  \
    <trustedSigners>\n    <repository name=\"nuget.org\" serviceIndex=\"https://api.nuget.org/v3/index.json\">\n      \
    <certificate fingerprint=\"0e5f38f57dc1bcc806d8494f4f90fbcedd988b46760709cbeec6f4219aa6157d\" hashAlgorithm=\"SHA256\" allowUntrustedRoot=\"false\" />\n      \
    <certificate fingerprint=\"5a2901d6ada3d18260b9c6dfe2133c95d74b9eef6ae0e5dc334c8454d1477df4\" hashAlgorithm=\"SHA256\" allowUntrustedRoot=\"false\" />\n      \
    <certificate fingerprint=\"1f4b311d9acc115c8dc8018b5a49e00fce6da8e2855f9f014ca6f34570bc482d\" hashAlgorithm=\"SHA256\" allowUntrustedRoot=\"false\" />\n    \
    </repository>\n  </trustedSigners>\n";

#[test]
#[ignore = "scratch"]
fn scratch_signed_rows() {
    let sb = Sandbox::new();
    let Some(dn) = Dotnet::probe("scratch", &sb) else {
        return;
    };
    // (label, mode, --vendor-source, the policy is in the project's config)
    let rows: [(&str, &str, &str, bool); 5] = [
        ("accept-vendored", "vendored", "service", false),
        ("require-vendored", "vendored", "service", true),
        ("accept-hosted", "hosted", "", false),
        ("require-hosted", "hosted", "", true),
        ("require-agent", "agent", "", true),
    ];
    let restore_line = |out: &Output| -> String {
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.lines()
            .find(|l| l.contains("error"))
            .and_then(|l| l.split(" : ").nth(1))
            .unwrap_or("")
            .trim()
            .chars()
            .take(230)
            .collect()
    };
    for (tag, mode, source, require) in rows {
        let repo = sb.dir(tag);
        let store_fx = sb.dir(&format!("store-{tag}"));
        Command::new("git").args(["init", "-q"]).current_dir(&repo).status().unwrap();
        let config = if require {
            REGISTRY_CONFIG.replace("</configuration>", &format!("{REQUIRE_SIGNED}</configuration>"))
        } else {
            REGISTRY_CONFIG.to_string()
        };
        std::fs::write(repo.join("nuget.config"), &config).unwrap();
        std::fs::write(repo.join("app.csproj"), dn.csproj()).unwrap();
        dn.restore_ok(&sb, &repo, &store_fx, &[], "row restore (upstream, under the policy)");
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
        if !source.is_empty() {
            args.extend(["--vendor-source", source]);
        }
        let (code, env, _) = socket_patch(&repo, &store_fx, &args);
        let wired = std::fs::read_to_string(repo.join("nuget.config")).unwrap().contains("socket-patch-");
        println!(
            "\n[{tag}] scan exit {code:?} {} {:?}; Socket source wired: {wired}",
            env["status"],
            codes(&env)
        );
        if mode == "hosted" && wired {
            allow_http_source(&repo.join("nuget.config"), uuid);
        }
        // Agent mode patches the folder in place: restore into it again.
        let store = if mode == "agent" { store_fx.clone() } else { sb.dir(&format!("store-after-{tag}")) };
        let out = dn.restore(&sb, &repo, &store, &["--force"]);
        let got = |store: &Path| match std::fs::read(pkg_dir(store).join(FILE_KEY)).ok() {
            Some(b) if b == patched => "PATCHED",
            Some(b) if b == pristine => "UPSTREAM",
            Some(_) => "OTHER",
            None => "none",
        };
        println!(
            "[{tag}] cold `dotnet restore`: exit {:?}, installed {}; {}",
            out.status.code(),
            got(&store),
            restore_line(&out)
        );
        let locked = dn.restore(&sb, &repo, &sb.dir(&format!("store-locked-{tag}")), &["--locked-mode"]);
        println!("[{tag}] cold `dotnet restore --locked-mode`: exit {:?}; {}", locked.status.code(), restore_line(&locked));
        for sub in [vec!["vendor", "--check", "--json"], vec!["list", "--json"], vec!["rollback", "--yes", "--json"]] {
            let mut a = sub.clone();
            a.extend(api);
            let (code, env, _) = socket_patch(&repo, &store_fx, &a);
            println!("[{tag}]   {}: exit {code:?} {} {:?}", sub.join(" "), env["status"], codes(&env));
        }
        let store = sb.dir(&format!("store-undone-{tag}"));
        let out = dn.restore(&sb, &repo, &store, &[]);
        println!(
            "[{tag}] cold `dotnet restore` after the undo: exit {:?}, installed {}; {}",
            out.status.code(),
            got(&store),
            restore_line(&out)
        );
    }
}

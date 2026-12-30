// Scratch rows for `crates/socket-patch-cli/tests/e2e_nuget_dotnet_build.rs`:
// append this file to the suite, run it, take it out again.
//
//   SOCKET_PATCH_DOTNET=<sdk>/dotnet SOCKET_PATCH_DOTNET_E2E_REQUIRED=1 \
//   <test binary> scratch_nuget_ --ignored --nocapture --test-threads 1
//
// 1. `scratch_nuget_agent_on_a_fresh_machine`: machine A restores, takes an
//    agent-mode patch and commits `.socket/`; machine B is a checkout of the
//    committable files with a cold global packages folder. What `apply`
//    says before and after B's own `dotnet restore`, whether the folder
//    holds the patched file, and what later restores, a scan, a newer patch
//    and `vex` do there.
// 2. `scratch_nuget_pack_after_a_pin`: `dotnet pack` of the project after a
//    hosted and after a vendored scan: its exit, and the dependency the
//    packed nuspec declares.

fn scratch_dotnet(dn: &Dotnet, sb: &Sandbox, cwd: &Path, store: &Path, args: &[&str]) -> Output {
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
    dotnet_output(&mut cmd).expect("spawn dotnet")
}

fn scratch_codes(env: &Value) -> String {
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
    let all: Vec<String> = events.chain(warnings).chain(error).collect();
    let counts: Vec<String> = env["summary"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| v.as_u64().is_some_and(|n| n > 0))
        .map(|(k, v)| format!("{k} {v}"))
        .collect();
    format!("status {} [{}] {:?}", env["status"], counts.join(", "), all)
}

fn scratch_nu(out: &Output) -> String {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let nu: std::collections::BTreeSet<&str> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| (w.starts_with("NU") || w.starts_with("MSB") || w.starts_with("CS")) && w.len() >= 6 && w[2..].chars().rev().take(4).all(|c| c.is_ascii_digit()))
        .collect();
    format!("exit {:?} {:?}", out.status.code(), nu)
}

fn scratch_copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let (src, dst) = (entry.path(), to.join(entry.file_name()));
        if src.is_dir() {
            scratch_copy_dir(&src, &dst);
        } else {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}

#[test]
#[ignore = "scratch"]
fn scratch_nuget_agent_on_a_fresh_machine() {
    let sb = Sandbox::new();
    let Some(dn) = Dotnet::probe("scratch", &sb) else {
        return;
    };
    let a = sb.dir("machine-a");
    let store_a = sb.dir("store-a");
    restore_fixture(&dn, &sb, &a, &store_a);
    let pristine = std::fs::read(pkg_dir(&store_a).join(FILE_KEY)).unwrap();
    let mut patched = pristine.clone();
    patched.extend_from_slice(MARKER);
    let upstream = std::fs::read(pkg_dir(&store_a).join(NUPKG_NAME)).unwrap();
    let nupkg = patched_nupkg(&upstream, &patched);
    let backend = Backend::start(HOSTED_UUID, &pristine, &patched, Some(&nupkg));
    let uri = backend.uri();
    let api = ["--api-url", &uri, "--org", ORG, "--api-token", "fake-token"];
    let state = |store: &Path| -> &'static str {
        match std::fs::read(pkg_dir(store).join(FILE_KEY)) {
            Ok(b) if b == patched => "patched",
            Ok(b) if b == pristine => "upstream",
            Ok(_) => "other bytes",
            Err(_) => "absent",
        }
    };
    let run = |label: &str, cwd: &Path, store: &Path, args: &[&str]| {
        let mut all = args.to_vec();
        all.push("--json");
        let (code, env, stderr) = socket_patch(cwd, store, &all);
        println!(
            "  {label}: socket-patch {} -> exit {code:?} {}; the folder holds: {}",
            args.iter().filter(|a| !a.starts_with("http") && **a != "fake-token" && **a != ORG && !a.starts_with("--api") && **a != "--org").cloned().collect::<Vec<_>>().join(" "),
            scratch_codes(&env),
            state(store)
        );
        for e in env["events"].as_array().into_iter().flatten() {
            if let Some(msg) = e["error"].as_str().or(e["reason"].as_str()) {
                println!("      event: {}", &msg[..msg.len().min(400)]);
            }
        }
        for w in env["warnings"].as_array().into_iter().flatten() {
            let d = w["detail"].as_str().unwrap_or("");
            println!("      warning {}: {}", w["code"], &d[..d.len().min(300)]);
        }
        if let Some(m) = env["error"]["message"].as_str() {
            println!("      error: {}", &m[..m.len().min(400)]);
        }
        let _ = stderr;
    };

    println!("\n=== machine A");
    let mut scan = vec!["scan", "--mode", "agent", "--yes"];
    scan.extend(api);
    run("A scan", &a, &store_a, &scan);
    let mut listed: Vec<String> = Vec::new();
    fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, base, out);
            } else {
                out.push(p.strip_prefix(base).unwrap().display().to_string());
            }
        }
    }
    walk(&a.join(".socket"), &a, &mut listed);
    listed.sort();
    println!("  A commits: app.csproj nuget.config packages.lock.json {listed:?}");

    println!("=== machine B: a checkout, a cold packages folder");
    let b = sb.dir("machine-b");
    let store_b = sb.dir("store-b");
    for f in ["app.csproj", "nuget.config", "packages.lock.json"] {
        std::fs::copy(a.join(f), b.join(f)).unwrap();
    }
    scratch_copy_dir(&a.join(".socket"), &b.join(".socket"));
    run("B before any restore", &b, &store_b, &["apply"]);
    let out = dn.restore(&sb, &b, &store_b, &["--locked-mode"]);
    println!("  B dotnet restore --locked-mode: {}; the folder holds: {}", scratch_nu(&out), state(&store_b));
    run("B after its restore", &b, &store_b, &["apply", "--offline"]);
    run("B again", &b, &store_b, &["apply", "--offline"]);
    let out = dn.restore(&sb, &b, &store_b, &["--locked-mode"]);
    println!("  B dotnet restore --locked-mode: {}; the folder holds: {}", scratch_nu(&out), state(&store_b));
    let out = dn.restore(&sb, &b, &store_b, &["--force"]);
    println!("  B dotnet restore --force: {}; the folder holds: {}", scratch_nu(&out), state(&store_b));
    let out = dn.restore(&sb, &b, &store_b, &["--force-evaluate"]);
    println!(
        "  B dotnet restore --force-evaluate: {}; the folder holds: {}; the lock is A's: {}",
        scratch_nu(&out),
        state(&store_b),
        std::fs::read(b.join("packages.lock.json")).unwrap() == std::fs::read(a.join("packages.lock.json")).unwrap()
    );
    run("B scan", &b, &store_b, &scan);
    let mut vex = vec!["vex", "--product", PRODUCT];
    vex.extend(api);
    let vex_out = b.join("out.vex.json");
    let vex_path = vex_out.to_str().unwrap().to_string();
    vex.extend(["--output", &vex_path]);
    run("B vex", &b, &store_b, &vex);
    if let Ok(doc) = std::fs::read_to_string(&vex_out) {
        let v: Value = serde_json::from_str(&doc).unwrap_or(Value::Null);
        let statements: Vec<String> = v["statements"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|s| format!("{} {}", s["vulnerability"]["name"], s["status"]))
            .collect();
        println!("      vex statements: {statements:?}");
    }

    println!("=== machine C: a checkout, restored, then `apply` online with no blobs in the checkout");
    let c = sb.dir("machine-c");
    let store_c = sb.dir("store-c");
    for f in ["app.csproj", "nuget.config", "packages.lock.json"] {
        std::fs::copy(a.join(f), c.join(f)).unwrap();
    }
    std::fs::create_dir_all(c.join(".socket")).unwrap();
    std::fs::copy(a.join(".socket/manifest.json"), c.join(".socket/manifest.json")).unwrap();
    let out = dn.restore(&sb, &c, &store_c, &["--locked-mode"]);
    println!("  C dotnet restore --locked-mode: {}; the folder holds: {}", scratch_nu(&out), state(&store_c));
    run("C offline, no blobs", &c, &store_c, &["apply", "--offline"]);
    let mut apply = vec!["apply"];
    apply.extend(api);
    run("C online, no blobs", &c, &store_c, &apply);

    println!("=== the undo on machine B");
    run("B rollback", &b, &store_b, &["rollback", "--yes"]);
    let out = dn.restore(&sb, &b, &store_b, &["--locked-mode"]);
    println!("  B dotnet restore --locked-mode: {}; the folder holds: {}", scratch_nu(&out), state(&store_b));
}

#[test]
#[ignore = "scratch"]
fn scratch_nuget_pack_after_a_pin() {
    for mode in ["none", "hosted", "vendored"] {
        let sb = Sandbox::new();
        let Some(dn) = Dotnet::probe("scratch", &sb) else {
            return;
        };
        let repo = sb.dir("repo");
        let store = sb.dir("store");
        restore_fixture(&dn, &sb, &repo, &store);
        let pristine = std::fs::read(pkg_dir(&store).join(FILE_KEY)).unwrap();
        let mut patched = pristine.clone();
        patched.extend_from_slice(MARKER);
        let upstream = std::fs::read(pkg_dir(&store).join(NUPKG_NAME)).unwrap();
        let nupkg = patched_nupkg(&upstream, &patched);
        let uuid = if mode == "vendored" { VENDORED_UUID } else { HOSTED_UUID };
        let backend = Backend::start(uuid, &pristine, &patched, Some(&nupkg));
        let uri = backend.uri();
        println!("\n=== dotnet pack after: {mode}");
        if mode != "none" {
            let mut args = vec!["scan", "--mode", mode, "--json", "--yes"];
            if mode == "vendored" {
                args.extend(["--vendor-source", "service"]);
            }
            args.extend(["--api-url", &uri, "--org", ORG, "--api-token", "fake-token", "--patch-server-url", &uri]);
            let (code, env, _) = socket_patch(&repo, &store, &args);
            println!("  scan: exit {code:?} {}", scratch_codes(&env));
            // The printed remedy for the stale upstream copy.
            let _ = std::fs::remove_dir_all(pkg_dir(&store));
            if mode == "hosted" && dn.major >= 9 {
                allow_http_source(&repo.join("nuget.config"), uuid);
            }
        }
        let outdir = sb.dir("packed");
        let out = scratch_dotnet(&dn, &sb, &repo, &store, &["pack", "-p:NuGetAudit=false", "-o", outdir.to_str().unwrap()]);
        println!("  dotnet pack: {}", scratch_nu(&out));
        if !out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for l in text.lines().filter(|l| l.contains("error")).take(5) {
                println!("      {}", &l[..l.len().min(300)]);
            }
        }
        println!(
            "  the packages folder holds: {}",
            match std::fs::read(pkg_dir(&store).join(FILE_KEY)) {
                Ok(b) if b == patched => "the patched package",
                Ok(b) if b == pristine => "the upstream package",
                Ok(_) => "other bytes",
                Err(_) => "nothing",
            }
        );
        for entry in std::fs::read_dir(&outdir).unwrap().flatten() {
            let p = entry.path();
            let bytes = std::fs::read(&p).unwrap();
            let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
            let names: Vec<String> = (0..z.len()).map(|i| z.by_index(i).unwrap().name().unwrap().into_owned()).collect();
            for n in names.iter().filter(|n| n.ends_with(".nuspec")) {
                let mut s = String::new();
                z.by_name(n).unwrap().read_to_string(&mut s).unwrap();
                for l in s.lines().filter(|l| l.contains("<dependency ") || l.contains("<repository") || l.contains("socket")) {
                    println!("  {}: {}", p.file_name().unwrap().to_string_lossy(), l.trim());
                }
            }
            let stray: Vec<&String> = names.iter().filter(|n| n.contains("socket") || n.contains("nuget.config")).collect();
            println!("  {}: members naming socket or a config: {stray:?}", p.file_name().unwrap().to_string_lossy());
        }
    }
}

// 3. `scratch_nuget_restore_with_a_command_line_source`: a pinned project
//    restored on a cold folder with `dotnet restore --source <nuget.org>`
//    (a CI that names its sources on the command line), hosted and
//    vendored, with and without a lock: the restore's exit, what the
//    folder holds, and what `vex` then says.
#[test]
#[ignore = "scratch"]
fn scratch_nuget_restore_with_a_command_line_source() {
    for (mode, with_lock) in [("hosted", true), ("hosted", false), ("vendored", true), ("vendored", false)] {
        let sb = Sandbox::new();
        let Some(dn) = Dotnet::probe("scratch", &sb) else {
            return;
        };
        let repo = sb.dir("repo");
        let store = sb.dir("store");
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
        dn.restore_ok(&sb, &repo, &store, &[], "row restore");
        let pristine = std::fs::read(pkg_dir(&store).join(FILE_KEY)).unwrap();
        let mut patched = pristine.clone();
        patched.extend_from_slice(MARKER);
        let upstream = std::fs::read(pkg_dir(&store).join(NUPKG_NAME)).unwrap();
        let nupkg = patched_nupkg(&upstream, &patched);
        let uuid = if mode == "vendored" { VENDORED_UUID } else { HOSTED_UUID };
        let backend = Backend::start(uuid, &pristine, &patched, Some(&nupkg));
        let uri = backend.uri();
        let api = ["--api-url", &uri, "--org", ORG, "--api-token", "fake-token", "--patch-server-url", &uri];
        println!("\n=== {mode}, {}", if with_lock { "a lock" } else { "no lock" });
        let mut args = vec!["scan", "--mode", mode, "--json", "--yes"];
        if mode == "vendored" {
            args.extend(["--vendor-source", "service"]);
        }
        args.extend(api);
        let (code, env, _) = socket_patch(&repo, &store, &args);
        println!("  scan: exit {code:?} {}", scratch_codes(&env));
        if mode == "hosted" && dn.major >= 9 {
            allow_http_source(&repo.join("nuget.config"), uuid);
        }
        let state = |store: &Path| -> &'static str {
            match std::fs::read(pkg_dir(store).join(FILE_KEY)) {
                Ok(b) if b == patched => "the patched package",
                Ok(b) if b == pristine => "the upstream package",
                Ok(_) => "other bytes",
                Err(_) => "nothing",
            }
        };
        let checkout = |tag: &str| -> (PathBuf, PathBuf) {
            let dir = sb.dir(&format!("co-{tag}"));
            let cold = sb.dir(&format!("store-{tag}"));
            for f in ["app.csproj", "nuget.config", "packages.lock.json"] {
                if repo.join(f).exists() {
                    std::fs::copy(repo.join(f), dir.join(f)).unwrap();
                }
            }
            if repo.join(".socket").is_dir() {
                scratch_copy_dir(&repo.join(".socket"), &dir.join(".socket"));
            }
            (dir, cold)
        };
        let org = "https://api.nuget.org/v3/index.json";
        let variants: [(&str, Vec<&str>); 4] = [
            ("plain", vec![]),
            ("--source nuget.org", vec!["--source", org]),
            ("--source nuget.org --locked-mode", vec!["--source", org, "--locked-mode"]),
            ("-p:RestoreSources=nuget.org", vec!["-p:RestoreSources=https://api.nuget.org/v3/index.json"]),
        ];
        for (label, extra) in variants {
            if !with_lock && label.contains("locked") {
                continue;
            }
            let (dir, cold) = checkout(&label.replace([' ', ':', '=', '/'], "_"));
            let out = dn.restore(&sb, &dir, &cold, &extra);
            println!("  dotnet restore {label}: {}; the folder holds {}", scratch_nu(&out), state(&cold));
            let vex_out = dir.join("out.vex.json");
            let vex_path = vex_out.to_str().unwrap().to_string();
            let mut vex = vec!["vex", "--product", PRODUCT, "--json", "--output", &vex_path];
            vex.extend(api);
            let (code, env, _) = socket_patch(&dir, &cold, &vex);
            let statements: Vec<String> = std::fs::read_to_string(&vex_out)
                .ok()
                .and_then(|d| serde_json::from_str::<Value>(&d).ok())
                .map(|v| {
                    v["statements"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|s| format!("{} {}", s["vulnerability"]["name"], s["status"]))
                        .collect()
                })
                .unwrap_or_default();
            println!("      vex: exit {code:?} {} {statements:?}", scratch_codes(&env));
            for e in env["events"].as_array().into_iter().flatten() {
                if let Some(msg) = e["error"].as_str().or(e["reason"].as_str()) {
                    println!("      vex event: {}", &msg[..msg.len().min(300)]);
                }
            }
        }
    }
}

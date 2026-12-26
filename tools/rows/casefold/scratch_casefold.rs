//! Scratch (never committed): a vendored NuGet patch on a project whose
//! config is spelled `NuGet.Config`, where TMPDIR decides the filesystem.
#[path = "common/mod.rs"]
mod common;
#[path = "vendor_ecosystem_fixtures/mod.rs"]
mod fx;

use fx::Fixture;
use std::path::Path;

fn ls(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn file_values(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if k == "file" {
                    if let Some(s) = v.as_str() {
                        out.push(s.to_string());
                    }
                }
                file_values(v, out);
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| file_values(v, out)),
        _ => {}
    }
}

fn ledger_files(root: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(root.join(".socket/vendor/state.json")) else {
        return vec!["<no ledger>".to_string()];
    };
    let mut out = Vec::new();
    file_values(&serde_json::from_str(&text).unwrap(), &mut out);
    out.sort();
    out.dedup();
    out
}

fn brief(out: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(out) {
        Ok(v) => {
            let events: Vec<String> = v["events"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|e| {
                            format!(
                                "{} {} {}",
                                e["purl"].as_str().unwrap_or(""),
                                e["action"].as_str().unwrap_or(""),
                                e["errorCode"].as_str().or(e["reason"].as_str()).unwrap_or("")
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            let warnings: Vec<String> = v["warnings"]
                .as_array()
                .map(|a| a.iter().map(|w| w["code"].as_str().unwrap_or("?").to_string()).collect())
                .unwrap_or_default();
            format!(
                "status={} error={} warnings={warnings:?} events={events:?}",
                v["status"], v["error"]["code"]
            )
        }
        Err(_) => out.chars().take(600).collect(),
    }
}

fn copy_as_git_has_it(from: &Path, to: &Path, top: bool) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        // git tracks the config under the name it was committed with.
        let dest_name = if top && name.eq_ignore_ascii_case("nuget.config") {
            "NuGet.Config".to_string()
        } else {
            name
        };
        let dest = to.join(dest_name);
        if entry.file_type().unwrap().is_dir() {
            copy_as_git_has_it(&entry.path(), &dest, false);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn config_state(root: &Path) -> String {
    let mut out = Vec::new();
    for name in ls(root) {
        if name.eq_ignore_ascii_case("nuget.config") {
            let text = std::fs::read_to_string(root.join(&name)).unwrap();
            out.push(format!(
                "{name}: socket source lines={} mapping blocks={}",
                text.matches("socket-patch-").count(),
                text.matches("<packageSourceMapping>").count()
            ));
        }
    }
    out.join("; ")
}

fn lock_hashes(root: &Path) -> String {
    let text = std::fs::read_to_string(root.join("packages.lock.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let deps = &v["dependencies"]["net8.0"];
    format!(
        "Fx.Alpha={} Fx.Beta={}",
        &deps["Fx.Alpha"]["contentHash"].as_str().unwrap_or("?")[..12],
        &deps["Fx.Beta"]["contentHash"].as_str().unwrap_or("?")[..12]
    )
}

#[test]
#[ignore]
fn scratch_nuget_config_spelling() {
    let spelling = std::env::var("SCRATCH_SPELLING").unwrap_or_else(|_| "NuGet.Config".into());
    let mut fixture = Fixture::new("nuget");
    let root = fixture.root.clone();
    if spelling != "nuget.config" {
        std::fs::rename(root.join("nuget.config"), root.join("cfg.tmp")).unwrap();
        std::fs::rename(root.join("cfg.tmp"), root.join(&spelling)).unwrap();
    }
    println!("ROOT {}", root.display());
    let original = std::fs::read(root.join(&spelling)).unwrap();
    let git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=row", "-c", "user.email=row@example.invalid", "-c", "init.defaultBranch=main"])
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_string() + String::from_utf8_lossy(&out.stderr).trim()
    };
    let use_git = std::env::var("SCRATCH_GIT").is_ok();
    if use_git {
        git(&root, &["init", "-q"]);
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "project"]);
        println!("git            : core.ignorecase={} | tracked: {}", git(&root, &["config", "core.ignorecase"]), git(&root, &["ls-files", "--", ":!.socket"]).replace('\n', " "));
    }
    println!("before         : {:?} | lock {}", ls(&root), lock_hashes(&root));
    let (code, out, err) = fixture.vendor(&[], &[]);
    println!("vendor         : exit={code} {}", brief(&out));
    if !err.trim().is_empty() {
        println!("  stderr: {}", err.trim());
    }
    println!("after vendor   : {:?}", ls(&root));
    println!("ledger `file`  : {:?}", ledger_files(&root));
    println!("config         : {} | lock {}", config_state(&root), lock_hashes(&root));
    let Ok(dest) = std::env::var("SCRATCH_CHECKOUT") else {
        return;
    };
    let dest = if dest == "inplace" { root.clone() } else { std::path::PathBuf::from(dest) };
    if dest != root {
        let _ = std::fs::remove_dir_all(&dest);
    }
    if dest == root {
    } else if use_git {
        println!("git status     : {}", git(&root, &["status", "--short", "--", ":!.socket"]).replace('\n', " | "));
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "vendor the patches"]);
        println!("git tracked    : {}", git(&root, &["ls-files", "--", ":!.socket"]).replace('\n', " "));
        let out = git(root.parent().unwrap(), &["clone", "-q", root.to_str().unwrap(), dest.to_str().unwrap()]);
        if !out.is_empty() { println!("git clone      : {out}"); }
    } else {
        copy_as_git_has_it(&root, &dest, true);
    }
    fixture.root = dest.clone();
    println!("checkout       : {:?} at {}", ls(&dest), dest.display());
    let undo: Vec<String> = std::env::var("SCRATCH_UNDO")
        .unwrap_or_else(|_| "vendor|--revert|--json".into())
        .split('|')
        .map(str::to_string)
        .collect();
    let undo: Vec<&str> = undo.iter().map(String::as_str).collect();
    let steps = std::env::var("SCRATCH_STEPS").unwrap_or_else(|_| "vendor --check --json;UNDO;vendor --check --json".into());
    let digest = |root: &Path| {
        use sha2::Digest as _;
        let mut parts = Vec::new();
        for rel in [".socket/vendor/state.json", "packages.lock.json"] {
            parts.push(match std::fs::read(root.join(rel)) {
                Ok(b) => format!("{rel}={}", sha2::Sha256::digest(&b).iter().take(4).map(|x| format!("{x:02x}")).collect::<String>()),
                Err(_) => format!("{rel}=absent"),
            });
        }
        for name in ls(root) {
            if name.eq_ignore_ascii_case("nuget.config") {
                let b = std::fs::read(root.join(&name)).unwrap();
                parts.push(format!("{name}={} bytes", b.len()));
            }
        }
        parts.join(" ")
    };
    println!("{:<15}: {}", "state", digest(&dest));
    for step in steps.split(';') {
        let args: Vec<&str> = if step == "UNDO" { undo.clone() } else { step.split(' ').collect() };
        let (code, out, err) = fixture.run(&args, &[]);
        println!("{:<15}: exit={code} {}", args.join(" "), brief(&out));
        if !err.trim().is_empty() {
            println!("  stderr: {}", err.trim().chars().take(500).collect::<String>());
        }
        println!("{:<15}: {}", "state", digest(&dest));
    }
    println!("after the undo : {:?}", ls(&dest));
    println!("ledger `file`  : {:?}", ledger_files(&dest));
    println!("config         : {} | lock {}", config_state(&dest), lock_hashes(&dest));
    for name in ls(&dest) {
        if name.eq_ignore_ascii_case("nuget.config") {
            let now = std::fs::read(dest.join(&name)).unwrap();
            println!("config bytes   : {}", if now == original { "the original's".to_string() } else { format!("differ from the original ({} vs {} bytes)", now.len(), original.len()) });
            if std::env::var("SCRATCH_SHOW").is_ok() { println!("{}", String::from_utf8_lossy(&now)); }
        }
    }
    println!(
        "feed folder    : {}",
        if dest.join(".socket/vendor/nuget").exists() { "still there" } else { "gone" }
    );
}

fn tree_digest(root: &Path) -> String {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    let mut n = 0;
    for (rel, text) in fx::masked_tree(root) {
        h.update(rel.as_bytes());
        h.update([0]);
        h.update(text.replace(root.to_str().unwrap(), "<root>").as_bytes());
        h.update([0]);
        n += 1;
    }
    format!("{n} files {}", h.finalize().iter().take(4).map(|x| format!("{x:02x}")).collect::<String>())
}

fn sorted_brief(out: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(out) {
        Ok(v) => {
            let mut events: Vec<String> = v["events"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|e| {
                            format!(
                                "{} {} {}",
                                e["purl"].as_str().unwrap_or(""),
                                e["action"].as_str().unwrap_or(""),
                                e["errorCode"].as_str().or(e["reason"].as_str()).unwrap_or("")
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            events.sort();
            let mut warnings: Vec<String> = v["warnings"]
                .as_array()
                .map(|a| a.iter().map(|w| w["code"].as_str().unwrap_or("?").to_string()).collect())
                .unwrap_or_default();
            warnings.sort();
            format!("status={} error={} warnings={warnings:?} events={events:?}", v["status"], v["error"]["code"])
        }
        Err(_) => out.chars().take(300).collect(),
    }
}

/// Every vendored fixture through agent mode and vendored mode; one line
/// per step, with nothing of the run's own paths in it.
#[test]
#[ignore]
fn scratch_sweep() {
    let only = std::env::var("SCRATCH_ECO").ok();
    for eco in fx::ALL {
        if only.as_deref().is_some_and(|o| o != *eco) {
            continue;
        }
        for (mode, steps) in [
            (
                "agent",
                vec![
                    vec!["apply", "--offline", "--json", "--dry-run"],
                    vec!["apply", "--offline", "--json"],
                    vec!["apply", "--offline", "--json"],
                    vec!["apply", "--check", "--offline", "--json"],
                    vec!["list", "--json"],
                    vec!["rollback", "--offline", "--json", "--yes"],
                    vec!["apply", "--check", "--offline", "--json"],
                ],
            ),
            (
                "vendored",
                vec![
                    vec!["vendor", "--json", "--dry-run"],
                    vec!["vendor", "--json"],
                    vec!["vendor", "--json"],
                    vec!["vendor", "--check", "--json"],
                    vec!["list", "--json"],
                    vec!["rollback", "--offline", "--json", "--yes", "--dry-run"],
                    vec!["vendor", "--revert", "--json"],
                    vec!["vendor", "--check", "--json"],
                ],
            ),
        ] {
            let f = Fixture::new(eco);
            println!("{eco} {mode} start: project {} | store {}", tree_digest(&f.root), tree_digest(&f.store));
            for args in steps {
                let (code, out, _err) = f.run(&args, &[]);
                println!(
                    "{eco} {mode} [{}] exit={code} {} | project {} | store {}",
                    args.join(" "),
                    sorted_brief(&out),
                    tree_digest(&f.root),
                    tree_digest(&f.store)
                );
            }
        }
    }
}

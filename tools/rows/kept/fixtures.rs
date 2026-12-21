//! Scratch (never committed): what each vendored backend's undo does once a
//! file it wired is gone.

#[path = "common/mod.rs"]
mod common;

#[path = "vendor_ecosystem_fixtures/mod.rs"]
mod fx;

use std::collections::BTreeSet;
use std::path::Path;

use fx::Fixture;
use serde_json::Value;

const LEDGER: &str = ".socket/vendor/state.json";

fn vendored(eco: &str) -> Fixture {
    let f = Fixture::new(eco);
    let (code, stdout, stderr) = f.vendor(&[], &[]);
    assert_eq!(code, 0, "{eco}: {stdout}\n{stderr}");
    f
}

fn ledger(root: &Path) -> Value {
    let rt = tokio::runtime::Runtime::new().unwrap();
    match rt.block_on(socket_patch_core::vendor::load_state(root)) {
        Ok(state) => serde_json::to_value(&state).unwrap(),
        Err(e) => serde_json::json!({ "loadError": e.to_string(), "entries": {} }),
    }
}

fn wired_files(root: &Path) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    let l = ledger(root);
    for (_purl, entry) in l["entries"].as_object().unwrap() {
        for rec in entry["wiring"].as_array().into_iter().flatten() {
            out.insert((
                rec["file"].as_str().unwrap_or("?").to_string(),
                rec["kind"].as_str().unwrap_or("?").to_string(),
            ));
        }
    }
    out
}

fn summarize(stdout: &str) -> String {
    let Ok(v) = serde_json::from_str::<Value>(stdout) else {
        return format!("non-json: {}", stdout.chars().take(600).collect::<String>());
    };
    let mut s = format!("status={} ", v["status"]);
    if !v["error"].is_null() {
        s.push_str(&format!("error={} ", v["error"]));
    }
    for e in v["events"].as_array().into_iter().flatten() {
        s.push_str(&format!(
            "\n      event action={} purl={} code={} err={} warn={}",
            e["action"],
            e["purl"],
            e["errorCode"],
            e["error"].as_str().unwrap_or("").chars().take(260).collect::<String>(),
            e["warnings"]
        ));
    }
    for w in v["warnings"].as_array().into_iter().flatten() {
        s.push_str(&format!(
            "\n      warning {}",
            w.to_string().chars().take(300).collect::<String>()
        ));
    }
    s
}

fn after(f: &Fixture) -> String {
    let l = ledger(&f.root);
    let entries: Vec<_> = l["entries"]
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let mut mentions = Vec::new();
    let mut artifacts = Vec::new();
    for (rel, bytes) in f.tree() {
        if rel.starts_with(".socket/vendor/") {
            if rel != LEDGER {
                let top: Vec<&str> = rel.split('/').take(4).collect();
                let top = top.join("/");
                if !artifacts.contains(&top) {
                    artifacts.push(top);
                }
            }
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        if text.contains(".socket/vendor") || text.contains("socket-patch") {
            mentions.push(rel);
        }
    }
    format!(
        "ledger entries left: {entries:?}; artifact dirs: {artifacts:?}; files naming the vendor dir: {mentions:?}"
    )
}

#[test]
fn undo_after_a_wired_file_is_gone() {
    let only = std::env::var("ECO").ok();
    for eco in fx::ALL {
        if let Some(o) = &only {
            if o != eco {
                continue;
            }
        }
        let base = vendored(eco);
        let files = wired_files(&base.root);
        println!("\n===== {eco}: wired {files:?}");
        let names: BTreeSet<String> = files.iter().map(|(f, _)| f.clone()).collect();
        for file in &names {
            for undo in ["vendor --revert", "rollback"] {
                let f = vendored(eco);
                if !f.root.join(file).is_file() {
                    println!("  -- {file}: not a file after vendor");
                    continue;
                }
                std::fs::remove_file(f.root.join(file)).unwrap();
                let (code, stdout, stderr) = if undo == "rollback" {
                    f.run(&["rollback", "--yes", "--json"], &[])
                } else {
                    f.vendor(&["--revert"], &[])
                };
                println!(
                    "  -- {file} deleted; {undo}: exit {code}\n      {}\n      stderr: {}\n      {}",
                    summarize(&stdout),
                    stderr.trim().chars().take(500).collect::<String>().replace('\n', " | "),
                    after(&f)
                );
            }
        }
    }
}

fn diff_trees(a: &[(String, String)], b: &[(String, String)]) -> Vec<String> {
    use std::collections::BTreeMap;
    let a: BTreeMap<_, _> = a.iter().cloned().collect();
    let b: BTreeMap<_, _> = b.iter().cloned().collect();
    let mut out = Vec::new();
    for (k, v) in &a {
        match b.get(k) {
            None => out.push(format!("-{k}")),
            Some(w) if w != v => out.push(format!("~{k}")),
            _ => {}
        }
    }
    for k in b.keys() {
        if !a.contains_key(k) {
            out.push(format!("+{k}"));
        }
    }
    out
}

fn human(f: &Fixture, args: &[&str]) -> i32 {
    let api = std::env::var("ROW_API").unwrap_or_default();
    let env: Vec<(&str, &str)> = if api.is_empty() { vec![] } else { vec![("SOCKET_API_URL", api.as_str()), ("SOCKET_PROXY_URL", api.as_str())] };
    let (code, stdout, stderr) = f.run(args, &env);
    let json = args.contains(&"--json");
    let body = if json && std::env::var("RAW").is_err() { summarize(&stdout) } else { stdout.trim_end().to_string() };
    println!(
        "$ socket-patch {}   -> exit {code}\n{}{}",
        args.join(" "),
        body.lines().map(|l| format!("    {l}\n")).collect::<String>(),
        stderr.trim_end().lines().take(14).map(|l| format!("    (stderr) {}\n", l.chars().take(420).collect::<String>())).collect::<String>()
    );
    code
}

/// One ledger entry dropped, then each of `STEPS` (`;`-separated command
/// lines, `&&` between commands) in a fresh project per fixture; `M:`
/// keeps the offline manifest. `DROP=ledger|dir|none` picks another state.
#[test]
fn entry_dropped_steps() {
    let steps = std::env::var("STEPS").unwrap();
    let only = std::env::var("ECO").ok();
    let drop = std::env::var("DROP").unwrap_or_else(|_| "entry".into());
    for eco in fx::ALL {
        if let Some(o) = &only {
            if !o.split(',').any(|e| e == *eco) {
                continue;
            }
        }
        for step in steps.split(';') {
            let (keep_manifest, line) = match step.strip_prefix("M:") {
                Some(rest) => (true, rest),
                None => (false, step),
            };
            let f = vendored(eco);
            let mut l = ledger(&f.root);
            let entries = l["entries"].as_object_mut().unwrap();
            let purl = entries.keys().find(|p| p.to_lowercase().contains("alpha")).unwrap().clone();
            let uuid = entries[&purl]["uuid"].as_str().unwrap().to_string();
            match drop.as_str() {
                "entry" => {
                    entries.remove(&purl);
                    std::fs::write(f.root.join(LEDGER), serde_json::to_vec_pretty(&l).unwrap()).unwrap();
                }
                "ledger" => std::fs::remove_file(f.root.join(LEDGER)).unwrap(),
                "dir" => std::fs::remove_dir_all(f.root.join(".socket/vendor")).unwrap(),
                "none" => {}
                other => panic!("{other}"),
            }
            if !keep_manifest {
                std::fs::remove_file(f.root.join(".socket/manifest.json")).unwrap();
                std::fs::remove_dir_all(f.root.join(".socket/blobs")).unwrap();
            }
            let before = fx::masked_tree(&f.root);
            println!("\n######## {eco}: {step}   (alpha = {purl}, uuid {uuid})");
            for cmd in line.split("&&") {
                let args: Vec<String> = cmd.split_whitespace().map(|a| a.replace("{ALPHA}", &purl)).collect();
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                human(&f, &args);
            }
            let changed: Vec<String> = diff_trees(&before, &fx::masked_tree(&f.root))
                .into_iter()
                .map(|c| if c.len() > 90 { format!("{}…", &c[..90]) } else { c })
                .collect();
            println!("changed: {changed:?}");
            println!("{}", after(&f));
            // the harm row: a project file names alpha's uuid and its artifact is gone
            let mut naming = Vec::new();
            let mut artifact = false;
            for (rel, bytes) in f.tree() {
                if rel.starts_with(".socket/vendor/") {
                    if rel.contains(&uuid) {
                        artifact = true;
                    }
                    continue;
                }
                if String::from_utf8_lossy(&bytes).contains(&uuid) {
                    naming.push(rel);
                }
            }
            println!("alpha's uuid: artifact present={artifact}; named by {naming:?}{}",
                if !artifact && !naming.is_empty() { "   <<<<<< DANGLING" } else { "" });
        }
    }
}

// ───────────── a clean `git merge` of two vendoring branches ─────────────

fn git(root: &Path, args: &[&str]) -> (bool, String) {
    let out = std::process::Command::new("git")
        .current_dir(root)
        .args(["-c", "user.name=row", "-c", "user.email=row@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "init.defaultBranch=base", "-c", "advice.detachedHead=false"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git");
    (
        out.status.success(),
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
    )
}

fn git_ok(root: &Path, args: &[&str]) -> String {
    let (ok, text) = git(root, args);
    assert!(ok, "git {args:?}: {text}");
    text
}

fn git_bytes(root: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let out = std::process::Command::new("git").current_dir(root).args(args).output().expect("git");
    out.status.success().then_some(out.stdout)
}

/// Keep only the manifest patch whose purl contains `keep`.
fn manifest_only(root: &Path, keep: &str) {
    let path = root.join(".socket/manifest.json");
    let mut m: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let patches = m["patches"].as_object_mut().unwrap();
    let drop: Vec<String> = patches.keys().filter(|p| !p.to_lowercase().contains(keep)).cloned().collect();
    assert_eq!(drop.len(), 1, "{drop:?}");
    for d in drop {
        patches.remove(&d);
    }
    std::fs::write(&path, serde_json::to_vec_pretty(&m).unwrap()).unwrap();
}

fn no_git(t: Vec<(String, String)>) -> Vec<(String, String)> {
    t.into_iter().filter(|(rel, _)| !rel.starts_with(".git/")).collect()
}

struct Merged {
    f: Fixture,
    pristine: Vec<(String, String)>,
    only_alpha: Vec<(String, String)>,
    only_beta: Vec<(String, String)>,
    notes: String,
}

/// base → branch `a` vendors alpha, branch `b` vendors beta → `git merge b`
/// on `a`. A conflict is resolved the way the tool's own remedy says for the
/// ledger (both sides' `entries`) and by keeping both sides of a text hunk
/// (`git merge-file --union`) elsewhere.
fn merged(eco: &str) -> Merged {
    let ideal: Option<Vec<(String, Vec<u8>)>> = std::env::var("RESOLVE").ok().filter(|v| v == "ideal").map(|_| vendored(eco).tree());
    let showdiff = std::env::var("SHOWDIFF").is_ok();
    let f = Fixture::new(eco);
    let root = f.root.clone();
    let manifest = std::fs::read(root.join(".socket/manifest.json")).unwrap();
    git_ok(&root, &["init", "-q"]);
    git_ok(&root, &["add", "-A", "-f"]);
    git_ok(&root, &["commit", "-q", "-m", "base"]);
    let pristine = no_git(fx::masked_tree(&root));
    let mut notes = String::new();
    for (branch, keep) in [("a", "alpha"), ("b", "beta")] {
        git_ok(&root, &["checkout", "-q", "-b", branch, "base"]);
        manifest_only(&root, keep);
        let (code, stdout, stderr) = f.vendor(&[], &[]);
        assert_eq!(code, 0, "{eco} {branch}: {stdout}\n{stderr}");
        std::fs::write(root.join(".socket/manifest.json"), &manifest).unwrap();
        git_ok(&root, &["add", "-A", "-f"]);
        git_ok(&root, &["commit", "-q", "-m", branch]);
    }
    git_ok(&root, &["checkout", "-q", "b"]);
    let only_beta = no_git(fx::masked_tree(&root));
    git_ok(&root, &["checkout", "-q", "a"]);
    let only_alpha = no_git(fx::masked_tree(&root));
    let (ok, text) = git(&root, &["merge", "--no-edit", "b"]);
    let conflicted: Vec<String> = git_ok(&root, &["diff", "--name-only", "--diff-filter=U"])
        .lines()
        .map(str::to_string)
        .collect();
    notes.push_str(&format!("git merge: clean={ok}; conflicts: {conflicted:?}\n"));
    if !ok && conflicted.is_empty() {
        notes.push_str(&format!("merge failed without conflicts: {text}\n"));
    }
    for rel in &conflicted {
        let stage = |n: u8| git_bytes(&root, &["show", &format!(":{n}:{rel}")]);
        let (base, ours, theirs) = (stage(1), stage(2).unwrap(), stage(3).unwrap());
        let resolved: Vec<u8> = if rel == LEDGER {
            let mut a: Value = serde_json::from_slice(&ours).unwrap();
            let b: Value = serde_json::from_slice(&theirs).unwrap();
            for (k, v) in b["entries"].as_object().unwrap() {
                a["entries"].as_object_mut().unwrap().insert(k.clone(), v.clone());
            }
            if a["version"].as_u64() < b["version"].as_u64() {
                a["version"] = b["version"].clone();
            }
            serde_json::to_vec_pretty(&a).unwrap()
        } else {
            let dir = tempfile::tempdir().unwrap();
            let p = |n: &str, bytes: &[u8]| {
                let path = dir.path().join(n);
                std::fs::write(&path, bytes).unwrap();
                path
            };
            let (o, b, t) = (p("ours", &ours), p("base", base.as_deref().unwrap_or(b"")), p("theirs", &theirs));
            let out = std::process::Command::new("git")
                .args(["merge-file", "-p", "--union"])
                .args([&o, &b, &t])
                .output()
                .unwrap();
            notes.push_str(&format!("  {rel}: both sides kept (union){}\n", if base.is_none() { ", add/add" } else { "" }));
            if showdiff {
                let both = vendored(eco);
                let want = std::fs::read(both.root.join(rel)).unwrap_or_default();
                let (u, w) = (p("union", &out.stdout), p("single-run", &want));
                let d = std::process::Command::new("diff").args(["-u"]).args([&w, &u]).output().unwrap();
                notes.push_str(&format!("---- {rel}: single run (-) vs union (+)\n{}\n", String::from_utf8_lossy(&d.stdout)));
            }
            match &ideal {
                Some(tree) => {
                    notes.push_str(&format!("  {rel}: resolved to what one run vendoring both writes\n"));
                    tree.iter().find(|(r, _)| r == rel).map(|(_, b)| b.clone()).unwrap_or(out.stdout)
                }
                None => out.stdout,
            }
        };
        std::fs::write(root.join(rel), resolved).unwrap();
        git_ok(&root, &["add", "-f", rel]);
    }
    if !ok {
        git_ok(&root, &["commit", "-q", "-m", "merge"]);
    }
    Merged { f, pristine, only_alpha, only_beta, notes }
}

/// `ROWS`: `;`-separated command lines (`&&` between commands) run on the
/// merged tree; `{ALPHA}` / `{BETA}` are the purls. After each line the tree
/// is compared with `EXPECT` per line prefix: `P:` pristine, `A:` only alpha
/// vendored, `B:` only beta vendored, none: the merged tree itself.
#[test]
fn merged_branches() {
    let rows = std::env::var("ROWS").unwrap_or_else(|_| {
        "vendor --check --json;P:rollback --yes --json;P:vendor --revert --json;B:remove {ALPHA} --yes --json && vendor --check --json;A:remove {BETA} --yes --json && vendor --check --json".into()
    });
    let only = std::env::var("ECO").ok();
    for eco in fx::ALL {
        if let Some(o) = &only {
            if !o.split(',').any(|e| e == *eco) {
                continue;
            }
        }
        // what one run that vendors both leaves
        let both = vendored(eco);
        let both_tree = fx::masked_tree(&both.root);
        for row in rows.split(';') {
            let (expect, line) = match row.split_once(':') {
                Some((tag, rest)) if ["P", "A", "B"].contains(&tag) => (tag, rest),
                _ => ("M", row),
            };
            let m = merged(eco);
            let merged_tree = no_git(fx::masked_tree(&m.f.root));
            println!("\n######## {eco}: {row}");
            print!("{}", m.notes);
            let vs_both: Vec<String> = diff_trees(&both_tree, &merged_tree);
            println!("merged tree vs one run vendoring both: {vs_both:?}");
            let l = ledger(&m.f.root);
            let purl = |name: &str| {
                l["entries"].as_object().unwrap().keys().find(|p| p.to_lowercase().contains(name)).cloned().unwrap_or_else(|| format!("<no {name} entry>"))
            };
            let (alpha, beta) = (purl("alpha"), purl("beta"));
            for cmd in line.split("&&") {
                let args: Vec<String> = cmd
                    .split_whitespace()
                    .map(|a| a.replace("{ALPHA}", &alpha).replace("{BETA}", &beta))
                    .collect();
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                human(&m.f, &args);
            }
            let now = no_git(fx::masked_tree(&m.f.root));
            let want = match expect {
                "P" => &m.pristine,
                "A" => &m.only_alpha,
                "B" => &m.only_beta,
                _ => &merged_tree,
            };
            let off = diff_trees(want, &now);
            println!(
                "tree vs expected ({}): {}",
                match expect { "P" => "the base commit", "A" => "branch a (alpha only)", "B" => "branch b (beta only)", _ => "the merged tree" },
                if off.is_empty() { "identical".to_string() } else { format!("DIFFERS {off:?}") }
            );
            println!("{}", after(&m.f));
        }
    }
}

// ───────────── the offline gate, per backend ─────────────

fn artifact_files(f: &Fixture) -> Vec<String> {
    f.tree().into_iter().map(|(rel, _)| rel).filter(|r| r.starts_with(".socket/vendor/")).collect()
}

/// `vendor` with `SOCKET_OFFLINE=true` (the harness drops a literal
/// `--offline`): on a fresh project, over a vendored one, and over a
/// vendored one whose wiring was put back to the base commit.
#[test]
fn offline_vendor_each_backend() {
    let only = std::env::var("ECO").ok();
    let off = [("SOCKET_OFFLINE", "true")];
    for eco in fx::ALL {
        if let Some(o) = &only {
            if !o.split(',').any(|e| e == *eco) {
                continue;
            }
        }
        println!("\n######## {eco}");
        // 1. fresh project
        let f = Fixture::new(eco);
        let before = fx::masked_tree(&f.root);
        let (code, stdout, stderr) = f.run(&["vendor", "--json"], &off);
        println!(
            "fresh, offline vendor: exit {code}\n    {}\n    stderr: {}\n    changed: {:?}\n    artifacts: {:?}",
            summarize(&stdout),
            stderr.trim().chars().take(300).collect::<String>().replace('\n', " | "),
            diff_trees(&before, &fx::masked_tree(&f.root)),
            artifact_files(&f).len()
        );
        // 2. vendored, then offline vendor again
        let f = vendored(eco);
        let before = fx::masked_tree(&f.root);
        let (code, stdout, _) = f.run(&["vendor", "--json"], &off);
        println!(
            "vendored, offline vendor again: exit {code}\n    {}\n    changed: {:?}",
            summarize(&stdout),
            diff_trees(&before, &fx::masked_tree(&f.root))
        );
        // 3. vendored, the project files put back (a `git checkout` of the wiring), artifacts and ledger kept
        let fresh = Fixture::new(eco);
        let f = vendored(eco);
        let wired = fx::masked_tree(&f.root);
        for (rel, bytes) in fresh.tree() {
            if !rel.starts_with(".socket/") {
                std::fs::write(f.root.join(&rel), bytes).unwrap();
            }
        }
        let fresh_names: BTreeSet<String> = fresh.tree().into_iter().map(|(r, _)| r).collect();
        for (rel, _) in f.tree() {
            if !rel.starts_with(".socket/") && !fresh_names.contains(&rel) {
                std::fs::remove_file(f.root.join(&rel)).unwrap();
            }
        }
        let (code, stdout, _) = f.run(&["vendor", "--json"], &off);
        println!(
            "vendored, wiring put back, offline vendor: exit {code}\n    {}\n    vs the vendored tree: {:?}",
            summarize(&stdout),
            diff_trees(&wired, &fx::masked_tree(&f.root))
        );
        // 4. vendored, one artifact's files deleted, offline vendor and offline repair
        for cmd in [vec!["vendor", "--json"], vec!["repair", "--json"]] {
            let f = vendored(eco);
            let victim: Vec<String> = artifact_files(&f)
                .into_iter()
                .filter(|r| r.contains("000000000001") && !r.ends_with("state.json"))
                .collect();
            for rel in &victim {
                std::fs::remove_file(f.root.join(rel)).unwrap();
            }
            let before = fx::masked_tree(&f.root);
            let (code, stdout, _) = f.run(&cmd, &off);
            println!(
                "vendored, alpha's artifact files deleted ({}), offline {}: exit {code}\n    {}\n    changed: {:?}",
                victim.len(),
                cmd[0],
                summarize(&stdout),
                diff_trees(&before, &fx::masked_tree(&f.root)).into_iter().map(|c| c.chars().take(80).collect::<String>()).collect::<Vec<_>>()
            );
        }
    }
}

/// The documented flow: `vendor`, `rollback --preserve-state` (artifacts and
/// ledger kept "for later reuse", wiring reverted), then `vendor` again,
/// offline and online.
#[test]
fn preserve_state_then_vendor() {
    let only = std::env::var("ECO").ok();
    let undo: Vec<String> = std::env::var("UNDO")
        .unwrap_or_else(|_| "rollback --preserve-state --yes --json".into())
        .split(' ')
        .map(str::to_string)
        .collect();
    let undo: Vec<&str> = undo.iter().map(String::as_str).collect();
    println!("| fixture | after the undo | offline `vendor` | online `vendor` |");
    for eco in fx::ALL {
        if let Some(o) = &only {
            if !o.split(',').any(|e| e == *eco) {
                continue;
            }
        }
        let fresh = Fixture::new(eco);
        let pristine = fx::masked_tree(&fresh.root);
        let mut cells = Vec::new();
        let mut detail = String::new();
        for offline in [true, false] {
            let f = vendored(eco);
            let wired = fx::masked_tree(&f.root);
            let (code, stdout, stderr) = f.run(&undo, &[]);
            let kept = fx::masked_tree(&f.root);
            if offline {
                if let Ok(show) = std::env::var("SHOWFILE") {
                    for rel in show.split(',') {
                        let get = |t: &Vec<(String, String)>| t.iter().find(|(r, _)| r == rel).map(|(_, b)| b.clone()).unwrap_or_else(|| "<absent>".into());
                        detail.push_str(&format!("==== {rel} before vendoring\n{}\n==== {rel} vendored\n{}\n==== {rel} after the undo\n{}\n", get(&pristine), get(&wired), get(&kept)));
                    }
                }
            }
            let outside: Vec<String> = diff_trees(&pristine, &kept).into_iter().filter(|c| !c.contains(".socket/")).collect();
            let entries = ledger(&f.root)["entries"].as_object().map(|m| m.len()).unwrap_or(0);
            if offline {
                cells.push(format!(
                    "exit {code}; project files {}; {} ledger entries, {} artifact files kept",
                    if outside.is_empty() { "as before vendoring".to_string() } else { format!("differ {outside:?}") },
                    entries,
                    artifact_files(&f).len() - 1
                ));
                detail.push_str(&format!("  undo: exit {code} {}\n  stderr: {}\n", summarize(&stdout).replace('\n', " "), stderr.trim().chars().take(300).collect::<String>().replace('\n', " | ")));
            }
            let env: Vec<(&str, &str)> = if offline { vec![("SOCKET_OFFLINE", "true")] } else { vec![] };
            let (code, stdout, stderr) = f.run(&["vendor", "--json"], &env);
            let v: Value = serde_json::from_str(&stdout).unwrap_or(Value::Null);
            let codes: BTreeSet<String> = v["events"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|e| format!("{}{}", e["action"].as_str().unwrap_or("?"), e["errorCode"].as_str().map(|c| format!(" `{c}`")).unwrap_or_default()))
                .collect();
            let now = fx::masked_tree(&f.root);
            let back: Vec<String> = diff_trees(&wired, &now).into_iter().filter(|c| !c.ends_with("state.json")).collect();
            cells.push(format!(
                "exit {code}; {}; {}",
                codes.into_iter().collect::<Vec<_>>().join(", "),
                if back.is_empty() { "wired as before".to_string() } else if diff_trees(&kept, &now).is_empty() { "nothing written".to_string() } else { format!("differs from the vendored tree {back:?}") }
            ));
            detail.push_str(&format!(
                "  {} vendor: exit {code}\n    {}\n    stderr: {}\n",
                if offline { "offline" } else { "online" },
                summarize(&stdout),
                stderr.trim().chars().take(400).collect::<String>().replace('\n', " | ")
            ));
            if offline {
                let (code, stdout, _) = f.vendor(&["--check"], &[]);
                detail.push_str(&format!("  then vendor --check: exit {code} {}\n", summarize(&stdout).replace('\n', " ").chars().take(500).collect::<String>()));
            }
        }
        println!("| {eco} | {} | {} | {} |", cells[0], cells[1], cells[2]);
        if std::env::var("DETAIL").is_ok() {
            println!("{detail}");
        }
    }
}

/// The fixture's `run`, with the patch service at a closed port (an outage).
fn run_outage(f: &Fixture, args: &[&str]) -> (i32, String, String) {
    let mut cmd = common::hermetic::command(Path::new(env!("CARGO_BIN_EXE_socket-patch")));
    cmd.args(args).current_dir(&f.root);
    for var in ["VIRTUAL_ENV", "CONDA_PREFIX", "BUNDLE_PATH", "GEM_HOME"] {
        cmd.env_remove(var);
    }
    cmd.env("HOME", f.store.join("home"))
        .env("CARGO_HOME", f.store.join("cargo-home"))
        .env("GOMODCACHE", f.store.join("modcache"))
        .env("MAVEN_REPO_LOCAL", f.store.join("m2"))
        .env("NUGET_PACKAGES", f.store.join("nuget"));
    for (k, v) in &f.env {
        cmd.env(k, v);
    }
    let dead = "http://127.0.0.1:9";
    cmd.env("SOCKET_VENDOR_URL", dead)
        .env("SOCKET_API_URL", dead)
        .env("SOCKET_PROXY_URL", dead)
        .env("SOCKET_MAVEN_REGISTRY", dead);
    let out = cmd.output().expect("run socket-patch");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn preserve_state_then_vendor_during_an_outage() {
    for eco in fx::ALL {
        let f = vendored(eco);
        let wired = fx::masked_tree(&f.root);
        // control: the in-sync re-run during the outage
        let (code0, stdout0, _) = run_outage(&f, &["vendor", "--json"]);
        let (code, _, _) = f.run(&["rollback", "--preserve-state", "--yes", "--json"], &[]);
        assert_eq!(code, 0, "{eco}");
        let kept = fx::masked_tree(&f.root);
        let started = std::time::Instant::now();
        let (code, stdout, stderr) = run_outage(&f, &["vendor", "--json"]);
        let now = fx::masked_tree(&f.root);
        let back: Vec<String> = diff_trees(&wired, &now).into_iter().filter(|c| !c.ends_with("state.json")).collect();
        println!(
            "\n######## {eco}\n  in sync, service down: exit {code0} {}\n  after rollback --preserve-state, service down ({:.1}s): exit {code}\n    {}\n    stderr: {}\n    {}",
            summarize(&stdout0).replace('\n', " ").chars().take(260).collect::<String>(),
            started.elapsed().as_secs_f32(),
            summarize(&stdout).chars().take(900).collect::<String>(),
            stderr.trim().chars().take(300).collect::<String>().replace('\n', " | "),
            if back.is_empty() { "wired as before".to_string() } else if diff_trees(&kept, &now).is_empty() { "nothing written".to_string() } else { format!("differs from the vendored tree {back:?}") }
        );
    }
}

/// `STEPS` on a vendored fixture (`{ALPHA}`, `{BETA}`), then the tree against
/// the one before vendoring.
#[test]
fn undo_steps_vs_pristine() {
    let steps = std::env::var("STEPS").unwrap();
    let only = std::env::var("ECO").ok();
    for eco in fx::ALL {
        if let Some(o) = &only {
            if !o.split(',').any(|e| e == *eco) {
                continue;
            }
        }
        let fresh = Fixture::new(eco);
        let pristine = fx::masked_tree(&fresh.root);
        for line in steps.split(';') {
            let f = vendored(eco);
            let l = ledger(&f.root);
            let purl = |name: &str| l["entries"].as_object().unwrap().keys().find(|p| p.to_lowercase().contains(name)).cloned().unwrap();
            let (alpha, beta) = (purl("alpha"), purl("beta"));
            let mut codes = Vec::new();
            for cmd in line.split("&&") {
                let args: Vec<String> = cmd.split_whitespace().map(|a| a.replace("{ALPHA}", &alpha).replace("{BETA}", &beta)).collect();
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                let (code, stdout, stderr) = f.run(&args, &[]);
                codes.push(code);
                if std::env::var("DETAIL").is_ok() {
                    println!("  $ {}: exit {code} {} | {}", args.join(" "), summarize(&stdout).replace('\n', " ").chars().take(500).collect::<String>(), stderr.trim().chars().take(300).collect::<String>().replace('\n', " | "));
                }
            }
            let off: Vec<String> = diff_trees(&pristine, &fx::masked_tree(&f.root));
            println!("{eco} | {line} | exits {codes:?} | vs before vendoring: {}", if off.is_empty() { "identical".into() } else { format!("{off:?}").chars().take(300).collect::<String>() });
        }
    }
}

/// A relock: only the lock file goes back to what the tool wrote before
/// vendoring (the manifest-side wiring stays), then `vendor` offline.
#[test]
fn relock_then_offline_vendor() {
    let locks = ["package-lock.json", "pnpm-lock.yaml", "Cargo.lock", "go.sum", "Gemfile.lock", "composer.lock", "packages.lock.json", "pylock.toml", "requirements.txt"];
    println!("| fixture | lock put back | offline `vendor` | service down |");
    for eco in fx::ALL {
        let fresh = Fixture::new(eco);
        let mut cells = Vec::new();
        let mut put_back = Vec::new();
        for outage in [false, true] {
            let f = vendored(eco);
            let wired = fx::masked_tree(&f.root);
            put_back.clear();
            for (rel, bytes) in fresh.tree() {
                if locks.contains(&rel.as_str()) && std::fs::read(f.root.join(&rel)).ok().as_deref() != Some(&bytes[..]) {
                    std::fs::write(f.root.join(&rel), bytes).unwrap();
                    put_back.push(rel);
                }
            }
            let kept = fx::masked_tree(&f.root);
            let (code, stdout, _) = if outage { run_outage(&f, &["vendor", "--json"]) } else { f.run(&["vendor", "--json"], &[("SOCKET_OFFLINE", "true")]) };
            let v: Value = serde_json::from_str(&stdout).unwrap_or(Value::Null);
            let codes: BTreeSet<String> = v["events"].as_array().into_iter().flatten()
                .map(|e| format!("{}{}", e["action"].as_str().unwrap_or("?"), e["errorCode"].as_str().map(|c| format!(" `{c}`")).unwrap_or_default()))
                .collect();
            let now = fx::masked_tree(&f.root);
            let back: Vec<String> = diff_trees(&wired, &now).into_iter().filter(|c| !c.ends_with("state.json")).collect();
            cells.push(format!("exit {code}; {}; {}", codes.into_iter().collect::<Vec<_>>().join(", "),
                if back.is_empty() { "wired as before".to_string() } else if diff_trees(&kept, &now).is_empty() { "nothing written".to_string() } else { format!("differs {back:?}") }));
        }
        println!("| {eco} | {put_back:?} | {} | {} |", cells[0], cells[1]);
    }
}

/// The human transcript of the flow for the issue (`ECO`).
#[test]
fn transcript() {
    let eco = std::env::var("ECO").unwrap();
    let f = Fixture::new(&eco);
    let show = |label: &str, out: (i32, String, String)| {
        println!("$ {label}\n{}{}[exit {}]\n", out.1, out.2, out.0);
    };
    show("socket-patch vendor", f.run(&["vendor"], &[]));
    show("socket-patch rollback --preserve-state --yes", f.run(&["rollback", "--preserve-state", "--yes"], &[]));
    show("socket-patch vendor --check", f.run(&["vendor", "--check"], &[]));
    show("socket-patch vendor --offline", f.run(&["vendor"], &[("SOCKET_OFFLINE", "true")]));
    show("socket-patch vendor --vendor-url http://127.0.0.1:9", f.run(&["vendor", "--vendor-url", "http://127.0.0.1:9"], &[]));
    show("socket-patch vendor --verbose", f.run(&["vendor", "--verbose"], &[]));
    show("socket-patch vendor --check", f.run(&["vendor", "--check"], &[]));
}

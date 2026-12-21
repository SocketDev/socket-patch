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

#[test]
fn vendor_dir_deleted_then_each_command() {
    let only = std::env::var("ECO").ok();
    for eco in fx::ALL {
        if let Some(o) = &only {
            if o != eco {
                continue;
            }
        }
        println!("\n===== {eco}");
        let fresh = Fixture::new(eco);
        let pristine = fx::masked_tree(&fresh.root);
        for step in ["vendor --check", "rollback", "vendor --revert", "vendor; vendor --revert"] {
            let f = vendored(eco);
            std::fs::remove_dir_all(f.root.join(".socket/vendor")).unwrap();
            let broken = fx::masked_tree(&f.root);
            let (code, stdout, stderr) = match step {
                "vendor --check" => f.vendor(&["--check"], &[]),
                "rollback" => f.run(&["rollback", "--yes", "--json"], &[]),
                "vendor --revert" => f.vendor(&["--revert"], &[]),
                _ => f.vendor(&[], &[]),
            };
            println!(
                "  -- .socket/vendor deleted; {}: exit {code}\n      {}\n      stderr: {}\n      vs pristine: {:?}\n      changed by this command: {:?}",
                step.split(';').next().unwrap(),
                summarize(&stdout),
                stderr.trim().chars().take(400).collect::<String>().replace('\n', " | "),
                diff_trees(&pristine, &fx::masked_tree(&f.root)),
                diff_trees(&broken, &fx::masked_tree(&f.root)),
            );
            if step.contains(';') {
                let (code, stdout, stderr) = f.vendor(&["--check"], &[]);
                println!("     then vendor --check: exit {code} {}", summarize(&stdout).replace('\n', " "));
                let _ = stderr;
                let (code, stdout, stderr) = f.vendor(&["--revert"], &[]);
                println!(
                    "     then vendor --revert: exit {code}\n      {}\n      stderr: {}\n      vs pristine: {:?}\n      {}",
                    summarize(&stdout),
                    stderr.trim().chars().take(400).collect::<String>().replace('\n', " | "),
                    diff_trees(&pristine, &fx::masked_tree(&f.root)),
                    after(&f)
                );
            }
        }
    }
}

fn show(root: &Path, rel: &str) {
    match std::fs::read_to_string(root.join(rel)) {
        Ok(t) => println!("--- {rel}\n{t}"),
        Err(e) => println!("--- {rel}: {e}"),
    }
}

fn pom_records(root: &Path) {
    let l = ledger(root);
    for (purl, entry) in l["entries"].as_object().unwrap() {
        println!("  entry {purl} uuid={} flavor={}", entry["uuid"], entry["flavor"]);
        for rec in entry["wiring"].as_array().into_iter().flatten() {
            let file = rec["file"].as_str().unwrap_or("?");
            if !file.starts_with(".socket/") {
                println!("    {}", rec.to_string().chars().take(900).collect::<String>());
            }
        }
    }
}

#[test]
fn maven_detail() {
    let variant = std::env::var("VARIANT").unwrap_or_else(|_| "dir".into());
    let fresh = Fixture::new("maven");
    println!("===== pristine");
    show(&fresh.root, "pom.xml");
    let f = vendored("maven");
    println!("===== after the first vendor");
    show(&f.root, "pom.xml");
    show(&f.root, ".mvn/maven.config");
    pom_records(&f.root);
    match variant.as_str() {
        "dir" => std::fs::remove_dir_all(f.root.join(".socket/vendor")).unwrap(),
        "ledger" => std::fs::remove_file(f.root.join(LEDGER)).unwrap(),
        "socket" => {
            // the whole .socket but the fixture's offline inputs
            std::fs::remove_dir_all(f.root.join(".socket/vendor")).unwrap();
        }
        other => panic!("{other}"),
    }
    for step in [vec!["--check"], vec![], vec!["--check"]] {
        let (code, stdout, stderr) = f.vendor(&step, &[]);
        println!("===== vendor {step:?}: exit {code}\n{}\nstderr: {}", summarize(&stdout), stderr.trim());
    }
    pom_records(&f.root);
    show(&f.root, "pom.xml");
    let human = std::env::var("HUMAN").is_ok();
    let (code, stdout, stderr) = if human {
        f.run(&["rollback", "--yes"], &[])
    } else {
        f.vendor(&["--revert"], &[])
    };
    println!("===== undo: exit {code}\n{}\n{stdout}\nstderr: {}", summarize(&stdout), stderr.trim());
    show(&f.root, "pom.xml");
    show(&f.root, ".mvn/maven.config");
    println!("{}", after(&f));
    for step in [vec!["--check"], vec!["--revert"]] {
        let (code, stdout, stderr) = f.vendor(&step, &[]);
        println!("===== vendor {step:?}: exit {code}\n{}\nstderr: {}", summarize(&stdout), stderr.trim());
    }
}

fn mvn_list(root: &Path) -> String {
    let m2 = std::env::var("M2PROBE").expect("M2PROBE");
    let out_file = root.join("deps.txt");
    let _ = std::fs::remove_file(&out_file);
    let out = std::process::Command::new("mvn")
        .current_dir(root)
        .args(["-B", "-q", &format!("-Dmaven.repo.local={m2}"), "dependency:list", "-DoutputFile=deps.txt", "-Dsort=true"])
        .output()
        .expect("mvn");
    let listed = std::fs::read_to_string(&out_file).unwrap_or_default();
    let _ = std::fs::remove_file(&out_file);
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let errs: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("ERROR") || l.contains("WARN"))
        .take(4)
        .collect();
    let deps: Vec<&str> = listed.lines().filter(|l| l.contains("org.fx")).map(str::trim).collect();
    format!("mvn exit {:?}; resolved {deps:?}; {}", out.status.code(), errs.join(" | ").chars().take(700).collect::<String>())
}

fn human(f: &Fixture, args: &[&str]) {
    let (code, stdout, stderr) = f.run(args, &[]);
    println!(
        "$ socket-patch {}   -> exit {code}\n{}{}",
        args.join(" "),
        stdout.trim_end().lines().map(|l| format!("    {l}\n")).collect::<String>(),
        stderr.trim_end().lines().map(|l| format!("    (stderr) {l}\n")).collect::<String>()
    );
}

/// The Maven fixture without its sixty filler dependencies, so real Maven
/// can resolve the project.
fn real_maven() -> Fixture {
    let f = Fixture::new("maven");
    let pom = std::fs::read_to_string(f.root.join("pom.xml")).unwrap();
    let mut out = String::new();
    let mut skip = 0;
    let lines: Vec<&str> = pom.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "<dependency>" && lines.get(i + 1).is_some_and(|l| l.contains("org.filler")) {
            i += 5;
            skip += 1;
            continue;
        }
        out.push_str(lines[i]);
        out.push('\n');
        i += 1;
    }
    assert_eq!(skip, 60);
    std::fs::write(f.root.join("pom.xml"), out).unwrap();
    // the pristine jars where real Maven looks
    let m2 = std::env::var("M2PROBE").expect("M2PROBE");
    let status = std::process::Command::new("cp")
        .args(["-r", f.store.join("m2/org/fx").to_str().unwrap(), &format!("{m2}/org/")])
        .status()
        .unwrap();
    assert!(status.success());
    f
}

#[test]
fn maven_real_tool() {
    let variant = std::env::var("VARIANT").unwrap_or_else(|_| "dir".into());
    let f = real_maven();
    let pristine = fx::masked_tree(&f.root);
    println!("pristine: {}", mvn_list(&f.root));
    human(&f, &["vendor"]);
    println!("vendored: {}", mvn_list(&f.root));
    match variant.as_str() {
        "dir" => std::fs::remove_dir_all(f.root.join(".socket/vendor")).unwrap(),
        "socket" => {
            std::fs::remove_dir_all(f.root.join(".socket/vendor")).unwrap();
        }
        "ledger" => std::fs::remove_file(f.root.join(LEDGER)).unwrap(),
        "entry" => {
            // a merge that kept one side of state.json: alpha's entry is gone
            let mut l = ledger(&f.root);
            let entries = l["entries"].as_object_mut().unwrap();
            let purl = entries.keys().find(|p| p.contains("alpha")).unwrap().clone();
            entries.remove(&purl);
            std::fs::write(f.root.join(LEDGER), serde_json::to_vec_pretty(&l).unwrap()).unwrap();
        }
        other => panic!("{other}"),
    }
    println!("== {variant} deleted: {}", mvn_list(&f.root));
    human(&f, &["vendor", "--check"]);
    human(&f, &["vendor", "--revert", "--dry-run"]);
    human(&f, &["rollback", "--yes", "--dry-run"]);
    // the same without the fixture's offline manifest (a v5 scan keeps none)
    let aside = f.store.join("aside");
    std::fs::create_dir_all(&aside).unwrap();
    std::fs::rename(f.root.join(".socket/manifest.json"), aside.join("manifest.json")).unwrap();
    std::fs::rename(f.root.join(".socket/blobs"), aside.join("blobs")).unwrap();
    println!("---- no manifest");
    human(&f, &["vendor", "--check"]);
    human(&f, &["vendor", "--revert", "--dry-run"]);
    human(&f, &["rollback", "--yes", "--dry-run"]);
    human(&f, &["list"]);
    human(&f, &["vex", "--product", "pkg:maven/com.example/app@1.0.0"]);
    human(&f, &["repair", "--dry-run"]);
    if std::env::var("WET_ROLLBACK").is_ok() {
        human(&f, &["rollback", "--yes"]);
        println!("after the manifest-free rollback: {}", mvn_list(&f.root));
        println!("vs pristine: {:?}", diff_trees(&pristine, &fx::masked_tree(&f.root)));
        show(&f.root, "pom.xml");
    }
    println!("---- manifest back");
    std::fs::create_dir_all(f.root.join(".socket")).unwrap();
    std::fs::rename(aside.join("manifest.json"), f.root.join(".socket/manifest.json")).unwrap();
    std::fs::rename(aside.join("blobs"), f.root.join(".socket/blobs")).unwrap();
    show(&f.root, "pom.xml");
    human(&f, &["vendor"]);
    show(&f.root, "pom.xml");
    println!("re-vendored: {}", mvn_list(&f.root));
    human(&f, &["vendor", "--check"]);
    let undo: Vec<String> = std::env::var("UNDO")
        .unwrap_or_else(|_| "vendor --revert".into())
        .split(' ')
        .map(str::to_string)
        .collect();
    let undo: Vec<&str> = undo.iter().map(String::as_str).collect();
    human(&f, &undo);
    println!("after the undo: {}", mvn_list(&f.root));
    println!("vs pristine: {:?}", diff_trees(&pristine, &fx::masked_tree(&f.root)));
    show(&f.root, "pom.xml");
    show(&f.root, ".mvn/maven.config");
    human(&f, &["vendor", "--revert"]);
    human(&f, &["vendor", "--check"]);
    human(&f, &["rollback", "--yes"]);
    println!("vs pristine: {:?}", diff_trees(&pristine, &fx::masked_tree(&f.root)));
}

#[test]
fn one_ledger_entry_dropped() {
    let only = std::env::var("ECO").ok();
    for eco in fx::ALL {
        if let Some(o) = &only {
            if o != eco {
                continue;
            }
        }
        println!("\n===== {eco}");
        for step in ["vendor --check", "rollback --yes", "vendor --revert", "vendor"] {
            let f = vendored(eco);
            let mut l = ledger(&f.root);
            let entries = l["entries"].as_object_mut().unwrap();
            let purl = entries
                .keys()
                .find(|p| p.to_lowercase().contains("alpha"))
                .unwrap()
                .clone();
            entries.remove(&purl);
            std::fs::write(f.root.join(LEDGER), serde_json::to_vec_pretty(&l).unwrap()).unwrap();
            let before = fx::masked_tree(&f.root);
            let aside = f.store.join("aside");
            if step != "vendor" {
                std::fs::create_dir_all(&aside).unwrap();
                std::fs::rename(f.root.join(".socket/manifest.json"), aside.join("manifest.json")).unwrap();
                std::fs::rename(f.root.join(".socket/blobs"), aside.join("blobs")).unwrap();
            }
            let (code, stdout, stderr) = match step {
                "vendor --check" => f.vendor(&["--check"], &[]),
                "rollback --yes" => f.run(&["rollback", "--yes", "--json"], &[]),
                "vendor --revert" => f.vendor(&["--revert"], &[]),
                _ => f.vendor(&[], &[]),
            };
            let now = fx::masked_tree(&f.root);
            let changed: Vec<String> = diff_trees(&before, &now)
                .into_iter()
                .filter(|c| !c.contains(".socket/manifest.json") && !c.contains(".socket/blobs"))
                .map(|c| if c.len() > 70 { format!("{}…", &c[..70]) } else { c })
                .collect();
            println!(
                "  -- alpha's entry dropped; {step}: exit {code}\n      {}\n      stderr: {}\n      changed: {:?}\n      {}",
                summarize(&stdout),
                stderr.trim().chars().take(300).collect::<String>().replace('\n', " | "),
                changed,
                after(&f)
            );
        }
    }
}

/// One Maven ledger entry dropped, then each of `STEPS` (`;`-separated
/// command lines) in a fresh project; `M:` keeps the offline manifest.
#[test]
fn maven_entry_dropped_steps() {
    let steps = std::env::var("STEPS").unwrap();
    for step in steps.split(';') {
        let (keep_manifest, line) = match step.strip_prefix("M:") {
            Some(rest) => (true, rest),
            None => (false, step),
        };
        let f = real_maven();
        let (code, _, stderr) = f.vendor(&[], &[]);
        assert_eq!(code, 0, "{stderr}");
        let mut l = ledger(&f.root);
        let entries = l["entries"].as_object_mut().unwrap();
        let purl = entries.keys().find(|p| p.contains("alpha")).unwrap().clone();
        entries.remove(&purl);
        std::fs::write(f.root.join(LEDGER), serde_json::to_vec_pretty(&l).unwrap()).unwrap();
        if !keep_manifest {
            std::fs::remove_file(f.root.join(".socket/manifest.json")).unwrap();
            std::fs::remove_dir_all(f.root.join(".socket/blobs")).unwrap();
        }
        let before = fx::masked_tree(&f.root);
        println!("\n######## {step}\nbefore: {}", mvn_list(&f.root));
        for cmd in line.split("&&") {
            let args: Vec<&str> = cmd.split_whitespace().collect();
            human(&f, &args);
        }
        println!("after: {}", mvn_list(&f.root));
        println!("changed: {:?}", diff_trees(&before, &fx::masked_tree(&f.root)));
        println!("{}", after(&f));
    }
}

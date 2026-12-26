//! Scratch (never committed): every vendored fixture through agent mode and
//! vendored mode with TMPDIR on an overlay mount, where SCRATCH_SEAL (a
//! command) turns what is on the mount into a lower layer: once after the
//! fixture is built, and with SCRATCH_SEAL_EACH after every step.
#[path = "common/mod.rs"]
mod common;
#[path = "vendor_ecosystem_fixtures/mod.rs"]
mod fx;

use fx::Fixture;
use std::path::Path;

/// Append a byte to every regular file under the vendored copies (not the
/// ledger or a marker at the top).
fn tamper(dir: &Path) -> usize {
    let mut n = 0;
    let Ok(rd) = std::fs::read_dir(dir) else { return 0 };
    for e in rd {
        let e = e.unwrap();
        let p = e.path();
        let ft = e.file_type().unwrap();
        if ft.is_dir() {
            n += tamper(&p);
        } else if ft.is_file() && p.file_name().unwrap() != "state.json" {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
            f.write_all(b"\n").unwrap();
            n += 1;
        }
    }
    n
}

fn seal(what: &str) {
    if let Ok(cmd) = std::env::var("SCRATCH_SEAL") {
        let st = std::process::Command::new("sh").arg("-c").arg(&cmd).status().unwrap();
        assert!(st.success(), "seal failed after {what}");
    }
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


#[test]
#[ignore]
fn scratch_sweep() {
    let only = std::env::var("SCRATCH_ECO").ok();
    let only_mode = std::env::var("SCRATCH_MODE").ok();
    let each = std::env::var("SCRATCH_SEAL_EACH").is_ok();
    let show = std::env::var("SCRATCH_SHOW").is_ok();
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
                    vec!["apply", "--offline", "--json"],
                    vec!["rollback", "--offline", "--json", "--yes"],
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
                    vec!["vendor", "--json"],
                    vec!["vendor", "--check", "--json"],
                    vec!["rollback", "--offline", "--json", "--yes"],
                    vec!["vendor", "--check", "--json"],
                ],
            ),
            (
                "tampered",
                vec![
                    vec!["vendor", "--json"],
                    vec!["TAMPER"],
                    vec!["vendor", "--check", "--json"],
                    vec!["vendor", "--json"],
                    vec!["vendor", "--check", "--json"],
                    vec!["TAMPER"],
                    vec!["repair", "--offline", "--json"],
                    vec!["vendor", "--check", "--json"],
                    vec!["vendor", "--revert", "--json"],
                ],
            ),
        ] {
            if only_mode.as_deref().is_some_and(|o| o != mode) {
                continue;
            }
            let f = Fixture::new(eco);
            seal("fixture");
            println!("{eco} {mode} start: project {} | store {}", tree_digest(&f.root), tree_digest(&f.store));
            for args in steps {
                if args == ["TAMPER"] {
                    let n = tamper(&f.root.join(".socket/vendor"));
                    println!("{eco} {mode} [tampered {n} files]");
                    if each {
                        seal("tamper");
                    }
                    continue;
                }
                let (code, out, err) = f.run(&args, &[]);
                println!(
                    "{eco} {mode} [{}] exit={code} {} | project {} | store {}",
                    args.join(" "),
                    sorted_brief(&out),
                    tree_digest(&f.root),
                    tree_digest(&f.store)
                );
                if show {
                    println!("--- stdout\n{out}\n--- stderr\n{err}\n---");
                }
                if each {
                    seal(&args.join(" "));
                }
            }
            if std::env::var("SCRATCH_KEEP").is_ok() {
                println!("kept {}", f.root.display());
                std::mem::forget(f);
            }
        }
    }
}

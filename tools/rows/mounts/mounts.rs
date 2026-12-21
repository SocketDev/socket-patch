// Scratch (never committed): append to a copy of `../kept/fixtures.rs` at
// `crates/socket-patch-cli/tests/zz_scratch_kept.rs`. Needs root: it calls
// `mount`. See README.md.

// ───────────────────────── mounts (12-21 11Z) ─────────────────────────

struct Mounts(Vec<std::path::PathBuf>);

fn sh(args: &[&str]) {
    let out = std::process::Command::new(args[0]).args(&args[1..]).output().unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

impl Mounts {
    fn new() -> Mounts {
        Mounts(Vec::new())
    }
    /// A bind mount of `dir` on itself, remounted read-only: every write
    /// below it fails with EROFS, for root too.
    fn ro(&mut self, dir: &Path) {
        let d = dir.to_str().unwrap();
        sh(&["mount", "--bind", d, d]);
        self.0.push(dir.to_path_buf());
        sh(&["mount", "-o", "remount,ro,bind", d]);
    }
    /// A tmpfs mounted over `dir`, holding what `dir` held.
    fn tmpfs_over(&mut self, dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        let d = dir.to_str().unwrap();
        let side = format!("{}.side", d.trim_end_matches('/'));
        sh(&["cp", "-a", d, &side]);
        sh(&["mount", "-t", "tmpfs", "-o", "size=512m", "tmpfs", d]);
        self.0.push(dir.to_path_buf());
        sh(&["cp", "-a", &format!("{side}/."), &format!("{d}/")]);
        sh(&["rm", "-rf", &side]);
    }
    /// An empty tmpfs at `dir`.
    fn tmpfs(&mut self, dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        sh(&["mount", "-t", "tmpfs", "-o", "size=512m", "tmpfs", dir.to_str().unwrap()]);
        self.0.push(dir.to_path_buf());
    }
}

impl Drop for Mounts {
    fn drop(&mut self) {
        for d in self.0.iter().rev() {
            let _ = std::process::Command::new("umount").arg("-l").arg(d).status();
        }
    }
}

fn norm(text: &str, f: &Fixture) -> String {
    let tmp = f.root.parent().unwrap().to_string_lossy().to_string();
    text.replace(&tmp, "<TMP>")
}

fn first_lines(text: &str, n: usize) -> String {
    text.trim().lines().take(n).map(|l| l.chars().take(300).collect::<String>()).collect::<Vec<_>>().join(" | ")
}

/// `CMDS` (`;` between rows) on a fixture (`STATE=vendored|tampered|deleted|
/// agent|fresh`), once writable and once with the project (`RO=root`), the
/// project and the store with HOME (`RO=all`) or those and `TMPDIR`
/// (`RO=tmp`) on a read-only mount. `{ALPHA}` is the purl, `{OUT}` a
/// writable path outside the project.
#[test]
fn read_only_mount() {
    let only = std::env::var("ECO").ok();
    let state = std::env::var("STATE").unwrap_or_else(|_| "vendored".into());
    let ro = std::env::var("RO").unwrap_or_else(|_| "root".into());
    let cmds = std::env::var("CMDS").unwrap_or_else(|_| "vendor --check --json;vendor --dry-run --json;list --json;apply --check --json;repair --dry-run --json".into());
    let detail = std::env::var("DETAIL").is_ok();
    for eco in fx::ALL {
        if let Some(o) = &only {
            if !o.split(',').any(|e| e == *eco) {
                continue;
            }
        }
        println!("\n######## {eco} (state {state}, read-only: {ro})");
        for cmd in cmds.split(';') {
            let cmd = cmd.trim();
            let make = || match state.as_str() {
                "vendored" => vendored(eco),
                "tampered" => {
                    let f = vendored(eco);
                    corrupt_alpha_artifact(&f);
                    f
                }
                "deleted" => {
                    let f = vendored(eco);
                    delete_alpha_artifact(&f);
                    f
                }
                "agent" => {
                    let f = Fixture::new(eco);
                    // what an offline rollback reads
                    for p in &f.patches {
                        std::fs::write(f.root.join(".socket/blobs").join(common::git_sha256(&p.before)), &p.before).unwrap();
                    }
                    let (code, out, err) = f.run(&["apply", "--offline", "--json"], &[]);
                    if code != 0 {
                        println!("    (agent apply exit {code}: {} {})", codes(&out), err.trim().chars().take(200).collect::<String>());
                    }
                    f
                }
                _ => Fixture::new(eco),
            };
            let alpha = |f: &Fixture| f.patches.iter().find(|p| p.purl.to_lowercase().contains("alpha")).map(|p| p.purl.clone()).unwrap_or_default();
            // control
            let c = make();
            let args_c: Vec<String> = cmd.split_whitespace().map(|a| a.replace("{ALPHA}", &alpha(&c)).replace("{OUT}", c.store.join("out.json").to_str().unwrap())).collect();
            let args_c: Vec<&str> = args_c.iter().map(String::as_str).collect();
            let before = c.tree();
            let (cc, cout, cerr) = c.run(&args_c, &[]);
            let after_c = c.tree();
            let wrote: Vec<String> = {
                let a: Vec<(String, String)> = before.iter().map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).to_string())).collect();
                let b: Vec<(String, String)> = after_c.iter().map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).to_string())).collect();
                diff_trees(&a, &b)
            };
            // read-only
            let f = make();
            let args_f: Vec<String> = cmd.split_whitespace().map(|a| a.replace("{ALPHA}", &alpha(&f)).replace("{OUT}", f.store.join("out.json").to_str().unwrap())).collect();
            let args_f: Vec<&str> = args_f.iter().map(String::as_str).collect();
            let rotmp = f.root.parent().unwrap().join("rotmp");
            std::fs::create_dir_all(&rotmp).unwrap();
            std::fs::create_dir_all(f.store.join("home")).unwrap();
            let mut m = Mounts::new();
            if ro == "installed" {
                for d in installed_dirs(&f) {
                    m.ro(&d);
                }
            } else {
                m.ro(&f.root);
            }
            let before_f = f.tree();
            let mut env: Vec<(&str, &str)> = Vec::new();
            if ro == "all" || ro == "tmp" {
                m.ro(&f.store);
            }
            if ro == "tmp" {
                m.ro(&rotmp);
                env.push(("TMPDIR", rotmp.to_str().unwrap()));
            }
            let (rc, rout, rerr) = f.run(&args_f, &env);
            let mut then_ro = String::new();
            if let Ok(then) = std::env::var("THEN_RO") {
                for t in then.split(';').map(str::trim).filter(|t| !t.is_empty()) {
                    let a: Vec<String> = t.split_whitespace().map(|a| a.replace("{ALPHA}", &alpha(&f))).collect();
                    let a: Vec<&str> = a.iter().map(String::as_str).collect();
                    let (c3, o3, e3) = f.run(&a, &env);
                    then_ro.push_str(&format!("\n      still read-only, `{t}`: exit {c3} {}", norm(&row_digest(&o3, &e3), &f)));
                }
            }
            drop(m);
            let after_f = f.tree();
            let ro_wrote: Vec<String> = {
                let a: Vec<(String, String)> = before_f.iter().map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).to_string())).collect();
                let b: Vec<(String, String)> = after_f.iter().map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).to_string())).collect();
                diff_trees(&a, &b)
            };
            let mut then_rw = String::new();
            if let Ok(then) = std::env::var("THEN") {
                for t in then.split(';').map(str::trim).filter(|t| !t.is_empty()) {
                    let a: Vec<String> = t.split_whitespace().map(|a| a.replace("{ALPHA}", &alpha(&f))).collect();
                    let a: Vec<&str> = a.iter().map(String::as_str).collect();
                    let (c3, o3, e3) = f.run(&a, &[]);
                    then_rw.push_str(&format!("\n      writable again, `{t}`: exit {c3} {}", norm(&row_digest(&o3, &e3), &f)));
                }
                let end: Vec<(String, String)> = f.tree().iter().map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).to_string())).collect();
                let goal: Vec<(String, String)> = after_c.iter().map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).to_string())).collect();
                let d: Vec<String> = diff_trees(&goal, &end).into_iter().filter(|l| !l.contains("state.json")).collect();
                then_rw.push_str(&format!("\n      tree against the writable run's: {}", if d.is_empty() { "same".to_string() } else { short(d) }));
            }
            // Events keep their order here, and two packages can swap between
            // runs: read a DIFFERENT row before believing it.
            let digest = |out: &str, err: &str| -> String {
                let v: Value = serde_json::from_str(out).unwrap_or(Value::Null);
                if v["statements"].is_array() {
                    let mut st: Vec<String> = v["statements"].as_array().unwrap().iter().map(|s| format!("{}={}{}", s["vulnerability"]["name"].as_str().unwrap_or("?"), s["status"].as_str().unwrap_or("?"), s["products"].as_array().map(|p| format!("x{}", p.len())).unwrap_or_default())).collect();
                    st.sort();
                    format!("vex {} statement(s) [{}]", st.len(), st.join(", "))
                } else if v["events"].is_array() || v["status"].is_string() {
                    format!("{}{}{}", codes(out), v["error"]["code"].as_str().map(|c| format!(" error `{c}`")).unwrap_or_default(), v["warnings"].as_array().map(|w| format!(" warnings {:?}", w.iter().map(|x| x["code"].as_str().unwrap_or("?").to_string()).collect::<Vec<_>>())).unwrap_or_default())
                } else {
                    format!("stdout {:?} stderr {:?}", out.trim().chars().take(200).collect::<String>(), err.trim().chars().take(300).collect::<String>())
                }
            };
            let dc = norm(&digest(&cout, &cerr), &c);
            let dr = norm(&digest(&rout, &rerr), &f);
            let same = cc == rc && dc == dr;
            if same {
                println!("  $ {cmd:<44} same: exit {cc} {dc}{}", if wrote.is_empty() { String::new() } else { format!("  (writable run WROTE {})", short(wrote.clone())) });
            } else {
                println!("  $ {cmd:<44} DIFFERENT\n      writable:  exit {cc} {dc}{}\n      read-only: exit {rc} {dr}", if wrote.is_empty() { String::new() } else { format!("  (WROTE {})", short(wrote.clone())) });
            }
            if !ro_wrote.is_empty() {
                println!("      the read-only run WROTE {}", short(ro_wrote.clone()));
            }
            if !then_ro.is_empty() || !then_rw.is_empty() {
                println!("{}{}", then_ro.trim_start_matches('\n'), then_rw);
            }
            if detail {
                println!("      writable stdout: {}\n      writable stderr: {}\n      read-only stdout: {}\n      read-only stderr: {}", first_lines(&norm(&cout, &c), 40).chars().take(1500).collect::<String>(), first_lines(&norm(&cerr, &c), 12), first_lines(&norm(&rout, &f), 40).chars().take(1500).collect::<String>(), first_lines(&norm(&rerr, &f), 12));
            } else if !same {
                println!("      read-only stderr: {}\n      read-only error: {}", first_lines(&norm(&rerr, &f), 4), serde_json::from_str::<Value>(&rout).ok().map(|v| v["error"].to_string()).unwrap_or_default().chars().take(400).collect::<String>());
            }
        }
    }
}

/// `STEPS` (`;` between sequences, `&&` between commands; `DEL` deletes
/// alpha's artifact, `OFF:` runs offline) on a fresh fixture per layout:
/// `one` (the control), `tmpdir` (TMPDIR on a tmpfs), `proj` (the project
/// on a tmpfs), `store` (the caches and HOME on a tmpfs), `socket`
/// (`.socket/` a tmpfs mount), `installed` (node_modules, .venv, vendor a
/// tmpfs mount each).
#[test]
fn second_filesystem() {
    let only = std::env::var("ECO").ok();
    let layouts = std::env::var("LAYOUT").unwrap_or_else(|_| "one,tmpdir,proj,store,socket,installed".into());
    let steps = std::env::var("STEPS").unwrap_or_else(|_| "vendor --json && vendor --check --json && vendor --json && vendor --revert --json;vendor --json && rollback --yes --json;vendor --json && DEL && vendor --json && vendor --check --json;vendor --json && DEL && repair --json && vendor --check --json && remove {ALPHA} --yes --json".into());
    let show = std::env::var("DETAIL").is_ok();
    for eco in fx::ALL {
        if let Some(o) = &only {
            if !o.split(',').any(|e| e == *eco) {
                continue;
            }
        }
        println!("\n######## {eco}");
        for seq in steps.split(';') {
            let seq = seq.trim();
            println!("  ## {seq}");
            let mut control: Option<(Vec<(i32, String)>, Vec<(String, String)>)> = None;
            for layout in layouts.split(',') {
                let f = Fixture::new(eco);
                let alpha = f.patches.iter().find(|p| p.purl.to_lowercase().contains("alpha")).map(|p| p.purl.clone()).unwrap_or_default();
                let beta = f.patches.iter().find(|p| p.purl.to_lowercase().contains("beta")).map(|p| p.purl.clone()).unwrap_or_default();
                let mut m = Mounts::new();
                let tmpdir = f.root.parent().unwrap().join("tmpfs-tmp");
                let mut env: Vec<(&str, &str)> = Vec::new();
                match layout {
                    "one" => {}
                    "tmpdir" => {
                        m.tmpfs(&tmpdir);
                        env.push(("TMPDIR", tmpdir.to_str().unwrap()));
                    }
                    "proj" => m.tmpfs_over(&f.root),
                    "store" => m.tmpfs_over(&f.store),
                    "socket" => m.tmpfs_over(&f.root.join(".socket")),
                    "installed" => {
                        for d in ["node_modules", ".venv", "vendor"] {
                            if f.root.join(d).is_dir() {
                                m.tmpfs_over(&f.root.join(d));
                            }
                        }
                    }
                    other => panic!("layout {other}"),
                }
                let mut results: Vec<(i32, String)> = Vec::new();
                for cmd in seq.split("&&") {
                    let cmd = cmd.trim();
                    if cmd == "DEL" {
                        let _ = delete_alpha_artifact(&f);
                        continue;
                    }
                    let (mut e, cmd): (Vec<(&str, &str)>, &str) = match cmd.strip_prefix("OFF:") {
                        Some(rest) => (vec![("SOCKET_OFFLINE", "true")], rest),
                        None => (vec![], cmd),
                    };
                    e.extend(env.iter().copied());
                    let args: Vec<String> = cmd.split_whitespace().map(|a| a.replace("{ALPHA}", &alpha).replace("{BETA}", &beta)).collect();
                    let args: Vec<&str> = args.iter().map(String::as_str).collect();
                    let (code, stdout, stderr) = f.run(&args, &e);
                    if show || code != 0 {
                        println!("      [{layout}] $ {}: exit {code}\n        {}\n        stderr: {}", args.join(" "), norm(&summarize(&stdout), &f).chars().take(1400).collect::<String>(), norm(&first_lines(&stderr, 8), &f));
                    }
                    results.push((code, codes(&stdout)));
                }
                let tree: Vec<(String, String)> = fx::masked_tree(&f.root).into_iter().map(|(k, v)| (k, norm(&v, &f))).collect();
                drop(m);
                match &control {
                    None => {
                        println!("    {layout:<10} {}", results.iter().map(|(c, s)| format!("exit {c} {s}")).collect::<Vec<_>>().join("  →  "));
                        control = Some((results, tree));
                    }
                    Some((cres, ctree)) => {
                        let same_res = *cres == results;
                        let d = diff_trees(ctree, &tree);
                        println!(
                            "    {layout:<10} {}{}",
                            if same_res { "results as the control".to_string() } else { format!("DIFFERENT: {}", results.iter().map(|(c, s)| format!("exit {c} {s}")).collect::<Vec<_>>().join("  →  ")) },
                            if d.is_empty() { "; tree as the control".to_string() } else { format!("; TREE DIFFERS {}", short(d)) }
                        );
                    }
                }
            }
        }
    }
}

/// A git work tree one directory above the project, `RULE` (default
/// `.socket/`) in its root `.gitignore`, an `origin` remote; the project
/// directory on the same filesystem (the control), on a tmpfs mounted over
/// it, and on that tmpfs with `GIT_DISCOVERY_ACROSS_FILESYSTEM=1`. Prints
/// what git answers from the project, what `vendor` does, the product
/// `vex` detects and what `git add -A` at the top would stage.
#[test]
fn gitignore_probe_across_a_mount() {
    let only = std::env::var("ECO").ok();
    let rule = std::env::var("RULE").unwrap_or_else(|_| ".socket/".into());
    for eco in fx::ALL {
        if let Some(o) = &only {
            if !o.split(',').any(|e| e == *eco) {
                continue;
            }
        }
        println!("\n######## {eco} (rule {rule:?})");
        for row in ["one filesystem", "project on a mount", "mount + GIT_DISCOVERY_ACROSS_FILESYSTEM"] {
            let f = Fixture::new(eco);
            let top = f.root.parent().unwrap().to_path_buf();
            let clean_env: [(&str, &str); 2] = [("GIT_CONFIG_GLOBAL", "/dev/null"), ("GIT_CONFIG_SYSTEM", "/dev/null")];
            let ok = std::process::Command::new("git").arg("-C").arg(&top).args(["init", "-q"]).envs(clean_env).env_remove("GIT_DIR").status().unwrap().success();
            assert!(ok);
            std::fs::write(top.join(".gitignore"), format!("{rule}\n")).unwrap();
            let mut m = Mounts::new();
            if row != "one filesystem" {
                m.tmpfs_over(&f.root);
            }
            let env: Vec<(&str, &str)> = if row.contains("GIT_DISCOVERY") { vec![("GIT_DISCOVERY_ACROSS_FILESYSTEM", "1")] } else { vec![] };
            let probe = std::process::Command::new("git").arg("-C").arg(&f.root).args(["rev-parse", "--is-inside-work-tree"]).envs(clean_env).envs(env.iter().copied()).output().unwrap();
            let (code, stdout, _stderr) = f.run(&["vendor", "--json"], &env);
            let artifacts = artifact_files(&f);
            let _ = std::process::Command::new("git").arg("-C").arg(&top).args(["remote", "add", "origin", "https://github.com/example-org/example-repo.git"]).envs(clean_env).status();
            let (vcode, vout, _verr) = f.run(&["vex", "--no-verify", "--doc-id", "urn:uuid:x"], &env);
            let vdoc: Value = serde_json::from_str(&vout).unwrap_or(Value::Null);
            let staged = std::process::Command::new("git").arg("-C").arg(&top).args(["add", "-A", "--dry-run"]).envs(clean_env).output().unwrap();
            let staged = String::from_utf8_lossy(&staged.stdout).to_string();
            let would_commit = staged.lines().filter(|l| l.contains(".socket/vendor/")).count();
            let wired = staged.lines().filter(|l| l.contains("proj/") && !l.contains(".socket/")).count();
            println!(
                "  {row:<40} git rev-parse: exit {} {:?}\n      vendor: exit {code} {}  artifacts written: {}; `git add -A` at the top would stage {} of them and {} other project files\n      vex: exit {vcode} product {}",
                probe.status.code().unwrap_or(-1),
                format!("{}{}", String::from_utf8_lossy(&probe.stdout).trim(), String::from_utf8_lossy(&probe.stderr).trim().chars().take(90).collect::<String>()),
                codes(&stdout),
                artifacts.len(),
                would_commit,
                wired,
                vdoc["statements"][0]["products"][0]["@id"],
            );
            drop(m);
        }
    }
}

// ───────────────────────── a full disk (12-21 11Z) ─────────────────────────

type Tree = Vec<(String, String)>;

fn snap(f: &Fixture, with_store: bool) -> Tree {
    let mut t: Tree = fx::masked_tree(&f.root).into_iter().map(|(k, v)| (k, norm(&v, f))).collect();
    if with_store {
        for (k, v) in fx::masked_tree(&f.store) {
            if k.starts_with("home/") || k.starts_with("tmp/") {
                continue;
            }
            t.push((format!("<store>/{k}"), norm(&v, f)));
        }
    }
    t.sort();
    t
}

fn used_bytes(dir: &Path) -> u64 {
    let out = std::process::Command::new("df").args(["--output=used", "-B1"]).arg(dir).output().unwrap();
    String::from_utf8_lossy(&out.stdout).lines().nth(1).unwrap().trim().parse().unwrap()
}

fn resize(dir: &Path, bytes: u64) -> bool {
    std::process::Command::new("mount").args(["-o", &format!("remount,size={bytes}")]).arg(dir).output().unwrap().status.success()
}

/// Files outside `.socket/` that are neither as before the command nor as
/// the finished command leaves them. A run that finishes one package and
/// fails the other shows up here too (the honest partial state): read the
/// row's events before calling it torn.
fn torn(before: &Tree, done: &Tree, now: &Tree) -> Vec<String> {
    use std::collections::{BTreeMap, BTreeSet};
    let b: BTreeMap<_, _> = before.iter().cloned().collect();
    let d: BTreeMap<_, _> = done.iter().cloned().collect();
    let n: BTreeMap<_, _> = now.iter().cloned().collect();
    let keys: BTreeSet<&String> = b.keys().chain(d.keys()).chain(n.keys()).collect();
    let len = |v: Option<&String>| v.map(|s| s.len().to_string()).unwrap_or_else(|| "absent".into());
    let mut out = Vec::new();
    for k in keys {
        if k.starts_with(".socket/") {
            continue;
        }
        let (x, y, z) = (b.get(k), d.get(k), n.get(k));
        if z != x && z != y {
            out.push(format!("{k}: now {} bytes (before {}, finished {})", len(z), len(x), len(y)));
        }
    }
    out
}

/// `CMD` (default `vendor --json`) on a disk with K bytes free, K from
/// `START` (default 0) in steps of `STEP` pages until the command has
/// matched the control three times (or `MAXSTEPS`, default 120). `PRE`
/// (`;` between commands) runs first with room; `BEFORE_BLOBS=1` adds the
/// before-blobs an agent `rollback` needs. `DISK=proj` (the project on the
/// small disk) or `all` (the project, the caches, HOME and TMPDIR). After
/// each run that did not match, the disk gets room again and the command
/// runs once more: it must finish the job. `THEN` (`;` between commands)
/// runs after that and the entries are listed against a never-vendored
/// project's. `VERBOSE`, `RAW`, `SHOWDIFF`, `DU` print more.
#[test]
fn full_disk() {
    let only = std::env::var("ECO").ok();
    let cmd = std::env::var("CMD").unwrap_or_else(|_| "vendor --json".into());
    let pre = std::env::var("PRE").unwrap_or_default();
    let disk = std::env::var("DISK").unwrap_or_else(|_| "proj".into());
    let step: u64 = std::env::var("STEP").ok().and_then(|s| s.parse().ok()).unwrap_or(1) * 4096;
    let max_steps: u64 = std::env::var("MAXSTEPS").ok().and_then(|s| s.parse().ok()).unwrap_or(120);
    let verbose = std::env::var("VERBOSE").is_ok();
    let with_store = disk == "all";
    let run_cmd = |f: &Fixture, line: &str, env: &[(&str, &str)]| -> (i32, String, String) {
        let alpha = f.patches.iter().find(|p| p.purl.to_lowercase().contains("alpha")).map(|p| p.purl.clone()).unwrap_or_default();
        let args: Vec<String> = line.split_whitespace().map(|a| a.replace("{ALPHA}", &alpha)).collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        f.run(&args, env)
    };
    let prepare = |f: &Fixture, env: &[(&str, &str)]| {
        if std::env::var("BEFORE_BLOBS").is_ok() {
            for p in &f.patches {
                std::fs::write(f.root.join(".socket/blobs").join(common::git_sha256(&p.before)), &p.before).unwrap();
            }
        }
        for p in pre.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            let (code, out, err) = run_cmd(f, p, env);
            assert_eq!(code, 0, "{p}: {out} {err}");
        }
    };
    for eco in fx::ALL {
        if let Some(o) = &only {
            if !o.split(',').any(|e| e == *eco) {
                continue;
            }
        }
        // The control: the command with room.
        let c = Fixture::new(eco);
        prepare(&c, &[]);
        let before = snap(&c, with_store);
        let (ccode, cout, _) = run_cmd(&c, &cmd, &[]);
        let done = snap(&c, with_store);
        let cdigest = codes(&cout);
        println!("\n######## {eco}: `{cmd}`{} on a full disk ({disk}); with room: exit {ccode} {cdigest}", if pre.is_empty() { String::new() } else { format!(" after `{pre}`") });
        let mut ok_streak = 0;
        let mut outcomes: std::collections::BTreeMap<String, u32> = Default::default();
        let mut findings = 0;
        let mut k: u64 = std::env::var("START").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        let mut steps = 0;
        while ok_streak < 3 && steps < max_steps {
            steps += 1;
            let f = Fixture::new(eco);
            let top = f.root.parent().unwrap().to_path_buf();
            let tmpdir = f.store.join("tmp");
            std::fs::create_dir_all(&tmpdir).unwrap();
            std::fs::create_dir_all(f.store.join("home")).unwrap();
            let mut m = Mounts::new();
            let mount = if with_store { top.clone() } else { f.root.clone() };
            m.tmpfs_over(&mount);
            let env: Vec<(&str, &str)> = if with_store { vec![("TMPDIR", tmpdir.to_str().unwrap())] } else { vec![] };
            prepare(&f, &env);
            let start = snap(&f, with_store);
            assert_eq!(start, before, "{eco}: the prepared tree differs from the control's");
            let used = used_bytes(&mount);
            assert!(resize(&mount, used + k), "shrink");
            let (code, out, err) = run_cmd(&f, &cmd, &env);
            if std::env::var("DU").is_ok() {
                let out = std::process::Command::new("sh").arg("-c").arg(format!("du -ak --apparent-size {0}/home {0}/tmp 2>/dev/null | sort -n | tail -12; df -k --output=used,avail {0} | tail -1", f.store.display())).output().unwrap();
                println!("---- du (kB) after the run at {k} free\n{}", norm(&String::from_utf8_lossy(&out.stdout), &f));
            }
            assert!(resize(&mount, 512 << 20), "grow");
            let now = snap(&f, with_store);
            let digest = codes(&out);
            if std::env::var("RAW").is_ok() {
                println!("---- raw stdout at {k} free\n{}\n---- raw stderr\n{}", norm(&out, &f), norm(&err, &f));
            }
            let v: Value = serde_json::from_str(&out).unwrap_or(Value::Null);
            let errcode = v["error"]["code"].as_str().unwrap_or("").to_string();
            let mut notes: Vec<String> = Vec::new();
            let matches_control = code == ccode && now == done;
            if code == 0 && !matches_control {
                notes.push(format!("EXIT 0 BUT THE TREE IS NOT THE FINISHED ONE: {}", short(diff_trees(&done, &now))));
            }
            let t = torn(&before, &done, &now);
            if !t.is_empty() && std::env::var("SHOWDIFF").is_ok() {
                use std::collections::BTreeMap;
                let b: BTreeMap<_, _> = before.iter().cloned().collect();
                let d: BTreeMap<_, _> = done.iter().cloned().collect();
                let n: BTreeMap<_, _> = now.iter().cloned().collect();
                println!("      changed against before: {:?}", diff_trees(&before, &now));
                println!("      differs from finished: {:?}", diff_trees(&done, &now));
                for line in &t {
                    let k = line.split(": now").next().unwrap().to_string();
                    println!("      ---- {k}\n        before:   {:?}\n        now:      {:?}\n        finished: {:?}", b.get(&k).map(|s| s.chars().take(500).collect::<String>()), n.get(&k).map(|s| s.chars().take(500).collect::<String>()), d.get(&k).map(|s| s.chars().take(500).collect::<String>()));
                }
            }
            if !t.is_empty() {
                notes.push(format!("TORN: {}", t.join("; ").chars().take(700).collect::<String>()));
            }
            let leftovers: Vec<String> = diff_trees(&before, &now).into_iter().filter(|d| d.contains(".socket")).collect();
            // With room again: the command once more must finish the job.
            let mut again = String::new();
            if !matches_control {
                let (code2, out2, err2) = run_cmd(&f, &cmd, &env);
                let now2 = snap(&f, with_store);
                if code2 != ccode || now2 != done {
                    if std::env::var("SHOWDIFF").is_ok() {
                        use std::collections::BTreeMap;
                        let d: BTreeMap<_, _> = done.iter().cloned().collect();
                        for (k, v) in &now2 {
                            if let Some(w) = d.get(k) {
                                if w != v {
                                    let a: Vec<&str> = w.lines().collect();
                                    let b: Vec<&str> = v.lines().collect();
                                    println!("      ---- {k}: finished (-) against this run (+)");
                                    for l in a.iter().filter(|l| !b.contains(l)) {
                                        println!("      - {}", l.chars().take(400).collect::<String>());
                                    }
                                    for l in b.iter().filter(|l| !a.contains(l)) {
                                        println!("      + {}", l.chars().take(400).collect::<String>());
                                    }
                                }
                            }
                        }
                    }
                    notes.push(format!(
                        "THE RERUN WITH ROOM DOES NOT FINISH: exit {code2} {} {}; tree vs finished: {}; stderr {}",
                        codes(&out2),
                        serde_json::from_str::<Value>(&out2).ok().map(|v| v["error"].to_string()).unwrap_or_default().chars().take(300).collect::<String>(),
                        short(diff_trees(&done, &now2)),
                        first_lines(&err2, 3)
                    ));
                } else {
                    again = format!("; rerun: exit {code2}, finished");
                }
                if let Ok(then) = std::env::var("THEN") {
                    for t in then.split(';').map(str::trim).filter(|t| !t.is_empty()) {
                        let (c3, o3, _) = run_cmd(&f, t, &env);
                        println!("      then `{t}`: exit {c3} {}", codes(&o3));
                    }
                    let listing = |root: &Path| -> Vec<String> {
                        let out = std::process::Command::new("find").arg(root).args(["-mindepth", "1", "-not", "-path", "*/.socket/blobs*", "-not", "-name", "manifest.json", "-printf", "%y %P\n"]).output().unwrap();
                        let mut l: Vec<String> = String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect();
                        l.sort();
                        l
                    };
                    let fresh = Fixture::new(eco);
                    let a = listing(&fresh.root);
                    let b = listing(&f.root);
                    println!("      entries a never-vendored project lacks: {:?}", b.iter().filter(|x| !a.contains(x)).collect::<Vec<_>>());
                    println!("      entries missing: {:?}", a.iter().filter(|x| !b.contains(x)).collect::<Vec<_>>());
                }
            }
            drop(m);
            let key = format!("exit {code} {}{}", if errcode.is_empty() { digest.clone() } else { format!("error `{errcode}`") }, if matches_control { " (as with room)" } else { "" });
            *outcomes.entry(key.clone()).or_default() += 1;
            if !notes.is_empty() || verbose {
                findings += notes.len();
                println!(
                    "  free {k:>7}: exit {code} {digest}{}{again}\n      error: {}\n      stderr: {}\n      left under .socket: {}{}",
                    if matches_control { " = control" } else { "" },
                    v["error"].to_string().chars().take(400).collect::<String>(),
                    norm(&first_lines(&err, 3), &f),
                    short(leftovers),
                    notes.iter().map(|n| format!("\n      !! {n}")).collect::<String>()
                );
            }
            if matches_control {
                ok_streak += 1;
            } else {
                ok_streak = 0;
            }
            k += step;
        }
        println!("  {steps} sizes, {} bytes free at the last; findings: {findings}", k - step);
        for (o, n) in &outcomes {
            println!("    {n:>3} x {}", o.chars().take(260).collect::<String>());
        }
    }
}


// ───────────────────────── a read-only installed tree (12-21 13Z) ─────────────────────────

/// Where a fixture's installed copies live: in the project (node_modules,
/// .venv, vendor) or in the store (the Cargo registry, the Go module cache,
/// the local Maven repository, the NuGet packages folder).
fn installed_dirs(f: &Fixture) -> Vec<std::path::PathBuf> {
    [f.root.join("node_modules"), f.root.join(".venv"), f.root.join("vendor"), f.store.join("cargo-home"), f.store.join("modcache"), f.store.join("m2"), f.store.join("nuget")]
        .into_iter()
        .filter(|d| d.is_dir())
        .collect()
}

fn row_digest(out: &str, err: &str) -> String {
    let v: Value = serde_json::from_str(out).unwrap_or(Value::Null);
    if v["statements"].is_array() {
        let mut st: Vec<String> = v["statements"].as_array().unwrap().iter().map(|s| format!("{}={}", s["vulnerability"]["name"].as_str().unwrap_or("?"), s["status"].as_str().unwrap_or("?"))).collect();
        st.sort();
        format!("vex {} statement(s) [{}]", st.len(), st.join(", "))
    } else if v["events"].is_array() || v["status"].is_string() {
        format!("{}{}{}", codes(out), v["error"]["code"].as_str().map(|c| format!(" error `{c}`: {}", v["error"]["message"].as_str().unwrap_or("").chars().take(200).collect::<String>())).unwrap_or_default(), v["warnings"].as_array().map(|w| format!(" warnings {:?}", w.iter().map(|x| x["code"].as_str().unwrap_or("?").to_string()).collect::<Vec<_>>())).unwrap_or_default())
    } else {
        format!("stdout {:?} stderr {:?}", out.trim().chars().take(200).collect::<String>(), err.trim().chars().take(300).collect::<String>())
    }
}

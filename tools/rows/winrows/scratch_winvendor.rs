
/// SCRATCH (never committed): each vendored ecosystem fixture, vendored by one build and checked
/// and reverted by the other or the same. `SCRATCH_WIN_BIN` runs the Windows build (winbin.py).
#[test]
#[ignore]
fn scratch_winvendor() {
    let win = std::env::var("SCRATCH_WIN_BIN").unwrap();
    let lin = env!("CARGO_BIN_EXE_socket-patch").to_string();
    let out_dir = PathBuf::from(std::env::var("SCRATCH_OUT").unwrap());
    let only = std::env::var("SCRATCH_ONLY").unwrap_or_default();
    let bin = |w: &str| if w == "win" { win.clone() } else { lin.clone() };
    let status = |s: &str| {
        serde_json::from_str::<serde_json::Value>(s)
            .ok()
            .and_then(|v| v["status"].as_str().map(str::to_string))
            .unwrap_or_else(|| "NOT-JSON".into())
    };
    for name in fx::ALL {
        if !only.is_empty() && !only.split(',').any(|o| o == *name) {
            continue;
        }
        let mut base: Option<Vec<(String, String)>> = None;
        for (writer, reader) in [("lin", "lin"), ("lin", "win"), ("win", "lin"), ("win", "win")] {
            let f = Fixture::new(name);
            let t0 = tree(&f.root);
            let (c1, o1, e1) = f.run_bin(&bin(writer), &["vendor", "--json"], &[]);
            let t1 = masked_tree(&f.root);
            let dump = out_dir.join(format!("{name}-{writer}-{reader}"));
            let _ = std::fs::remove_dir_all(&dump);
            for (rel, text) in &t1 {
                let p = dump.join(rel);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(p, text).unwrap();
            }
            std::fs::write(dump.join("__vendor.out"), format!("{o1}\n--- stderr\n{e1}")).unwrap();
            if base.is_none() {
                base = Some(t1.clone());
            }
            let b = base.as_ref().unwrap();
            let differs: Vec<&str> = {
                let mut names: Vec<&str> = t1.iter().chain(b.iter()).map(|(r, _)| r.as_str()).collect();
                names.sort();
                names.dedup();
                names
                    .into_iter()
                    .filter(|r| {
                        t1.iter().find(|(x, _)| x == r).map(|(_, t)| t) != b.iter().find(|(x, _)| x == r).map(|(_, t)| t)
                    })
                    .collect()
            };
            let (c2, o2, e2) = f.run_bin(&bin(reader), &["vendor", "--check", "--json"], &[]);
            let (c3, o3, _) = f.run_bin(&bin(reader), &["list", "--json"], &[]);
            let (c4, o4, e4) = f.run_bin(&bin(reader), &["vendor", "--revert", "--json"], &[]);
            std::fs::write(dump.join("__check.out"), format!("{o2}\n--- stderr\n{e2}")).unwrap();
            std::fs::write(dump.join("__revert.out"), format!("{o4}\n--- stderr\n{e4}")).unwrap();
            let t2 = tree(&f.root);
            let left: Vec<&str> = {
                let mut names: Vec<&str> = t2.iter().chain(t0.iter()).map(|(r, _)| r.as_str()).collect();
                names.sort();
                names.dedup();
                names
                    .into_iter()
                    .filter(|r| {
                        t2.iter().find(|(x, _)| x == r).map(|(_, t)| t) != t0.iter().find(|(x, _)| x == r).map(|(_, t)| t)
                    })
                    .collect()
            };
            let panic = [&e1, &e2, &e4].iter().any(|e| e.contains("panicked"));
            println!(
                "ROW {name:18} {writer} vendors, {reader} reads: vendor={c1} {} files={} {} | check={c2} {} | list={c3} {} | revert={c4} {} | {}{}",
                status(&o1),
                t1.len(),
                if differs.is_empty() { "same as lin".to_string() } else { format!("DIFFERS from lin: {differs:?}") },
                status(&o2),
                status(&o3),
                status(&o4),
                if left.is_empty() { "revert exact".to_string() } else { format!("REVERT LEFT: {left:?}") },
                if panic { " PANIC" } else { "" },
            );
        }
    }
}

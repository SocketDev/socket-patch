    // Scratch test (tools/rows/binlock/): every byte of every binary Bun lock fixture
    // mutated five ways, the lock cut at every offset, and every 4- and 8-byte field at a
    // 4-byte boundary set to edge values; each result through every entry point of the codec.
    //   ZZ_ONLY=<substring of a fixture path>   ZZ_STEP=<n> (every n-th offset, default 1)
    #[test]
    fn zz_corpus() {
        use std::collections::BTreeMap;
        use std::sync::Mutex;
        static SITE: Mutex<String> = Mutex::new(String::new());
        std::panic::set_hook(Box::new(|info| {
            let loc = info
                .location()
                .map(|l| format!("{}:{}", l.file(), l.line()))
                .unwrap_or_default();
            let msg = info
                .payload()
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| info.payload().downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            let cut: String = msg.chars().take(140).collect();
            *SITE.lock().unwrap() = format!("{loc} | {cut}");
        }));
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "lockb") {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut files = Vec::new();
        walk(&root, &mut files);
        files.sort();
        let only = std::env::var("ZZ_ONLY").ok();
        let step: usize = std::env::var("ZZ_STEP").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
        let exercise = |bytes: &[u8]| {
            let _ = read_config_version(&mut std::io::Cursor::new(bytes));
            let _ = BunLockb::parse_packages(bytes);
            let Ok(lock) = BunLockb::parse(bytes) else {
                return;
            };
            let _ = lock.validate_mutation();
            let _ = lock.normalized_flags();
            let _ = lock.demote_legacy_format();
            let _ = lock.workspace_paths();
            let _ = lock.bytes();
            let Ok(packages) = lock.packages() else {
                return;
            };
            let ids: Vec<usize> = packages.iter().map(|p| p.id).collect();
            let _ = lock.workspace_paths_reaching(&ids);
            for package in packages.iter().take(5) {
                let Ok(snapshot) = lock.snapshot(package.id) else {
                    continue;
                };
                let _ = lock.rewritten_snapshot(package.id);
                let _ = lock.matches_snapshot(package.id, &snapshot);
                let _ = lock.find_snapshot_id(package.id, &snapshot);
                let mut edited = lock.clone();
                if edited
                    .set_package(package.id, "https://example.test/corpus.tgz", &digest())
                    .is_ok()
                {
                    let _ = edited.validate_mutation();
                    let _ = BunLockb::parse_packages(&edited.bytes());
                    let _ = edited.rewritten_snapshot(package.id);
                    let _ = edited.restore(package.id, &snapshot);
                    let _ = edited.restore_toward(package.id, &snapshot, &Origin::of(&snapshot));
                }
                let mut edited = lock.clone();
                if edited
                    .set_registry_package(
                        package.id,
                        "9.9.9",
                        "https://registry.npmjs.org/x/-/x-9.9.9.tgz",
                        &digest(),
                    )
                    .is_ok()
                {
                    let _ = BunLockb::parse_packages(&edited.bytes());
                    let _ = edited.restore(package.id, &snapshot);
                }
            }
            if ids.len() >= 3 {
                let mut merged = lock.clone();
                let _ = merged.merge_packages(ids[1], &ids[2..3]);
                let _ = merged.validate_mutation();
                let _ = BunLockb::parse_packages(&merged.bytes());
            }
        };
        let mut sites: BTreeMap<String, (String, u64)> = BTreeMap::new();
        let mut runs = 0u64;
        let mut parsed = 0u64;
        for file in &files {
            let name = file.strip_prefix(&root).unwrap().display().to_string();
            if only.as_ref().is_some_and(|o| !name.contains(o.as_str())) {
                continue;
            }
            let orig = std::fs::read(file).unwrap();
            let mut try_one = |label: String, bytes: &[u8]| {
                runs += 1;
                if BunLockb::parse(bytes).is_ok() {
                    parsed += 1;
                }
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| exercise(bytes)));
                if result.is_err() {
                    let site = SITE.lock().unwrap().clone();
                    let entry = sites.entry(site).or_insert((format!("{name} {label}"), 0));
                    entry.1 += 1;
                }
            };
            try_one("as written".into(), &orig);
            for at in (0..orig.len()).step_by(step) {
                if at % 512 == 0 {
                    eprintln!("zz {name} at {at}/{}", orig.len());
                }
                let b = orig[at];
                for (label, nb) in [
                    ("xor1", b ^ 1),
                    ("xor80", b ^ 0x80),
                    ("zero", 0),
                    ("ff", 0xff),
                    ("inc", b.wrapping_add(1)),
                ] {
                    if nb == b {
                        continue;
                    }
                    let mut bytes = orig.clone();
                    bytes[at] = nb;
                    try_one(format!("{label}@{at}"), &bytes);
                }
                try_one(format!("cut@{at}"), &orig[..at]);
                if at % 4 == 0 {
                    let len = orig.len() as u64;
                    if at + 8 <= orig.len() {
                        for v in [0u64, 1, len - 1, len, len + 1, u32::MAX as u64, i64::MAX as u64, u64::MAX, u64::MAX - 15] {
                            let mut bytes = orig.clone();
                            bytes[at..at + 8].copy_from_slice(&v.to_le_bytes());
                            try_one(format!("u64={v:#x}@{at}"), &bytes);
                        }
                    }
                    if at + 4 <= orig.len() {
                        let cur = u32::from_le_bytes(orig[at..at + 4].try_into().unwrap());
                        for v in [0u32, 1, cur.wrapping_add(1), cur.wrapping_sub(1), cur | 0x8000_0000, 0x7fff_ffff, 0x8000_0000, u32::MAX - 1, u32::MAX] {
                            let mut bytes = orig.clone();
                            bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
                            try_one(format!("u32={v:#x}@{at}"), &bytes);
                        }
                    }
                }
            }
        }
        let _ = std::panic::take_hook();
        eprintln!("ZZ DONE fixtures {} runs {runs} parsed {parsed} sites {}", files.len(), sites.len());
        for (site, (first, count)) in &sites {
            eprintln!("ZZ SITE {count:>7}  {site}\n         first: {first}");
        }
    }
}

// A scratch probe for the end of `patch/pnpm_cargo/tests.rs` (never
// committed): what `main` does in the cases the surviving mutants of
// mutate2.py stand for. Run it with `--nocapture zz_probe_pnpm_cargo`.

/// The private copies beside the crate link (`.socket-patch-*`).
fn zz_copies(p: &Project) -> Vec<PathBuf> {
    let crates = p.link.parent().unwrap().parent().unwrap();
    let mut out: Vec<PathBuf> = fs::read_dir(crates)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(PREFIX))
        })
        .collect();
    out.sort();
    out
}

/// Apply once, then let "pnpm install" put its link back.
async fn zz_applied_then_reinstalled(p: &Project) -> PathBuf {
    let stage = Stage::prepare(KEY, &p.link, false).await.unwrap().unwrap();
    let copy = stage.source.clone();
    fs::write(copy.join("src/lib.rs"), "patched").unwrap();
    stage.publish().await.unwrap();
    assert_eq!(p.link.canonicalize().unwrap(), copy);
    crate::utils::fs::remove_link(&p.link).await.unwrap();
    symlink_dir(&p.slot, &p.link).unwrap();
    copy
}

/// Apply again, as the engine does after a reinstall; the copy the link
/// ends on.
async fn zz_reapply(p: &Project) -> PathBuf {
    let stage = Stage::prepare(KEY, &p.link, false).await.unwrap().unwrap();
    fs::write(stage.source.join("src/lib.rs"), "patched").unwrap();
    stage.publish().await.unwrap();
    p.link.canonicalize().unwrap()
}

#[tokio::test]
async fn zz_probe_pnpm_cargo() {
    // The control: an identical inactive copy is reused.
    let p = Project::new();
    let first = zz_applied_then_reinstalled(&p).await;
    let now = zz_reapply(&p).await;
    println!(
        "reapply, copy untouched:        reused={} copies={}",
        now == first,
        zz_copies(&p).len()
    );

    // Mutants 68 and 66: an inactive copy someone edited is left alone.
    for (what, edit) in [
        ("a file edited", 0),
        ("a file added", 1),
        ("a file deleted", 2),
        ("a mode changed", 3),
    ] {
        let p = Project::new();
        fs::write(p.slot.join("README"), "read me").unwrap();
        let first = zz_applied_then_reinstalled(&p).await;
        match edit {
            0 => fs::write(first.join("src/lib.rs"), "patched, and mine").unwrap(),
            1 => fs::write(first.join("extra"), "mine").unwrap(),
            2 => fs::remove_file(first.join("README")).unwrap(),
            _ => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(
                        first.join("README"),
                        fs::Permissions::from_mode(0o600),
                    )
                    .unwrap();
                }
            }
        }
        let before = fs::read_to_string(first.join("src/lib.rs")).unwrap();
        let now = zz_reapply(&p).await;
        println!(
            "reapply, {what:<22} reused={} copies={} edited copy kept as it was={} link reads {:?}",
            now == first,
            zz_copies(&p).len(),
            fs::read_to_string(first.join("src/lib.rs")).unwrap() == before,
            fs::read_to_string(p.link.join("src/lib.rs")).unwrap(),
        );
    }

    // Mutants 66 and 67 on the undo: a private copy that lost a file, or
    // whose file changed mode, is not pristine.
    for (what, edit) in [("a file deleted", 0), ("a mode changed", 1), ("untouched", 2)] {
        let p = Project::new();
        fs::write(p.slot.join("README"), "read me").unwrap();
        let stage = Stage::prepare(KEY, &p.link, false).await.unwrap().unwrap();
        let copy = stage.source.clone();
        stage.publish().await.unwrap();
        match edit {
            0 => fs::remove_file(copy.join("README")).unwrap(),
            1 => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(copy.join("README"), fs::Permissions::from_mode(0o600))
                        .unwrap();
                }
            }
            _ => {}
        }
        relink_if_pristine(KEY, &p.link).await;
        println!(
            "undo relink, {what:<18} relinked to the store={} copy kept={}",
            p.link.canonicalize().unwrap() == p.slot,
            copy.exists()
        );
    }

    // Mutant 65: something else beside `source` and `original`.
    let p = Project::new();
    let stage = Stage::prepare(KEY, &p.link, false).await.unwrap().unwrap();
    let copy = stage.source.clone();
    stage.publish().await.unwrap();
    fs::write(copy.parent().unwrap().join("note.txt"), "mine").unwrap();
    relink_if_pristine(KEY, &p.link).await;
    println!(
        "undo relink, a third entry      relinked to the store={} copy kept={} note kept={}",
        p.link.canonicalize().unwrap() == p.slot,
        copy.exists(),
        copy.parent().unwrap().join("note.txt").exists()
    );

    // Mutant 69: a link to a directory shaped like a slot outside a pnpm
    // store version directory.
    let p = Project::new();
    let root = p.lock.parent().unwrap().parent().unwrap().to_path_buf();
    let fake = root
        .join("elsewhere/crates/example/1.0.1")
        .join("a".repeat(64));
    fs::create_dir_all(fake.parent().unwrap()).unwrap();
    crate::patch::copy_tree::copy_tree_blocking(&p.slot, &fake, None).unwrap();
    crate::utils::fs::remove_link(&p.link).await.unwrap();
    symlink_dir(&fake, &p.link).unwrap();
    println!(
        "a slot outside a pnpm store:    prepare refused={} rollback stage refused={}",
        Stage::prepare(KEY, &p.link, false).await.is_err(),
        Stage::for_rollback(KEY, &p.link).await.is_err()
    );

    // Mutant 59: the lock's entry is replaced (`[replace]`).
    let p = Project::new();
    let lock = fs::read_to_string(&p.lock).unwrap();
    fs::write(
        &p.lock,
        format!("{lock}replace='example 1.0.1 (path+file:///elsewhere)'\n"),
    )
    .unwrap();
    println!(
        "a replaced lock entry:          prepare refused={}",
        Stage::prepare(KEY, &p.link, true).await.is_err()
    );
}

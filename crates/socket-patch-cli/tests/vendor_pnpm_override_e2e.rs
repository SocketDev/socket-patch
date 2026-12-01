//! pnpm installs a lock only when the lock's `overrides:` equal the ones
//! its settings declare, and each pnpm major reads those from its own
//! file: package.json `pnpm.overrides` for pnpm 9 and older, either file
//! for pnpm 10, pnpm-workspace.yaml `overrides:` alone for pnpm 11 and
//! newer. With a vendored override declared where the project's pnpm does
//! not read it, a frozen install fails (`ERR_PNPM_LOCKFILE_CONFIG_MISMATCH`)
//! and a plain `pnpm install` puts the registry release back (#2382;
//! measured on pnpm 8.15.9, 9.15.9, 10.28.0, 11.29.0 and 12.23.0).
//!
//! `vendor --check` and `vex` read the vendored reference from the lock
//! alone, so both called such a package patched. Each case vendors the pnpm
//! project of `vendor_ecosystem_fixtures` (`alpha`, `beta`) through the
//! built binary and takes the override out of one place.

#[path = "common/mod.rs"]
mod common;

#[path = "vendor_ecosystem_fixtures/mod.rs"]
mod fx;

use fx::Fixture;

const WORKSPACE: &str = "pnpm-workspace.yaml";
const MANIFEST: &str = "package.json";

/// The pnpm fixture, with `pin` as its `packageManager` when given.
fn project(pin: Option<&str>) -> Fixture {
    let f = Fixture::new("pnpm");
    if let Some(pin) = pin {
        let text = std::fs::read_to_string(f.root.join(MANIFEST)).unwrap();
        let pinned = text.replacen('{', &format!(r#"{{"packageManager":"pnpm@{pin}","#), 1);
        std::fs::write(f.root.join(MANIFEST), pinned).unwrap();
    }
    f
}

/// `vendor --check`: the exit code and what it printed.
fn check(f: &Fixture) -> (i32, String) {
    let (code, stdout, stderr) = f.run(&["vendor", "--check"], &[]);
    (code, format!("{stdout}{stderr}"))
}

/// `vex`: the number of `not_affected` statements and the warnings.
fn vex(f: &Fixture) -> (usize, String) {
    let (_, stdout, stderr) = f.run(&["vex", "--product", "pkg:npm/app@1.0.0"], &[]);
    let attested = stdout.matches("\"status\": \"not_affected\"").count();
    (attested, stderr)
}

/// Whether `rel` declares a vendored override.
fn declares(f: &Fixture, rel: &str) -> bool {
    std::fs::read_to_string(f.root.join(rel)).is_ok_and(|text| text.contains(".socket/vendor/npm/"))
}

/// Take the vendored overrides out of package.json: its bytes before the
/// vendored run, which are `before`.
fn drop_manifest_override(f: &Fixture, before: &[u8]) {
    std::fs::write(f.root.join(MANIFEST), before).unwrap();
}

/// The issue's case: the override is declared in no file. The lock still
/// names the artifact, so both verifiers passed.
#[test]
fn a_lock_whose_override_no_file_declares_is_not_verified() {
    let f = project(None);
    let before = std::fs::read(f.root.join(MANIFEST)).unwrap();
    let (code, stdout, stderr) = f.vendor(&[], &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(declares(&f, MANIFEST) && declares(&f, WORKSPACE));
    assert_eq!((check(&f).0, vex(&f).0), (0, 1), "as vendored");

    drop_manifest_override(&f, &before);
    std::fs::remove_file(f.root.join(WORKSPACE)).unwrap();
    assert!(declares(&f, "pnpm-lock.yaml"));
    let tree = f.tree();

    let (code, said) = check(&f);
    let (attested, warned) = vex(&f);
    assert_eq!(
        (code, attested),
        (1, 0),
        "(vendor --check exit code, not_affected statements)\n{said}\n{warned}"
    );
    for (name, uuid) in [("alpha", "000000000001"), ("beta", "000000000002")] {
        let line = said
            .lines()
            .find(|l| l.starts_with(&format!("pkg:npm/{name}@1.0.0: wiring incomplete: ")))
            .unwrap_or_else(|| panic!("{name}: {said}"));
        assert!(
            line.contains(&format!("the override `{name}@1.0.0`"))
                && line.contains(&format!("-{uuid}/{name}-1.0.0.tgz"))
                && line.contains("neither package.json `pnpm.overrides` nor pnpm-workspace.yaml")
                && line.contains("ERR_PNPM_LOCKFILE_CONFIG_MISMATCH")
                && line.ends_with("Re-run `socket-patch vendor` to declare it again, and commit the files it changes"),
            "{line}"
        );
        assert!(!line.contains("no lockfile or config references"), "{line}");
        // `vex` folds the second package into the first one's warning.
        assert!(warned.contains(&format!("{name}@1.0.0")), "{warned}");
    }
    assert!(
        warned.contains("patched_ref_invalid: pnpm-lock.yaml: the lock records the override")
            && warned.contains("(vendor_unwired)"),
        "{warned}"
    );
    assert_eq!(f.tree(), tree, "the two read-only commands wrote nothing");

    // The remedy the message names puts both declarations back.
    let (code, stdout, stderr) = f.vendor(&[], &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(declares(&f, MANIFEST) && declares(&f, WORKSPACE));
    assert_eq!((check(&f).0, vex(&f).0), (0, 1), "after the re-run");
}

/// The override is read where the project's pnpm reads it, so a file left
/// out of a commit (or a pnpm upgrade) is caught as soon as the checkout
/// says which pnpm it uses.
#[test]
fn the_override_counts_only_where_the_projects_pnpm_reads_it() {
    // (the pnpm the project pins, the file the override is taken out of,
    // whether pnpm still installs the lock).
    for (pin, dropped, installs) in [
        // No pin: either file.
        (None, MANIFEST, true),
        (None, WORKSPACE, true),
        // pnpm 10 reads either file.
        (Some("10.28.0"), MANIFEST, true),
        (Some("10.28.0"), WORKSPACE, true),
        // pnpm 11 and newer read the workspace file alone.
        (Some("11.29.0"), MANIFEST, true),
        (Some("11.29.0"), WORKSPACE, false),
        (Some("12.23.0"), WORKSPACE, false),
        // pnpm 9 reads package.json alone, and a pinned pnpm 9 project with
        // no workspace file gets none.
        (Some("9.15.9"), MANIFEST, false),
    ] {
        let case = format!("pnpm {pin:?} without the override in {dropped}");
        let f = project(pin);
        let before = std::fs::read(f.root.join(MANIFEST)).unwrap();
        let (code, stdout, stderr) = f.vendor(&[], &[]);
        assert_eq!(code, 0, "{case}: {stdout}\n{stderr}");
        assert_eq!(
            declares(&f, WORKSPACE),
            pin != Some("9.15.9"),
            "{case}: what vendor wrote"
        );
        assert_eq!((check(&f).0, vex(&f).0), (0, 1), "{case}: as vendored");
        match dropped {
            MANIFEST => drop_manifest_override(&f, &before),
            _ => std::fs::remove_file(f.root.join(WORKSPACE)).unwrap(),
        }

        let (code, said) = check(&f);
        let (attested, warned) = vex(&f);
        let expected = if installs { (0, 1) } else { (1, 0) };
        assert_eq!((code, attested), expected, "{case}\n{said}\n{warned}");
        if installs {
            continue;
        }
        let (file, major) = match dropped {
            MANIFEST => ("package.json `pnpm.overrides`", "9"),
            _ => ("pnpm-workspace.yaml `overrides`", &pin.unwrap()[..2]),
        };
        assert!(
            said.contains(&format!(
                "{file}, the only place pnpm {major} reads overrides from"
            )),
            "{case}: {said}"
        );
        // Re-running vendor declares it where that pnpm reads it.
        let (code, stdout, stderr) = f.vendor(&[], &[]);
        assert_eq!(code, 0, "{case}: {stdout}\n{stderr}");
        assert!(declares(&f, dropped), "{case}: the re-run wrote {dropped}");
        assert_eq!((check(&f).0, vex(&f).0), (0, 1), "{case}: after the re-run");
    }
}

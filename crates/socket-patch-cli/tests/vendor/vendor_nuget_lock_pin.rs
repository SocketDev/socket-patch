//! A vendored NuGet package keeps its id and version, so the lock's
//! `contentHash` is all that ties a restore to the vendored nupkg while the
//! global packages folder holds the upstream package: `vendor` pins it, and
//! `dotnet restore --force-evaluate` there (NuGet's remedy for the NU1403
//! the pin raises) writes the upstream hash back and restores the upstream
//! package. `vendor --check`, `vex` and `vendor --dry-run` must read the pin
//! the way the writer does.

use crate::fx::Fixture;

const LOCK: &str = "packages.lock.json";
const ALPHA: &str = "pkg:nuget/Fx.Alpha@1.0.0";
const BETA: &str = "pkg:nuget/Fx.Beta@1.0.0";

/// The fixture, vendored, with the lock as it was before (every pin the
/// upstream nupkg's) and as `vendor` left it (every pin the vendored one's).
fn vendored() -> (Fixture, String, String) {
    let f = Fixture::new("nuget");
    let upstream = std::fs::read_to_string(f.root.join(LOCK)).unwrap();
    let (code, stdout, stderr) = f.vendor(&[], &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let pinned = std::fs::read_to_string(f.root.join(LOCK)).unwrap();
    assert_ne!(pinned, upstream, "vendor pins the lock");
    (f, upstream, pinned)
}

/// `vendor --check`: the exit code and both output streams.
fn check(f: &Fixture) -> (i32, String) {
    let (code, stdout, stderr) = f.run(&["vendor", "--check"], &[]);
    (code, format!("{stdout}\n{stderr}"))
}

/// `vex`: the purls it attests `not_affected`, and both output streams.
fn vex(f: &Fixture) -> (Vec<String>, String) {
    let (_, stdout, stderr) = f.run(&["vex", "--product", "pkg:nuget/app@1.0.0"], &[]);
    let attested = [ALPHA, BETA]
        .into_iter()
        .filter(|purl| {
            serde_json::from_str::<serde_json::Value>(&stdout)
                .ok()
                .and_then(|doc| doc["statements"].as_array().cloned())
                .unwrap_or_default()
                .iter()
                .any(|statement| {
                    statement["status"] == "not_affected"
                        && statement["products"]
                            .to_string()
                            .to_lowercase()
                            .contains(&purl.to_lowercase())
                })
        })
        .map(str::to_string)
        .collect();
    (attested, format!("{stdout}\n{stderr}"))
}

/// `vendor --dry-run`: both output streams.
fn dry_run(f: &Fixture) -> String {
    let (code, stdout, stderr) = f.run(&["vendor", "--dry-run"], &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    format!("{stdout}\n{stderr}")
}

const NOTHING_TO_DO: &str = "All 2 packages are already vendored; nothing to do.";

/// The control: the lock `vendor` wrote is verified and attested, and a
/// dry run has nothing to do.
#[test]
fn nuget_lock_pinned_to_the_vendored_nupkg_is_verified() {
    let (f, ..) = vendored();
    let (code, out) = check(&f);
    assert_eq!(code, 0, "{out}");
    let (attested, out) = vex(&f);
    assert_eq!(attested, [ALPHA, BETA], "{out}");
    let out = dry_run(&f);
    assert!(out.contains(NOTHING_TO_DO), "{out}");
}

/// What `dotnet restore --force-evaluate` leaves over a global packages
/// folder that holds the upstream packages: the config still maps each id
/// to its vendored feed, and the lock pins the upstream `contentHash` again.
#[test]
fn nuget_lock_pinned_to_other_bytes_is_not_verified() {
    let (f, upstream, pinned) = vendored();
    std::fs::write(f.root.join(LOCK), &upstream).unwrap();

    let (code, out) = check(&f);
    let (attested, vex_out) = vex(&f);
    assert_eq!(
        (code, attested.len()),
        (1, 0),
        "(vendor --check exit code, not_affected statements)\n{out}\n{vex_out}"
    );
    for purl in [ALPHA, BETA] {
        assert!(
            out.contains(&format!("{purl}: {LOCK} pins ")),
            "the failure names the lock: {out}"
        );
    }
    assert!(
        vex_out.contains("(vendor_lock_pin_mismatch): Fx.Alpha@1.0.0, Fx.Beta@1.0.0")
            && vex_out.contains("pins the vendored artifact to a sha512")
            && !vex_out.contains("tarball"),
        "{vex_out}"
    );

    // The remedy the failure names: a wet run pins the lock again. A dry
    // run says so, and writes nothing.
    assert!(
        out.contains("re-run `socket-patch scan --mode vendored` (or `socket-patch vendor`"),
        "{out}"
    );
    let out = dry_run(&f);
    assert!(
        out.contains("Would vendor 2 packages") && !out.contains("nothing to do"),
        "{out}"
    );
    assert_eq!(
        std::fs::read_to_string(f.root.join(LOCK)).unwrap(),
        upstream
    );
    // NuGet's record of the bytes it extracted the global copy from.
    let global = f.store.join("nuget").join("fx.alpha").join("1.0.0");
    std::fs::write(
        global.join(".nupkg.metadata"),
        r#"{"version":2,"contentHash":"UPSTREAM=="}"#,
    )
    .unwrap();
    let (code, stdout, stderr) = f.vendor(&[], &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains("a lock pinned Fx.Alpha@1.0.0 to other bytes")
            && !stdout.contains("missing or stale"),
        "the run says what was stale: {stdout}"
    );
    let envelope: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|err| panic!("invalid vendor JSON: {err}\n{stdout}\n{stderr}"));
    assert!(
        envelope["events"]
            .as_array()
            .unwrap_or_else(|| panic!("missing vendor events\n{stdout}\n{stderr}"))
            .iter()
            .any(|warning| {
                warning["errorCode"] == "vendor_nuget_stale_global_package"
                    && warning["reason"]
                        .as_str()
                        .is_some_and(|detail| detail.contains(&global.display().to_string()))
            }),
        "expected the stale package warning to name {}\n{stdout}\n{stderr}",
        global.display()
    );
    assert_eq!(std::fs::read_to_string(f.root.join(LOCK)).unwrap(), pinned);
    let (code, out) = check(&f);
    assert_eq!(code, 0, "{out}");
    let (attested, out) = vex(&f);
    assert_eq!(attested, [ALPHA, BETA], "{out}");
}

/// One package's pin is not another's: only the package whose entry pins
/// other bytes fails the check and loses its statement.
#[test]
fn nuget_lock_pin_is_judged_per_package() {
    let (f, upstream, pinned) = vendored();
    let upstream: serde_json::Value = serde_json::from_str(&upstream).unwrap();
    let mut lock: serde_json::Value = serde_json::from_str(&pinned).unwrap();
    let hash =
        |doc: &serde_json::Value| doc["dependencies"]["net8.0"]["Fx.Alpha"]["contentHash"].clone();
    assert_ne!(hash(&lock), hash(&upstream));
    lock["dependencies"]["net8.0"]["Fx.Alpha"]["contentHash"] = hash(&upstream);
    std::fs::write(
        f.root.join(LOCK),
        serde_json::to_string_pretty(&lock).unwrap(),
    )
    .unwrap();

    let (code, out) = check(&f);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains(&format!("{ALPHA}: {LOCK} pins ")), "{out}");
    assert!(
        out.contains(&format!("{BETA}: committed artifact and wiring verified")),
        "{out}"
    );
    let (attested, out) = vex(&f);
    assert_eq!(attested, [BETA], "{out}");
}

/// The pin is judged on a package that is wired. With the config put back
/// nothing routes the package to the vendored feed, whatever the lock pins:
/// the check names the wiring that is gone, as `vex` does, and a dry run
/// would vendor both again. The same once the lock is put back too.
#[test]
fn nuget_package_with_no_wiring_left_is_reported_as_unwired() {
    let f = Fixture::new("nuget");
    let config = std::fs::read_to_string(f.root.join("nuget.config")).unwrap();
    let lock = std::fs::read_to_string(f.root.join(LOCK)).unwrap();
    let (code, stdout, stderr) = f.vendor(&[], &[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");

    let unwired = |state: &str| {
        let (code, out) = check(&f);
        assert_eq!(code, 1, "{state}: {out}");
        for purl in [ALPHA, BETA] {
            assert!(
                out.contains(&format!("{purl}: wiring missing")),
                "{state}: the failure is the liveness rule's: {out}"
            );
        }
        assert!(!out.contains("contentHash"), "{state}: {out}");
        let (attested, out) = vex(&f);
        assert!(
            attested.is_empty() && out.contains("(vendor_unwired)"),
            "{state}: {out}"
        );
        let out = dry_run(&f);
        assert!(
            out.contains("Would vendor 2 packages") && !out.contains("nothing to do"),
            "{state}: {out}"
        );
    };
    std::fs::write(f.root.join("nuget.config"), &config).unwrap();
    unwired("the config put back, the lock still pinned");
    std::fs::write(f.root.join(LOCK), &lock).unwrap();
    unwired("the config and the lock put back");
}

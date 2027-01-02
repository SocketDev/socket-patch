// A scratch probe for the end of `vendor/lock_inventory/recover_tests.rs`
// (never committed): the case each surviving mutant of `recover.rs` guards
// (README.md, "01-02 03Z": 98, 100, 101, 104, 105, 106, 111, 115), on
// `main`'s code. Run it with `--nocapture zz_probe_recover_guards`.
#[tokio::test]
async fn zz_probe_recover_guards() {
    let tmp = tempfile::tempdir().unwrap();
    let sha = "a".repeat(64);
    let show = |row: &str, got: Result<LockfileEntry, String>| match got {
        Ok(e) => println!(
            "PROBE {row:<58} Ok: resolved {:?}, {:?}",
            e.resolved, e.integrity
        ),
        Err(why) => println!("PROBE {row:<58} Err: {}", &why[..why.len().min(90)]),
    };
    // 104: a platform-locked wheel whose fragment holds a pure wheel.
    let unit = format!(
        "[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nwheels = [\n    {{ url = \"https://files.pythonhosted.org/packages/six-1.16.0-py2.py3-none-any.whl\", hash = \"sha256:{sha}\" }},\n]\n"
    );
    let mut locked = entry(
        "pypi",
        "pkg:pypi/six@1.16.0",
        vec![rec("uv_lock_package", serde_json::json!(unit))],
    );
    show(
        "a uv unit with a pure wheel (control)",
        recover_lock_entry(tmp.path(), &locked).await,
    );
    locked.artifact.platform_locked = Some(true);
    show(
        "the same, platform-locked",
        recover_lock_entry(tmp.path(), &locked).await,
    );
    // 105: a lock document whose first package has the asked version and another name.
    let lock = format!(
        "lock-version='1.0'\n[[packages]]\nname='other'\nversion='2'\narchive={{url='https://pypi.org/other-2-py3-none-any.whl',hashes={{sha256='{}'}}}}\n[[packages]]\nname='target'\nversion='2'\narchive={{url='https://pypi.org/target-2-py3-none-any.whl',hashes={{sha256='{sha}'}}}}\n",
        "d".repeat(64)
    );
    let doc = entry(
        "pypi",
        "pkg:pypi/target@2",
        vec![rec("python_lock_document", serde_json::json!(lock))],
    );
    show(
        "a lock document, another package at that version first",
        recover_lock_entry(tmp.path(), &doc).await,
    );
    // 106, 115: the document's entry for the package has no hash.
    let nohash = "lock-version='1.0'\n[[packages]]\nname='target'\nversion='2'\narchive={url='https://pypi.org/target-2-py3-none-any.whl'}\n";
    let doc = entry(
        "pypi",
        "pkg:pypi/target@2",
        vec![rec("python_lock_document", serde_json::json!(nohash))],
    );
    show(
        "a lock document whose wheel has no hash",
        recover_lock_entry(tmp.path(), &doc).await,
    );
    // 100: a Cargo checksum that is not 64 hex digits.
    let mut cargo = entry("cargo", "pkg:cargo/serde@1.0.0", vec![]);
    cargo.lock = Some(CargoLockOriginal {
        source: "registry+https://github.com/rust-lang/crates.io-index".into(),
        checksum: Some("not-a-checksum".into()),
    });
    show(
        "a Cargo checksum that is not hex",
        recover_lock_entry(tmp.path(), &cargo).await,
    );
    // 101: a Composer dist whose url is not http(s), with a shasum.
    for url in ["file:///tmp/a.zip", "git@example.com:a/b.git"] {
        let composer = entry(
            "composer",
            "pkg:composer/a/b@1.0.0",
            vec![rec(
                "composer_lock_package",
                serde_json::json!({"dist": {"type": "zip", "url": url, "shasum": "c".repeat(40)}}),
            )],
        );
        show(
            &format!("a Composer dist at {url}"),
            recover_lock_entry(tmp.path(), &composer).await,
        );
    }
    // 98: a vlt node whose integrity slot is not an SRI pin.
    let vlt = entry(
        "npm",
        "pkg:npm/x@1.2.3",
        vec![rec(
            "vlt_lock_node",
            serde_json::Value::String(
                "\"~npm~x@1.2.3\": [0,\"x\",\"lol\",\"https://registry.npmjs.org/x/-/x-1.2.3.tgz\"]"
                    .into(),
            ),
        )],
    );
    show(
        "a vlt node with integrity \"lol\"",
        recover_lock_entry(tmp.path(), &vlt).await,
    );
    // 111: a berry checksum with an empty half.
    for checksum in ["/abcdef", "10c0/"] {
        let berry = entry(
            "npm",
            "pkg:npm/x@1.0.0",
            vec![rec(
                "yarn_berry_lock_entry",
                serde_json::json!(["x@npm:1.0.0:", format!("  checksum: {checksum}")]),
            )],
        );
        show(
            &format!("a berry checksum {checksum}"),
            recover_lock_entry(tmp.path(), &berry).await,
        );
    }
}

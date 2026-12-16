//! Captured package-manager output and grammar boundary regressions. Real
//! install/hash/VEX/rollback proofs live in e2e_redirect_pnpm_build.
use socket_patch_core::patch::redirect::{rewrite_registry_redirect, DepOverride, Integrity};
use std::collections::BTreeMap;

fn dep(name: &str) -> DepOverride {
    let (namespace, name) = name
        .rsplit_once('/')
        .map_or((None, name), |(ns, n)| (Some(ns.to_string()), n));
    DepOverride {
        ecosystem: "npm".into(),
        name: name.into(),
        namespace,
        version: "1.3.0".into(),
        token: "token".into(),
        patch_uuid: "patch-id".into(),
        artifact_url: "https://patch.example/left-pad-1.3.0.tgz".into(),
        npm_registry_url: None,
        registry_override: None,
        integrity: Integrity {
            sha512: Some("sha512-PATCHED==".into()),
            ..Default::default()
        },
    }
}

fn roundtrip(path: &str, lock: &str, target: &DepOverride, instances: usize) {
    let files = BTreeMap::from([(path.to_string(), lock.to_string())]);
    let first = rewrite_registry_redirect(&files, std::slice::from_ref(target));
    assert!(first.warnings.is_empty(), "{path}: {:?}", first.warnings);
    assert_eq!(first.edits.len(), instances, "{path}");
    let output = &first.files[path];
    assert_eq!(output.matches(&target.artifact_url).count(), instances);
    // Every recorded inverse must restore exactly the captured upstream bytes.
    let mut restored = output.clone();
    for edit in first.edits.iter().rev() {
        restored = restored.replacen(
            edit.new.as_ref().unwrap().as_str().unwrap(),
            edit.original.as_ref().unwrap().as_str().unwrap(),
            1,
        );
    }
    assert_eq!(restored, lock, "{path}: lossless rollback fragments");
    let again = rewrite_registry_redirect(&first.files, std::slice::from_ref(target));
    assert!(
        again.files.is_empty() && again.edits.is_empty(),
        "{path}: rerun must be stable"
    );
    assert!(again.warnings.is_empty(), "{path}: {:?}", again.warnings);
}

#[test]
fn captured_locks_from_every_pnpm_major_roundtrip_in_lf_and_crlf() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pnpm-hosted");
    let mut cases = 0;
    for dir in std::fs::read_dir(root).unwrap() {
        let dir = dir.unwrap().path();
        if !dir.is_dir() {
            continue;
        }
        for file in std::fs::read_dir(dir).unwrap() {
            let path = file.unwrap().path();
            let lock = std::fs::read_to_string(&path).unwrap();
            let name = path.file_name().unwrap().to_str().unwrap();
            for lock in [&lock, &lock.replace('\n', "\r\n")] {
                roundtrip(name, lock, &dep("left-pad"), 1);
            }
            cases += 1;
        }
    }
    assert_eq!(cases, 13, "every pinned major needs a real captured lock");
}

#[test]
fn v13_refuses_ambiguous_siblings_and_unrecognized_resolutions_across_the_set() {
    let clean = include_str!("fixtures/pnpm-hosted/13.0.0-alpha.0/pnpm-lock.yaml");
    for bad in [
        clean.replace("13.0", "13.1"),
        clean.replace("\"integrity\":", "\"integrity\":\"first\",\"integrity\":"),
        clean.replace("\"integrity\":", "\"resolution\":{\"directory\":\"local\"}, \"integrity\":"),
        clean.replace("\"integrity\":", "\"revision\":\"1\", \"integrity\":"),
        clean.replace("\"integrity\":", "\"resolution\":{\"tarball\":\"https://some.example/t.tgz\", \"extra\":true}, \"integrity\":"),
        clean.replace("\"settings\": {", "\"settings\": {\"integrityTarget\":\"future\","),
        format!("{clean}---\n{clean}"),
        clean.trim_end().trim_end_matches('}').to_owned(),
    ] {
        let files = BTreeMap::from([
            ("pnpm-lock.yaml".into(),clean.to_string()),
            ("child/pnpm-lock.yaml".into(),bad.clone()),
        ]);
        let result = rewrite_registry_redirect(&files,&[dep("left-pad")]);
        assert!(result.files.is_empty() && result.edits.is_empty(),"{bad}: partial rewrite");
        assert!(warning_codes(&result).contains(&"redirect_pnpm_unsupported_lock_key"),"{bad}: {:?}", result.warnings);
    }
}

#[test]
fn v13_uses_each_locks_integrity_target_without_mixing_archive_hashes() {
    let clean = include_str!("fixtures/pnpm-hosted/13.0.0-alpha.0/pnpm-lock.yaml");
    let tar = clean.replace(
        "\"settings\": {",
        "\"settings\": {\"integrityTarget\":\"tar\",",
    );
    let files = BTreeMap::from([
        ("pnpm-lock.yaml".into(), clean.to_string()),
        ("child/pnpm-lock.yaml".into(), tar.clone()),
    ]);
    let mut target = dep("left-pad");
    let missing = rewrite_registry_redirect(&files, std::slice::from_ref(&target));
    assert!(missing.files.is_empty() && missing.edits.is_empty());
    assert_eq!(warning_codes(&missing), ["redirect_pnpm_missing_sha512"]);
    target.integrity.pnpm_tar_sha512 = Some("sha512-TAR==".into());
    let result = rewrite_registry_redirect(&files, std::slice::from_ref(&target));
    assert!(result.files["pnpm-lock.yaml"].contains("sha512-PATCHED=="));
    assert!(result.files["child/pnpm-lock.yaml"].contains("sha512-TAR=="));
    roundtrip("pnpm-lock.yaml", &tar, &target, 1);
}

#[test]
fn scoped_peers_aliases_workspaces_and_bystanders_preserve_the_graph() {
    for key in [
        "/@scope/left-pad/1.3.0_peer@2.0.0",
        "/@scope/left-pad@1.3.0(peer@2.0.0(child@3.0.0))",
        "@scope/left-pad@1.3.0",
    ] {
        for quote in ["", "'", "\""] {
            if key.starts_with('@') && quote.is_empty() {
                continue;
            }
            let lock = format!("lockfileVersion: '6.0'\nimporters:\n  packages/app:\n    dependencies:\n      alias:\n        specifier: npm:@scope/left-pad@1.3.0\n        version: {key}\npackages:\n  {quote}{key}{quote}:\n    resolution: {{integrity: sha512-UPSTREAM==}}\n    dependencies:\n      child: 3.0.0\n  /left-pad@1.3.0:\n    resolution: {{integrity: sha512-BYSTANDER==}}\n  /@scope/left-pad@1.3.0-beta.1:\n    resolution: {{integrity: sha512-BYSTANDER==}}\nsnapshots:\n  '@scope/left-pad@1.3.0(peer@2.0.0)': {{}}\n");
            roundtrip("pnpm-lock.yaml", &lock, &dep("@scope/left-pad"), 1);
        }
    }
}

#[test]
fn malformed_resolution_refuses_the_dependency_across_all_locks() {
    for bad in [
        "*shared",
        "{integrity: one, integrity: two}",
        "{integrity: one, tarball: two, tarball: three}",
        "{integrity: one, extra: [nested]}",
        "\n      integrity: one\n\n      tarball: https://unpatched.example/file.tgz",
        "\n      integrity: one\n      nested:\n        field: value",
    ] {
        let files = BTreeMap::from([
            (
                "pnpm-lock.yaml".into(),
                "packages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-UPSTREAM==}\n"
                    .into(),
            ),
            (
                "common/config/rush/pnpm-lock.yaml".into(),
                format!("packages:\n  /left-pad@1.3.0(peer@2.0.0):\n    resolution: {bad}\n"),
            ),
        ]);
        let result = rewrite_registry_redirect(&files, &[dep("left-pad")]);
        assert!(
            result.files.is_empty() && result.edits.is_empty(),
            "{bad}: partial rewrite"
        );
        assert!(result
            .warnings
            .iter()
            .any(|w| w.code == "redirect_pnpm_unsupported_lock_key"));
    }
}

/// A v9 lock in which `left-pad@1.3.0` depends on `leaf`, resolved as
/// `resolution` and reached through the snapshot value `leaf`.
fn lock_with_dependency(resolution: &str, leaf: &str) -> String {
    format!(
        "lockfileVersion: '9.0'\n\npackages:\n\n  left-pad@1.3.0:\n    resolution: {resolution}\n\n  \
         other@1.0.0:\n    resolution: {{integrity: sha512-OTHER==}}\n\nsnapshots:\n\n  \
         left-pad@1.3.0(peer@2.0.0):\n    dependencies:\n      leaf: {leaf}\n      peer: 2.0.0\n\n  \
         other@1.0.0:\n    dependencies:\n      leaf: 1.0.0\n"
    )
}

/// pnpm 12.23 refuses a lock in which a package fetched from a tarball
/// URL depends on a local file (#2263), so the pin that would take such a
/// package off the default registry is refused in every lock.
#[test]
fn a_package_with_a_local_dependency_is_not_taken_off_the_registry() {
    const UPSTREAM: &str = "{integrity: sha512-UPSTREAM==}";
    // With `lockfileIncludeTarballUrl`, a registry entry names its tarball.
    const UPSTREAM_URL: &str = "{integrity: sha512-UPSTREAM==, tarball: https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz}";
    for (local, upstream) in [
        (
            "file:.socket/vendor/npm/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/leaf-1.0.0.tgz",
            UPSTREAM,
        ),
        (
            "'file:.socket/vendor/npm/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/leaf-1.0.0.tgz'",
            UPSTREAM,
        ),
        ("file:../leaf", UPSTREAM),
        (
            "file:.socket/vendor/npm/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/leaf-1.0.0.tgz",
            UPSTREAM_URL,
        ),
    ] {
        let files = BTreeMap::from([
            (
                "pnpm-lock.yaml".to_string(),
                lock_with_dependency(upstream, local),
            ),
            (
                "common/config/rush/pnpm-lock.yaml".to_string(),
                lock_with_dependency(upstream, "1.0.0"),
            ),
        ]);
        let result = rewrite_registry_redirect(&files, &[dep("left-pad")]);
        assert!(
            result.files.is_empty() && result.edits.is_empty(),
            "{local}: partial rewrite"
        );
        assert!(result.refused_pnpm_uuids.contains("patch-id"), "{local}");
        let warnings: Vec<_> = result
            .warnings
            .iter()
            .filter(|w| w.code == "redirect_pnpm_local_dependency")
            .collect();
        let [warning] = warnings.as_slice() else {
            panic!("{local}: one refusal, for the lock that has the dependency: {warnings:?}");
        };
        let unquoted = local.trim_matches('\'');
        assert!(
            warning.detail.contains(&format!("`leaf: {unquoted}`"))
                && warning.detail.contains("in pnpm-lock.yaml")
                && warning.detail.contains("ERR_PNPM_LOCAL_SUBDEP_NOT_ALLOWED"),
            "{}",
            warning.detail
        );
    }
}

/// The refusal is for the package the pin moves, and only when the pin
/// makes a hosted package of it: a registry dependency, a peer a workspace
/// project satisfies (`link:`), another package's local dependency and a
/// package an earlier patch already pins are all pinned as before.
#[test]
fn the_local_dependency_refusal_is_scoped_to_the_new_pin() {
    const LOCAL: &str =
        "file:.socket/vendor/npm/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/leaf-1.0.0.tgz";
    let other_has_it = lock_with_dependency("{integrity: sha512-UPSTREAM==}", "1.0.0").replace(
        "  other@1.0.0:\n    dependencies:\n      leaf: 1.0.0\n",
        &format!("  other@1.0.0:\n    dependencies:\n      leaf: {LOCAL}\n"),
    );
    assert!(other_has_it.contains(LOCAL));
    for (what, lock) in [
        (
            "a registry dependency",
            lock_with_dependency("{integrity: sha512-UPSTREAM==}", "1.0.0"),
        ),
        (
            "a workspace peer",
            lock_with_dependency("{integrity: sha512-UPSTREAM==}", "link:packages/leaf"),
        ),
        ("another package's local dependency", other_has_it),
        (
            "a package an earlier patch pins",
            lock_with_dependency(
                "{integrity: sha512-STALE==, tarball: https://patch.example/patch/npm/left-pad/1.3.0/9ee29ee2-9ee2-49ee-829e-e29ee29ee29e/cccccccc-cccc-4ccc-8ccc-cccccccccccc/left-pad-1.3.0.tgz}",
                LOCAL,
            ),
        ),
    ] {
        let files = BTreeMap::from([("pnpm-lock.yaml".to_string(), lock)]);
        let result = rewrite_registry_redirect(&files, &[dep("left-pad")]);
        assert!(result.warnings.is_empty(), "{what}: {:?}", result.warnings);
        assert!(result.refused_pnpm_uuids.is_empty(), "{what}");
        assert_eq!(result.edits.len(), 1, "{what}");
        assert!(
            result.files["pnpm-lock.yaml"].contains("https://patch.example/left-pad-1.3.0.tgz"),
            "{what}"
        );
    }
}

#[test]
fn quoted_flow_values_keep_commas_and_extra_fields() {
    let lock = "packages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-UPSTREAM==, tarball: 'https://registry.example/a,b.tgz', note: 'keep,a,b'}\n";
    let mut target = dep("left-pad");
    target.artifact_url = "https://patch.example/a,b.tgz".into();
    roundtrip("pnpm-lock.yaml", lock, &target, 1);
}

#[test]
fn mixed_newlines_preserve_unrelated_bytes() {
    let lock = "# comment\npackages:\r\n  left-pad@1.3.0:\r\n    resolution:\r\n      integrity: sha512-UPSTREAM==\r\n\nsnapshots:\n  left-pad@1.3.0: {}\n";
    roundtrip("pnpm-lock.yaml", lock, &dep("left-pad"), 1);
}

/// pnpm 1's early shrinkwrap (`shrinkwrapVersion: 3`) is no durable
/// lock: a lone one refuses the dependency. Beside a `pnpm-lock.yaml` it
/// is shadowed (N11: pnpm >= 3 never reads it), so it refuses nothing and
/// only the governing lock is rewritten.
#[test]
fn early_pnpm1_shrinkwrap_refuses_only_when_it_governs() {
    let old = "shrinkwrapVersion: 3\npackages:\n  /left-pad/1.3.0:\n    resolution:\n      integrity: sha1-UPSTREAM=\n";
    let newer = "lockfileVersion: '9.0'\npackages:\n  left-pad@1.3.0:\n    resolution: {integrity: sha512-UPSTREAM==}\n";
    let alone = BTreeMap::from([("shrinkwrap.yaml".into(), old.into())]);
    let result = rewrite_registry_redirect(&alone, &[dep("left-pad")]);
    assert!(result.files.is_empty() && result.edits.is_empty());
    assert!(result.refused_pnpm_uuids.contains("patch-id"));
    assert_eq!(
        result.warnings[0].code,
        "redirect_pnpm_legacy_lockfile_unsupported"
    );

    let both = BTreeMap::from([
        ("shrinkwrap.yaml".into(), old.into()),
        ("pnpm-lock.yaml".into(), newer.into()),
    ]);
    let result = rewrite_registry_redirect(&both, &[dep("left-pad")]);
    assert!(
        result.refused_pnpm_uuids.is_empty(),
        "{:?}",
        result.warnings
    );
    assert_eq!(
        result.files.keys().map(String::as_str).collect::<Vec<_>>(),
        ["pnpm-lock.yaml"]
    );
}

/// pnpm 11+'s env document, as pnpm writes it ahead of the project lock:
/// `left-pad@1.3.0` under the importer field `field`, resolved as
/// `resolution`.
fn env_document(field: &str, resolution: &str) -> String {
    format!(
        "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    {field}:\n      left-pad:\n        \
         specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  left-pad@1.3.0:\n    \
         resolution: {resolution}\n\nsnapshots:\n\n  left-pad@1.3.0: {{}}\n\n---\n"
    )
}

/// The project document that follows it, with `left-pad@1.3.0` a
/// dependency of the project (`true`) or with no dependency at all.
fn project_document(depends: bool) -> &'static str {
    if depends {
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        \
         specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  left-pad@1.3.0:\n    \
         resolution: {integrity: sha512-UPSTREAM==}\n\nsnapshots:\n\n  left-pad@1.3.0: {}\n"
    } else {
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n"
    }
}

const UPSTREAM_RESOLUTION: &str = "{integrity: sha512-UPSTREAM==}";

fn warning_codes(result: &socket_patch_core::patch::redirect::RewriteResult) -> Vec<&str> {
    result.warnings.iter().map(|w| w.code.as_str()).collect()
}

/// #2592: pnpm 11.28.5+ and 12.10.0+ refuse to run over a lock whose env
/// document names a tarball the registry does not publish, so a release
/// that is a config dependency (or the pinned package manager) AND a
/// dependency of the project is pinned in the project document only, and
/// the env document's copy is named. LF, CRLF and a BOM alike.
#[test]
fn the_env_document_is_left_as_pnpm_wrote_it() {
    for field in ["configDependencies", "packageManagerDependencies"] {
        let env = env_document(field, UPSTREAM_RESOLUTION);
        let lock = format!("{env}{}", project_document(true));
        for (lock, env) in [
            (lock.clone(), env.clone()),
            (lock.replace('\n', "\r\n"), env.replace('\n', "\r\n")),
            (format!("\u{feff}{lock}"), format!("\u{feff}{env}")),
        ] {
            let files = BTreeMap::from([("pnpm-lock.yaml".to_string(), lock.clone())]);
            let target = dep("left-pad");
            let result = rewrite_registry_redirect(&files, std::slice::from_ref(&target));
            let rewritten = &result.files["pnpm-lock.yaml"];
            assert!(
                rewritten.starts_with(&env),
                "{field}: the env document changed:\n{rewritten}"
            );
            assert_eq!(rewritten.matches(&target.artifact_url).count(), 1);
            assert_eq!(result.edits.len(), 1, "{field}: {:?}", result.edits);
            assert_eq!(
                warning_codes(&result),
                ["redirect_pnpm_config_dependency_unpatched"]
            );
            let detail = &result.warnings[0].detail;
            assert!(
                detail.contains("left-pad@1.3.0")
                    && detail.contains("pnpm-lock.yaml")
                    && detail.contains("the project's copy is pinned"),
                "{detail}"
            );
            // A second run finds the pin and says the same.
            let again = rewrite_registry_redirect(&result.files, std::slice::from_ref(&target));
            assert!(again.files.is_empty() && again.edits.is_empty());
            assert_eq!(
                warning_codes(&again),
                ["redirect_pnpm_config_dependency_unpatched"]
            );
        }
    }
}

/// A release only the env document locks is not pinned anywhere. It is
/// not reported as missing from the lock either: the warning says what
/// it is. With an empty project document after it (an install ran), and
/// with nothing after its closing `---` (pnpm's lock for a project with a
/// config dependency and nothing installed yet).
#[test]
fn a_release_only_the_env_document_locks_is_named_and_not_pinned() {
    let env = env_document("configDependencies", UPSTREAM_RESOLUTION);
    for lock in [format!("{env}{}", project_document(false)), env.clone()] {
        for lock in [lock.replace('\n', "\r\n"), lock] {
            let files = BTreeMap::from([("pnpm-lock.yaml".to_string(), lock.clone())]);
            let result = rewrite_registry_redirect(&files, &[dep("left-pad")]);
            assert!(
                result.files.is_empty() && result.edits.is_empty(),
                "{lock:?}: {:?}",
                result.edits
            );
            assert_eq!(
                warning_codes(&result),
                ["redirect_pnpm_config_dependency_unpatched"],
                "{lock:?}"
            );
            assert!(
                result.warnings[0].detail.contains("nothing was pinned"),
                "{}",
                result.warnings[0].detail
            );
        }
    }
}

/// A lock with no `---` line is one document, the project lock, whatever
/// its importers hold: pnpm writes the env document between two of them.
/// Its entries are pinned as before.
#[test]
fn a_lock_with_no_separator_is_the_project_lock() {
    let lone = env_document("configDependencies", UPSTREAM_RESOLUTION);
    let lone = lone
        .strip_prefix("---\n")
        .and_then(|rest| rest.strip_suffix("---\n"))
        .unwrap();
    roundtrip("pnpm-lock.yaml", lone, &dep("left-pad"), 1);
}

/// In a set of locks each one is told what happened in it: the lock whose
/// project document holds the release is pinned, and the lock that holds
/// it as a config dependency only is not said to be.
#[test]
fn each_lock_of_a_set_is_told_about_its_own_project_document() {
    let env = env_document("configDependencies", UPSTREAM_RESOLUTION);
    let files = BTreeMap::from([
        (
            "pnpm-lock.yaml".to_string(),
            format!("{env}{}", project_document(false)),
        ),
        (
            "common/config/rush/pnpm-lock.yaml".to_string(),
            format!("{env}{}", project_document(true)),
        ),
    ]);
    let result = rewrite_registry_redirect(&files, &[dep("left-pad")]);
    assert_eq!(
        result.files.keys().collect::<Vec<_>>(),
        ["common/config/rush/pnpm-lock.yaml"]
    );
    assert_eq!(result.edits.len(), 1);
    let said = |lock: &str| -> &str {
        let of_lock = |w: &&socket_patch_core::patch::redirect::RewriteWarning| {
            w.code == "redirect_pnpm_config_dependency_unpatched"
                && w.detail.contains(&format!("env document of {lock} "))
        };
        &result.warnings.iter().find(of_lock).unwrap().detail
    };
    assert_eq!(result.warnings.len(), 2, "{:?}", result.warnings);
    assert!(said("pnpm-lock.yaml").contains("nothing was pinned there"));
    assert!(said("common/config/rush/pnpm-lock.yaml").contains("the project's copy is pinned"));
}

/// A lock a release before #2592 scanned still pins the env document's
/// entry. The planner does not unpin (it knows no upstream integrity), so
/// it names the pin and the rollback that restores it, by the purl of the
/// package as `rollback` takes it.
#[test]
fn an_env_document_pin_of_an_earlier_release_names_its_rollback() {
    const PIN: &str = "{integrity: sha512-PATCHED==, tarball: https://patch.example/patch/npm/left-pad/1.3.0/22222222-2222-4222-8222-222222222222/11111111-1111-4111-8111-111111111111/left-pad-1.3.0.tgz}";
    for depends in [true, false] {
        let env = env_document("configDependencies", PIN);
        let lock = format!("{env}{}", project_document(depends));
        let files = BTreeMap::from([("pnpm-lock.yaml".to_string(), lock)]);
        let result = rewrite_registry_redirect(&files, &[dep("left-pad")]);
        assert_eq!(result.edits.len(), usize::from(depends));
        if depends {
            assert!(result.files["pnpm-lock.yaml"].starts_with(&env));
        } else {
            assert!(result.files.is_empty());
        }
        assert_eq!(
            warning_codes(&result),
            ["redirect_pnpm_config_dependency_pinned"]
        );
        let detail = &result.warnings[0].detail;
        assert!(
            detail.contains("`socket-patch rollback pkg:npm/left-pad@1.3.0`")
                && detail.contains("ERR_PNPM_BAD_CONFIG_DEP"),
            "{detail}"
        );
        // The rollback takes a pin of the project's copy with it, and
        // the remedy says the next scan puts that one back.
        assert_eq!(
            detail.contains("pins the project's copy again"),
            depends,
            "{detail}"
        );
    }
    // A release the run refuses for a reason of its own (no sha512 here)
    // still has its env pin named.
    let mut unpinnable = dep("left-pad");
    unpinnable.integrity.sha512 = None;
    let files = BTreeMap::from([(
        "pnpm-lock.yaml".to_string(),
        format!(
            "{}{}",
            env_document("configDependencies", PIN),
            project_document(true)
        ),
    )]);
    let result = rewrite_registry_redirect(&files, &[unpinnable]);
    assert!(result.files.is_empty() && result.edits.is_empty());
    assert_eq!(
        warning_codes(&result),
        [
            "redirect_pnpm_missing_sha512",
            "redirect_pnpm_config_dependency_pinned"
        ]
    );
    // A scoped package's purl carries its scope.
    let env = env_document("configDependencies", PIN)
        .replace("  left-pad@1.3.0:", "  '@scope/left-pad@1.3.0':");
    let files = BTreeMap::from([(
        "pnpm-lock.yaml".to_string(),
        format!("{env}{}", project_document(false)),
    )]);
    let result = rewrite_registry_redirect(&files, &[dep("@scope/left-pad")]);
    assert!(
        result.warnings[0]
            .detail
            .contains("`socket-patch rollback pkg:npm/@scope/left-pad@1.3.0`"),
        "{:?}",
        result.warnings
    );
}

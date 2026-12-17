use super::*;
use sha2::{Digest, Sha256};

fn mem(files: &[(&str, &str)]) -> MemoryPolicyFs {
    let mut fs = MemoryPolicyFs::default();
    for (name, text) in files {
        fs.files.insert(
            name.to_string(),
            RootFile::Present(text.as_bytes().to_vec()),
        );
        fs.root_names.push(name.to_string());
    }
    fs
}

fn load(files: &[(&str, &str)]) -> SelectionPolicy {
    SelectionPolicy::load(&mem(files), &PolicyOverrides::default())
        .expect("valid policy")
        .0
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn root<'a>(rel_dir: &'a str, markers: &'a [String], explicit: bool) -> Root<'a> {
    Root {
        rel_dir,
        markers,
        explicit,
    }
}

#[test]
fn no_file_is_unrestricted_with_default_ignores() {
    let (policy, warnings) =
        SelectionPolicy::load(&MemoryPolicyFs::default(), &PolicyOverrides::default()).unwrap();
    assert_eq!(policy.source(), &PolicySource::None);
    assert!(warnings.is_empty());
    assert!(policy.enabled());
    assert_eq!(policy.max_new_patches(), None);
    let lock = strings(&["package-lock.json"]);
    assert!(policy.admits_root(&root("", &lock, false)).is_ok());
    let err = policy
        .admits_root(&root("packages/a/test", &lock, false))
        .unwrap_err();
    assert_eq!(err.code(), "policy_path_excluded");
    assert_eq!(err.detail(), "test/ (built-in default)");
    // Case-insensitive defaults, unlike the old hard-coded segment list.
    assert!(policy
        .admits_root(&root("Tests/app", &lock, false))
        .is_err());
    // Explicit roots never see the defaults.
    assert!(policy
        .admits_root(&root("packages/a/test", &lock, true))
        .is_ok());
}

#[test]
fn empty_file_is_source_none() {
    let policy = load(&[("socket.yml", "# nothing\n")]);
    assert_eq!(policy.source(), &PolicySource::None);
}

#[test]
fn file_source_carries_path_and_hash() {
    let text = "version: 2\npatches:\n  maxNewPatches: 3\n";
    let policy = load(&[("socket.yml", text)]);
    match policy.source() {
        PolicySource::File { path, sha256 } => {
            assert_eq!(path, "socket.yml");
            assert_eq!(sha256, &hex::encode(Sha256::digest(text.as_bytes())));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(policy.max_new_patches(), Some(3));
    let yaml = load(&[("socket.yaml", text)]);
    assert!(matches!(yaml.source(), PolicySource::File { path, .. } if path == "socket.yaml"));
}

#[test]
fn bypass_ignores_the_file_but_keeps_defaults_and_flag_floor() {
    let overrides = PolicyOverrides {
        bypass: true,
        min_severity: Some((Some(1), OverrideSource::Flag)),
    };
    let fs = mem(&[(
        "socket.yml",
        "version: 2\npatches:\n  enabled: false\n  maxNewPatches: 1\n",
    )]);
    let (policy, _) = SelectionPolicy::load(&fs, &overrides).unwrap();
    assert_eq!(policy.source(), &PolicySource::Bypassed);
    assert!(policy.enabled());
    assert_eq!(policy.max_new_patches(), None);
    assert_eq!(policy.min_severity(), (Some(1), SeveritySource::Flag));
    let lock = strings(&["yarn.lock"]);
    assert!(policy
        .admits_root(&root("fixtures/x", &lock, false))
        .is_err());
    // An invalid file is not even read when bypassed.
    let broken = mem(&[("socket.yml", "version: 2\npatches: [\n")]);
    assert!(SelectionPolicy::load(&broken, &overrides).is_ok());
}

#[test]
fn severity_precedence_flag_env_file_default() {
    let fs = mem(&[("socket.yml", "version: 2\npatches:\n  minSeverity: high\n")]);
    let (p, _) = SelectionPolicy::load(&fs, &PolicyOverrides::default()).unwrap();
    assert_eq!(p.min_severity(), (Some(1), SeveritySource::File));
    let env = PolicyOverrides {
        bypass: false,
        min_severity: Some((Some(0), OverrideSource::Env)),
    };
    assert_eq!(
        SelectionPolicy::load(&fs, &env).unwrap().0.min_severity(),
        (Some(0), SeveritySource::Env)
    );
    let none = PolicyOverrides {
        bypass: false,
        min_severity: Some((None, OverrideSource::Flag)),
    };
    assert_eq!(
        SelectionPolicy::load(&fs, &none).unwrap().0.min_severity(),
        (None, SeveritySource::Flag)
    );
    assert_eq!(
        SelectionPolicy::unrestricted().min_severity(),
        (None, SeveritySource::Default)
    );
}

#[test]
fn severity_floor_filters_unknown_and_below() {
    let policy = load(&[(
        "socket.yml",
        "version: 2\npatches:\n  minSeverity: moderate\n",
    )]);
    assert!(policy.admits_severity(0).is_ok());
    assert!(policy.admits_severity(2).is_ok());
    let low = policy.admits_severity(3).unwrap_err();
    assert_eq!(low.code(), "policy_severity");
    assert_eq!(low.detail(), "low < medium");
    assert_eq!(
        policy.admits_severity(4).unwrap_err().detail(),
        "unknown < medium"
    );
    let lowest = load(&[("socket.yml", "version: 2\npatches:\n  minSeverity: low\n")]);
    assert!(lowest.admits_severity(3).is_ok());
    assert!(
        lowest.admits_severity(4).is_err(),
        "low still drops unknown severity"
    );
    assert!(SelectionPolicy::unrestricted().admits_severity(4).is_ok());
}

#[test]
fn floor_filter_uses_max_advisory_severity() {
    use crate::api::types::VulnerabilityResponse;
    use std::collections::HashMap;
    let patch = |uuid: &str, severities: &[&str]| PatchSearchResult {
        uuid: uuid.to_string(),
        purl: "pkg:npm/a@1.0.0".to_string(),
        published_at: String::new(),
        description: String::new(),
        license: String::new(),
        tier: "free".to_string(),
        vulnerabilities: severities
            .iter()
            .enumerate()
            .map(|(i, s)| {
                (
                    format!("GHSA-{i}"),
                    VulnerabilityResponse {
                        cves: vec![],
                        summary: String::new(),
                        severity: s.to_string(),
                        description: String::new(),
                    },
                )
            })
            .collect::<HashMap<_, _>>(),
    };
    let policy = load(&[("socket.yml", "version: 2\npatches:\n  minSeverity: high\n")]);
    let (kept, dropped) = policy.floor_filter(vec![
        patch("merged", &["LOW", "CRITICAL"]),
        patch("low", &["LOW"]),
        patch("none", &[]),
    ]);
    assert_eq!(
        kept.iter().map(|p| p.uuid.as_str()).collect::<Vec<_>>(),
        ["merged"]
    );
    assert_eq!(dropped.len(), 2);
}

#[test]
fn both_files_equal_different_and_one_invalid() {
    let a = "version: 2\npatches:\n  maxNewPatches: 2\n";
    let same = "# different bytes, same policy\nversion: \"2\"\npatches: {maxNewPatches: 2}\n";
    let policy = load(&[("socket.yml", a), ("socket.yaml", same)]);
    assert!(matches!(policy.source(), PolicySource::File { path, .. } if path == "socket.yml"));

    let other = "version: 2\npatches:\n  maxNewPatches: 3\n";
    let err = SelectionPolicy::load(
        &mem(&[("socket.yml", a), ("socket.yaml", other)]),
        &PolicyOverrides::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), "socket_yml_ambiguous");

    let broken = "version: 2\npatches: [\n";
    let err = SelectionPolicy::load(
        &mem(&[("socket.yml", a), ("socket.yaml", broken)]),
        &PolicyOverrides::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), "socket_yml_invalid");
    assert!(err.detail().starts_with("socket.yaml:"), "{}", err.detail());
}

#[test]
fn present_without_content_is_invalid_not_absent() {
    let mut fs = MemoryPolicyFs::default();
    fs.files
        .insert("socket.yml".to_string(), RootFile::PresentWithoutContent);
    let err = SelectionPolicy::load(&fs, &PolicyOverrides::default()).unwrap_err();
    assert_eq!(err.code(), "socket_yml_invalid");
}

#[test]
fn oversize_memory_file_is_invalid() {
    let mut fs = MemoryPolicyFs::default();
    fs.files.insert(
        "socket.yml".to_string(),
        RootFile::Present(vec![b' '; MAX_FILE_BYTES + 1]),
    );
    assert!(SelectionPolicy::load(&fs, &PolicyOverrides::default()).is_err());
}

#[test]
fn case_variant_is_not_read_and_warns() {
    let mut fs = mem(&[]);
    fs.root_names.push("Socket.yml".to_string());
    let (policy, warnings) = SelectionPolicy::load(&fs, &PolicyOverrides::default()).unwrap();
    assert_eq!(policy.source(), &PolicySource::None);
    assert_eq!(warnings[0].code, "socket_yml_name_case");
}

#[test]
fn error_display_names_file_key_and_remedy() {
    let err = SelectionPolicy::load(
        &mem(&[(
            "socket.yml",
            "version: 2\npatches:\n  minSeverity: severe\n",
        )]),
        &PolicyOverrides::default(),
    )
    .unwrap_err();
    let text = err.to_string();
    assert!(
        text.starts_with("socket.yml: patches.minSeverity: unknown severity `severe`"),
        "{text}"
    );
    assert!(text.contains("--no-socket-yml"), "{text}");
}

#[test]
fn marker_rule_all_ignored_or_any_included() {
    let policy = load(&[(
        "socket.yml",
        "version: 2\npatches:\n  ignorePaths: [\"**/yarn.lock\"]\n  includePaths: [\"/services/payments/\"]\n",
    )]);
    let both = strings(&["package.json", "yarn.lock"]);
    let yarn = strings(&["yarn.lock"]);
    // Not every marker ignored: the root stays.
    assert!(policy
        .admits_root(&root("services/payments", &both, false))
        .is_ok());
    assert_eq!(
        policy
            .admits_root(&root("services/payments", &yarn, false))
            .unwrap_err()
            .code(),
        "policy_path_excluded"
    );
    assert_eq!(
        policy
            .admits_root(&root("services/api", &both, false))
            .unwrap_err(),
        FilterReason::PathNotIncluded
    );
    // The repo-root project alone: `/*` plus `!/*/`.
    let only_root = load(&[(
        "socket.yml",
        "version: 2\npatches:\n  includePaths: [\"/*\", \"!/*/\"]\n",
    )]);
    let lock = strings(&["package-lock.json"]);
    assert!(only_root.admits_root(&root("", &lock, true)).is_ok());
    assert!(only_root.admits_root(&root("a", &lock, false)).is_err());
}

#[test]
fn deny_wins_over_include() {
    let policy = load(&[(
        "socket.yml",
        "version: 2\npatches:\n  includePaths: [\"/services/\"]\n  ignorePaths: [\"/services/legacy/\"]\n",
    )]);
    let lock = strings(&["package-lock.json"]);
    let err = policy
        .admits_root(&root("services/legacy", &lock, true))
        .unwrap_err();
    assert_eq!(err.detail(), "/services/legacy/ (patches.ignorePaths)");
}

#[test]
fn defaults_negation_and_project_ignore_paths() {
    let policy = load(&[(
        "socket.yml",
        "version: 2\nprojectIgnorePaths: [\"examples/**\"]\npatches:\n  ignorePaths: [\"!/e2e/tests/\"]\n",
    )]);
    let lock = strings(&["package-lock.json"]);
    assert!(policy.admits_root(&root("e2e/tests", &lock, false)).is_ok());
    assert!(policy
        .admits_root(&root("other/tests", &lock, false))
        .is_err());
    let err = policy
        .admits_root(&root("examples/demo", &lock, true))
        .unwrap_err();
    assert_eq!(err.detail(), "examples/** (projectIgnorePaths)");
    // An unrelated ignore never re-enables fixtures.
    let unrelated = load(&[(
        "socket.yml",
        "version: 2\npatches:\n  ignorePaths: [\"/legacy/\"]\n",
    )]);
    assert!(unrelated
        .admits_root(&root("a/fixtures", &lock, false))
        .is_err());
    // projectIgnorePaths without a patches block is honored too.
    let scanner_only = load(&[(
        "socket.yml",
        "version: 2\nprojectIgnorePaths:\n  - \"crates/*/tests/fixtures/**\"\n",
    )]);
    let cargo = strings(&["Cargo.lock"]);
    assert!(scanner_only
        .admits_root(&root("crates/x/tests/fixtures/app", &cargo, true))
        .is_err());
}

#[test]
fn ecosystems_and_packages() {
    let policy = load(&[(
        "socket.yml",
        "version: 2\npatches:\n  ecosystems: [npm, deno]\n  packages: [\"pkg:npm/lodash\", \"left-pad\", \"@std/path\"]\n  ignorePackages: [\"pkg:npm/left-pad@1.0.0\"]\n",
    )]);
    assert!(policy.admits_purl("pkg:npm/lodash@4.17.20").is_ok());
    assert!(policy.admits_purl("pkg:jsr/@std/path@1.0.0").is_ok());
    assert_eq!(
        policy.admits_purl("pkg:pypi/requests@2.0.0").unwrap_err(),
        FilterReason::Ecosystem
    );
    assert_eq!(
        policy.admits_purl("pkg:npm/qs@6.5.2").unwrap_err(),
        FilterReason::PackageNotListed
    );
    let err = policy.admits_purl("pkg:npm/left-pad@1.0.0").unwrap_err();
    assert_eq!(err.code(), "policy_package_ignored");
    assert_eq!(
        err.detail(),
        "pkg:npm/left-pad@1.0.0 (patches.ignorePackages)"
    );
    assert!(policy.admits_purl("pkg:npm/left-pad@1.1.0").is_ok());
    assert_eq!(
        policy.admits_purl("pkg:unknown/x@1").unwrap_err(),
        FilterReason::Ecosystem
    );
}

#[test]
fn package_spec_matching_grammar() {
    assert!(package_spec_matches("lodash", "pkg:npm/lodash@4.17.20"));
    assert!(package_spec_matches("core", "pkg:npm/%40babel/core@7.0.0"));
    assert!(package_spec_matches(
        "@babel/core",
        "pkg:npm/@babel/core@7.0.0"
    ));
    assert!(package_spec_matches(
        "Requests",
        "pkg:pypi/requests@2.0.0?artifact_id=x"
    ));
    assert!(package_spec_matches(
        "pkg:npm/lodash",
        "pkg:npm/lodash@1.0.0"
    ));
    assert!(!package_spec_matches(
        "pkg:npm/lodash",
        "pkg:npm/lodash-es@1.0.0"
    ));
    assert!(!package_spec_matches(
        "pkg:npm/lodash@1.0.1",
        "pkg:npm/lodash@1.0.0"
    ));
    assert!(!package_spec_matches("", "pkg:npm/lodash@1.0.0"));
    assert!(!package_spec_matches("pkg:", "pkg:npm/lodash@1.0.0"));
    assert!(package_spec_matches(
        "org.example:lib",
        "pkg:maven/org.example/lib@1.0"
    ));
}

#[test]
fn pypi_package_specs_compare_pep503_canonical_names() {
    // #910: PyPI purls are PEP 503-canonical, so every spelling pip
    // treats as the same project must match, in bare and purl specs.
    let purl = "pkg:pypi/typing-extensions@4.12.2";
    for spec in [
        "typing-extensions",
        "typing_extensions",
        "Typing_Extensions",
        "typing.extensions",
        "typing__extensions",
        "pkg:pypi/typing_extensions",
        "pkg:pypi/Typing.Extensions",
        "pkg:pypi/typing_extensions@4.12.2",
    ] {
        assert!(
            package_spec_matches(spec, purl),
            "{spec} should match {purl}"
        );
    }
    assert!(package_spec_matches(
        "zope_interface",
        "pkg:pypi/zope-interface@6.0"
    ));
    assert!(package_spec_matches(
        "ruamel.yaml",
        "pkg:pypi/ruamel-yaml@0.18.6"
    ));
    // A non-canonical purl (as a caller might pass) still matches.
    assert!(package_spec_matches(
        "typing-extensions",
        "pkg:pypi/typing_extensions@4.12.2"
    ));
    // Different projects and versions stay distinct.
    assert!(!package_spec_matches("typing_extension", purl));
    assert!(!package_spec_matches("typingextensions", purl));
    assert!(!package_spec_matches(
        "pkg:pypi/typing_extensions@4.12.3",
        purl
    ));
    assert!(!package_spec_matches("pkg:npm/typing_extensions", purl));
    // Other ecosystems keep their exact (case-folded) names.
    assert!(!package_spec_matches("left_pad", "pkg:npm/left-pad@1.3.0"));
    assert!(!package_spec_matches(
        "pkg:npm/left_pad",
        "pkg:npm/left-pad@1.3.0"
    ));
    // Cargo crate names fold as crates.io folds them: case and `_`/`-`.
    assert!(package_spec_matches(
        "pkg:cargo/cfg_if",
        "pkg:cargo/cfg-if@1.0.0"
    ));
    assert!(package_spec_matches(
        "pkg:cargo/inflector",
        "pkg:cargo/Inflector@0.11.4"
    ));
    assert!(!package_spec_matches(
        "pkg:cargo/cfgif",
        "pkg:cargo/cfg-if@1.0.0"
    ));
    // Bare Cargo specs fold too, so an ignore list naming `lazy_static`
    // skips the crate whatever spelling the purl carries.
    for purl in ["pkg:cargo/lazy-static@1.4.0", "pkg:cargo/lazy_static@1.4.0"] {
        assert!(package_spec_matches("lazy_static", purl));
        assert!(package_spec_matches("Lazy-Static", purl));
        assert!(!package_spec_matches("lazystatic", purl));
    }
    assert!(package_spec_matches(
        "inflector",
        "pkg:cargo/Inflector@0.11.4"
    ));
}

#[test]
fn pypi_ignore_and_allow_lists_use_pep503_names() {
    let purl = "pkg:pypi/typing-extensions@4.12.2";
    for spec in [
        "typing_extensions",
        "Typing_Extensions",
        "typing.extensions",
        "pkg:pypi/typing_extensions",
    ] {
        let policy = load(&[(
            "socket.yml",
            &format!("version: 2\npatches:\n  ignorePackages: [\"{spec}\"]\n"),
        )]);
        assert!(
            matches!(
                policy.admits_purl(purl),
                Err(FilterReason::PackageIgnored { .. })
            ),
            "ignorePackages {spec} must exclude {purl}"
        );
        let policy = load(&[(
            "socket.yml",
            &format!("version: 2\npatches:\n  packages: [\"{spec}\"]\n"),
        )]);
        assert!(
            policy.admits_purl(purl).is_ok(),
            "packages {spec} must admit {purl}"
        );
    }
}

/// A versioned PyPI spec names a release, and PEP 440 spells one release
/// several ways (`4.12.2`, `4.12.2.0`): `requirements.txt` keeps the
/// user's spelling, the registry and an installed copy the published one.
/// The stale rule and the hosted requirements rewrite read those
/// spellings as one release, and the spec matcher has to agree with them,
/// or a deny list fails open (#2881).
#[test]
fn a_versioned_pypi_spec_matches_every_pep440_spelling_of_its_release() {
    use crate::utils::pep440::versions_equal;
    use crate::utils::purl_key::pypi_same_release;
    let mut disagreements = Vec::new();
    for (spec_version, purl_version) in [
        ("4.12.2", "4.12.2"),
        ("4.12.2", "4.12.2.0"),
        ("4.12.2.0", "4.12.2"),
        ("04.12.2", "4.12.2"),
        ("v4.12.2", "4.12.2"),
        ("1.16", "1.16.0"),
        ("1.16.0", "1.16"),
        ("1.0rc1", "1.0RC1"),
        ("1.0rc1", "1.0.0-rc.1"),
        ("1.0.post1", "1.0-1"),
        ("1!2.0", "1!2"),
        ("1.0+local.1", "1.0.0+LOCAL-1"),
    ] {
        let spec = format!("pkg:pypi/Typing_Extensions@{spec_version}");
        let purl = format!("pkg:pypi/typing-extensions@{purl_version}");
        assert!(
            versions_equal(spec_version, purl_version),
            "{spec_version} {purl_version}"
        );
        assert!(pypi_same_release(&spec, &purl), "{spec} {purl}");
        if !package_spec_matches(&spec, &purl) {
            disagreements.push(format!("{spec} !~ {purl}"));
        }
    }
    assert!(
        disagreements.is_empty(),
        "the spec matcher calls these two releases; the stale rule and the hosted rewrite call \
         them one: {disagreements:#?}"
    );
    // Another release stays another release, and so does another project
    // or ecosystem at an equal version.
    for (spec, purl) in [
        ("pkg:pypi/six@4.12.2", "pkg:pypi/six@4.12.3"),
        ("pkg:pypi/six@4.12.2", "pkg:pypi/six@4.12.2.1"),
        ("pkg:pypi/six@1.0rc1", "pkg:pypi/six@1.0"),
        ("pkg:pypi/six@1.0", "pkg:pypi/six@1.0.post1"),
        ("pkg:pypi/six@1.0", "pkg:pypi/six@1!1.0"),
        ("pkg:pypi/six@1.0", "pkg:pypi/six@1.0+local"),
        ("pkg:pypi/six@1.16", "pkg:pypi/seven@1.16.0"),
        ("pkg:npm/six@1.16", "pkg:npm/six@1.16.0"),
        ("pkg:npm/six@1.16", "pkg:pypi/six@1.16.0"),
        ("pkg:cargo/six@1.16", "pkg:cargo/six@1.16.0"),
    ] {
        assert!(!package_spec_matches(spec, purl), "{spec} {purl}");
    }
    // A version PEP 440 cannot read still matches its own text, in any
    // case, and nothing else.
    assert!(package_spec_matches(
        "pkg:pypi/six@Not-A-Version",
        "pkg:pypi/six@not-a-version"
    ));
    assert!(!package_spec_matches(
        "pkg:pypi/six@not-a-version",
        "pkg:pypi/six@not-a-version.0"
    ));
}

/// The lists that read the matcher: a respelled pin is excluded by
/// `ignorePackages` and admitted by `packages`, whichever side carries
/// the padded spelling (#2881).
#[test]
fn pypi_ignore_and_allow_lists_match_pep440_spellings_of_a_release() {
    for (spec, purl) in [
        (
            "pkg:pypi/typing-extensions@4.12.2",
            "pkg:pypi/typing-extensions@4.12.2.0",
        ),
        (
            "pkg:pypi/typing_extensions@4.12.2.0",
            "pkg:pypi/typing-extensions@4.12.2",
        ),
        ("pkg:pypi/six@1.16", "pkg:pypi/six@1.16.0"),
    ] {
        let policy = load(&[(
            "socket.yml",
            &format!("version: 2\npatches:\n  ignorePackages: [\"{spec}\"]\n"),
        )]);
        assert!(
            matches!(
                policy.admits_purl(purl),
                Err(FilterReason::PackageIgnored { .. })
            ),
            "ignorePackages {spec} must exclude {purl}"
        );
        let policy = load(&[(
            "socket.yml",
            &format!("version: 2\npatches:\n  packages: [\"{spec}\"]\n"),
        )]);
        assert!(
            policy.admits_purl(purl).is_ok(),
            "packages {spec} must admit {purl}"
        );
    }
    // Another release of the project is neither excluded nor admitted.
    let policy = load(&[(
        "socket.yml",
        "version: 2\npatches:\n  ignorePackages: [\"pkg:pypi/six@1.16\"]\n",
    )]);
    assert!(policy.admits_purl("pkg:pypi/six@1.17.0").is_ok());
    let policy = load(&[(
        "socket.yml",
        "version: 2\npatches:\n  packages: [\"pkg:pypi/six@1.16\"]\n",
    )]);
    assert!(matches!(
        policy.admits_purl("pkg:pypi/six@1.17.0"),
        Err(FilterReason::PackageNotListed)
    ));
    // A selection filter's skip list reads the same matcher.
    let filter = super::filter::SelectionFilter::parse(
        br#"{"version": 1, "skip": {"packages": ["pkg:pypi/six@1.16"]}}"#,
    )
    .unwrap();
    let policy = load(&[("socket.yml", "version: 2\n")]).with_filter(filter);
    let err = policy.admits_purl("pkg:pypi/six@1.16.0").unwrap_err();
    assert_eq!(err.code(), "filter_package_skipped");
    assert!(policy.admits_purl("pkg:pypi/six@1.17.0").is_ok());
}

#[test]
fn composer_package_filters_match_release_identity_and_preserve_branch_case() {
    let policy = load(&[(
        "socket.yml",
        "version: 2\npatches:\n  ignorePackages: [pkg:composer/psr/log@3.0.2.0]\n",
    )]);
    assert!(matches!(
        policy.admits_purl("pkg:composer/psr/log@v3.0.2"),
        Err(FilterReason::PackageIgnored { .. })
    ));
    assert!(policy.admits_purl("pkg:composer/psr/log@3.0.3").is_ok());
    assert!(package_spec_matches(
        "pkg:composer/PSR/Log@3.0.2.0",
        "pkg:composer/psr/log@3.0.2"
    ));
    assert!(!package_spec_matches(
        "pkg:composer/psr/log@dev-Feature",
        "pkg:composer/psr/log@dev-feature"
    ));
}

/// A selection filter narrows beside the file's lists: its own reason
/// codes, its paths matched on their own list, and it survives a bypass.
#[test]
fn a_selection_filter_narrows_roots_and_packages_beside_the_file() {
    use super::filter::SelectionFilter;
    let filter = |json: &str| SelectionFilter::parse(json.as_bytes()).unwrap();
    let json = r#"{"version": 1, "skip": {
        "paths": ["/apps/admin/", "!/legacy/"],
        "packages": ["pkg:npm/left-pad"]
    }}"#;
    let yml = "version: 2\npatches:\n  ignorePaths: [\"/legacy/\"]\n  ignorePackages: [lodash]\n";
    let policy = load(&[("socket.yml", yml)]).with_filter(filter(json));
    let lock = strings(&["package-lock.json"]);

    let err = policy
        .admits_root(&root("apps/admin", &lock, true))
        .unwrap_err();
    assert_eq!(err.code(), "filter_path_skipped");
    assert_eq!(err.detail(), "/apps/admin/ (skip.paths)");
    assert!(policy.admits_root(&root("apps/web", &lock, true)).is_ok());
    // The filter's negation cannot re-include what socket.yml ignores.
    let err = policy
        .admits_root(&root("legacy", &lock, true))
        .unwrap_err();
    assert_eq!(err.code(), "policy_path_excluded");

    let err = policy.admits_purl("pkg:npm/left-pad@1.3.0").unwrap_err();
    assert_eq!(err.code(), "filter_package_skipped");
    assert_eq!(err.detail(), "pkg:npm/left-pad (skip.packages)");
    assert_eq!(
        policy
            .admits_purl("pkg:npm/lodash@4.17.20")
            .unwrap_err()
            .code(),
        "policy_package_ignored"
    );
    assert!(policy.admits_purl("pkg:npm/minimist@1.2.5").is_ok());

    // `--no-socket-yml` drops the file, not the invocation's filter.
    let overrides = PolicyOverrides {
        bypass: true,
        min_severity: None,
    };
    let bypassed = SelectionPolicy::load(&mem(&[("socket.yml", yml)]), &overrides)
        .unwrap()
        .0
        .with_filter(filter(json));
    assert!(bypassed.admits_root(&root("legacy", &lock, true)).is_ok());
    assert!(bypassed.admits_purl("pkg:npm/lodash@4.17.20").is_ok());
    assert!(bypassed.admits_purl("pkg:npm/left-pad@1.3.0").is_err());

    // The block names the filter only on a run that was given one.
    let block = policy_block(&policy, &[], &[]);
    assert_eq!(
        block["selectionFilter"],
        serde_json::json!({
            "sha256": hex::encode(Sha256::digest(json.as_bytes())),
            "skip": {"paths": 2, "packages": 1, "advisories": 0},
            "reachability": 0,
            "unlistedAdvisories": "patch",
        })
    );
    let plain = policy_block(&load(&[("socket.yml", yml)]), &[], &[]);
    assert!(plain.get("selectionFilter").is_none());
}

#[test]
fn enabled_false_is_reported_by_callers() {
    let policy = load(&[("socket.yml", "version: 2\npatches:\n  enabled: false\n")]);
    assert!(!policy.enabled());
    assert_eq!(FilterReason::Disabled.code(), "policy_disabled");
}

#[test]
fn min_severity_flag_values() {
    assert_eq!(parse_min_severity("none"), Ok(None));
    assert_eq!(parse_min_severity("NONE"), Ok(None));
    assert_eq!(parse_min_severity("Critical"), Ok(Some(0)));
    assert_eq!(parse_min_severity("moderate"), Ok(Some(2)));
    assert!(parse_min_severity("severe").is_err());
    assert!(parse_min_severity("").is_err());
}

#[test]
fn sanitize_strips_controls_and_truncates() {
    assert_eq!(sanitize("a\u{1b}[31mb\nc"), "a[31mbc");
    assert_eq!(sanitize(&"x".repeat(500)).chars().count(), 200);
}

#[test]
fn repo_relative_paths() {
    let root = Path::new("/r");
    assert_eq!(repo_relative(root, Path::new("/r")), "");
    assert_eq!(repo_relative(root, Path::new("/r/a/b")), "a/b");
    assert_eq!(repo_relative_checked(root, Path::new("/other")), None);
}

mod disk {
    use super::*;
    use std::fs;

    fn read(dir: &Path, name: &str) -> std::io::Result<RootFile> {
        DiskPolicyFs::new(dir).read_root_file(name, MAX_FILE_BYTES)
    }

    #[test]
    fn regular_file_absent_and_case_variant() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(read(tmp.path(), "socket.yml").unwrap(), RootFile::Absent);
        fs::write(tmp.path().join("Socket.yml"), "version: 2\n").unwrap();
        // Even on case-insensitive disks the exact name must be listed.
        assert_eq!(read(tmp.path(), "socket.yml").unwrap(), RootFile::Absent);
        assert_eq!(
            DiskPolicyFs::new(tmp.path()).case_variants(),
            vec!["Socket.yml".to_string()]
        );
        fs::write(tmp.path().join("socket.yaml"), "version: 2\n").unwrap();
        assert_eq!(
            read(tmp.path(), "socket.yaml").unwrap(),
            RootFile::Present(b"version: 2\n".to_vec())
        );
    }

    #[test]
    fn directory_and_oversize_are_errors() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join("socket.yml")).unwrap();
        assert!(read(tmp.path(), "socket.yml").is_err());
        fs::write(
            tmp.path().join("socket.yaml"),
            vec![b'#'; MAX_FILE_BYTES + 1],
        )
        .unwrap();
        assert!(read(tmp.path(), "socket.yaml").is_err());
        let err =
            SelectionPolicy::load(&DiskPolicyFs::new(tmp.path()), &PolicyOverrides::default())
                .unwrap_err();
        assert_eq!(err.code(), "socket_yml_invalid");
    }

    #[test]
    fn exactly_the_size_limit_is_fine() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("socket.yml"), vec![b'#'; MAX_FILE_BYTES]).unwrap();
        assert!(
            matches!(read(tmp.path(), "socket.yml").unwrap(), RootFile::Present(b) if b.len() == MAX_FILE_BYTES)
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_inside_is_followed_outside_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("config")).unwrap();
        fs::write(repo.join("config/policy.yml"), "version: 2\n").unwrap();
        std::os::unix::fs::symlink("config/policy.yml", repo.join("socket.yml")).unwrap();
        assert!(matches!(
            read(&repo, "socket.yml").unwrap(),
            RootFile::Present(_)
        ));

        fs::write(tmp.path().join("outside.yml"), "version: 2\n").unwrap();
        std::os::unix::fs::symlink("../outside.yml", repo.join("socket.yaml")).unwrap();
        let err = read(&repo, "socket.yaml").unwrap_err();
        assert!(err.to_string().contains("outside"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn fifo_is_refused_without_blocking() {
        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().join("socket.yml");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let err = read(tmp.path(), "socket.yml").unwrap_err();
        assert!(err.to_string().contains("regular file"), "{err}");
    }

    #[test]
    fn repo_root_lookup_git_dir_git_file_and_none() {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let repo = base.join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(repo.join("a/b")).unwrap();
        assert_eq!(find_repo_root(&repo.join("a/b")), repo);
        assert_eq!(find_repo_root(&repo), repo);

        let worktree = base.join("wt");
        fs::create_dir_all(worktree.join("sub")).unwrap();
        fs::write(worktree.join(".git"), "gitdir: /elsewhere\n").unwrap();
        assert_eq!(find_repo_root(&worktree.join("sub")), worktree);

        let bare = base.join("plain/x");
        fs::create_dir_all(&bare).unwrap();
        assert_eq!(find_repo_root(&bare), bare);
    }

    #[test]
    #[serial_test::serial(git_ceiling_env)]
    fn repo_root_lookup_honors_ceiling_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        fs::create_dir_all(base.join(".git")).unwrap();
        let cwd = base.join("ceiling/cwd");
        fs::create_dir_all(&cwd).unwrap();
        std::env::set_var("GIT_CEILING_DIRECTORIES", base.join("ceiling"));
        let found = find_repo_root(&cwd);
        std::env::remove_var("GIT_CEILING_DIRECTORIES");
        assert_eq!(found, cwd);
        assert_eq!(find_repo_root(&cwd), base);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_git_marks_the_repo_root() {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        fs::create_dir_all(base.join("gitdir")).unwrap();
        let repo = base.join("repo");
        fs::create_dir_all(repo.join("sub")).unwrap();
        std::os::unix::fs::symlink(base.join("gitdir"), repo.join(".git")).unwrap();
        assert_eq!(find_repo_root(&repo.join("sub")), repo);
    }
}

#[test]
fn this_repos_socket_yml_loads_and_excludes_its_fixtures() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (policy, warnings) =
        SelectionPolicy::load(&DiskPolicyFs::new(&repo), &PolicyOverrides::default())
            .expect("valid");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(matches!(policy.source(), PolicySource::File { path, .. } if path == "socket.yml"));
    let lock = strings(&["package-lock.json"]);
    let err = policy
        .admits_root(&root(
            "crates/socket-patch-core/tests/fixtures/redirect/npm",
            &lock,
            true,
        ))
        .unwrap_err();
    assert_eq!(
        err.detail(),
        "crates/socket-patch-core/tests/fixtures/** (projectIgnorePaths)"
    );
    assert!(policy.admits_root(&root("", &lock, true)).is_ok());
}

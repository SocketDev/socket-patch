use super::graph::{find_reference, Direction, Graph, Move};
use super::*;
use crate::formats::pnpm::{
    grammar, lock_version_major, sniff_lock_grammar, workspace, InstalledPackages, PnpmLock,
    PnpmLockGrammar,
};
use crate::vendor::lock_inventory::LockIntegrity;

const BOOT: &str = "---\nlockfileVersion: '9.0'\n\nimporters:\n  .:\n    configDependencies: {}\n\npackages:\n  '@s/pkg@1.2.3':\n    resolution: {integrity: sha512-BOOT}\n---\n";
const PROJECT: &str = r#"{
    "lockfileVersion": "13.0",
    "settings": {
        "integrityTarget": "tar",
        "overrides": {"@s/pkg@^1": "1.2.3"},
    },
    "projects": {
        ".": {},
        "apps/site": {"dependencies": {"@s/pkg": "1.2.3"}},
    },
    "packages": {
        "@s/pkg@1.2.3": {
            "resolution": {"tarball": "https://mirror.example/pkg.tgz"},
            "integrity": "sha512-PROJECT",
            "bundledDependencies": ["a", "@b/c",],
        },
        "other@file:local": {"version": "2.3.4"},
    },
}
"#;

#[test]
fn v13_boot_and_project_have_separate_identities_and_integrity_targets() {
    for prefix in ["", BOOT] {
        let text = format!("\u{feff}{prefix}{PROJECT}").replace('\n', "\r\n");
        assert_eq!(lock_version_major(&text), Some(13));
        assert_eq!(sniff_lock_grammar(&text), Ok(PnpmLockGrammar::V13));
        let lock = PnpmLock::parse(&text);
        assert!(lock.is_pnpm_lock());
        assert_eq!(lock.overrides(), [("@s/pkg@^1".into(), "1.2.3".into())]);
        assert!(lock.resolves("@s/pkg", "1.2.3"));
        assert!(!lock.resolves("other", "2.3.4"));
        let entries = lock.entries().unwrap();
        if !prefix.is_empty() {
            assert_eq!(entries.len(), 2);
            assert!(entries[0].pnpm_env);
            assert_eq!(
                entries[0].integrity,
                LockIntegrity::Sri("sha512-BOOT".into())
            );
        } else {
            assert_eq!(entries.len(), 1);
        }
        let pkg = entries.last().unwrap();
        assert_eq!(pkg.purl, "pkg:npm/@s/pkg@1.2.3");
        assert!(!pkg.pnpm_env);
        assert_eq!(
            pkg.resolved.as_deref(),
            Some("https://mirror.example/pkg.tgz")
        );
        assert_eq!(
            pkg.integrity,
            LockIntegrity::TarSri("sha512-PROJECT".into())
        );
        assert!(workspace::lock_text_has_member_importers(&text));
        assert_eq!(
            workspace::lock_text_member_importers_exact(&text).unwrap(),
            ["apps/site"]
        );
        let packages = grammar::entries(&text);
        let file = packages.last().unwrap();
        assert_eq!(grammar::entry_field(file, "version"), Some("2.3.4"));
        assert_eq!(
            grammar::entry_bundled(&packages[packages.len() - 2]),
            Some(Bundled::Names(vec!["a", "@b/c"]))
        );
        let installed = InstalledPackages::from_lock_text(&text).unwrap();
        assert!(installed.contains("@s/pkg", "1.2.3"));
        assert!(installed.contains("other", "2.3.4"));
    }
}

#[test]
fn v13_current_lock_in_the_store_still_uses_suffixed_yaml() {
    let text = "lockfileVersion: '13.0'\npackages:\n  'a@2.1.0(b@2.0.0)':\n    resolution: {integrity: sha512-A}\nsnapshots: {}\n";
    let installed = InstalledPackages::from_lock_text(text).unwrap();
    assert!(installed.contains("a", "2.1.0"));
    assert!(!installed.contains("a", "2.0.0"));
    assert!(sniff_lock_grammar(text).is_err());
}

#[test]
fn v13_resolution_splices_keep_other_metadata_in_both_field_orders() {
    for body in [
        r#"{"integrity":"original","custom":[1,2],"resolution":{"tarball":"https://up.example/t.tgz"},}"#,
        r#"{"resolution":{"tarball":"https://up.example/t.tgz"},"custom":[1,2],"integrity":"original"}"#,
        r#"{"integrity":"original","custom":[1,2]}"#,
    ] {
        let text = format!(r#"{{"lockfileVersion":"13.0","packages":{{"p@1.0.0":{body}}}}}"#);
        let mut patched = text.clone();
        let r = grammar::resolution(&grammar::entries(&text)[0]).unwrap();
        let url = "https://patch.example/t.tgz?x=1&y=2";
        patched.replace_range(r.range.clone(), &r.rewrite("new", Some(url)));
        let p = decode(&patched).unwrap();
        let entry = &p["packages"]["p@1.0.0"];
        assert_eq!(entry["custom"], serde_json::json!([1, 2]));
        assert_eq!(entry["resolution"]["tarball"], url);
        assert_eq!(entry["integrity"], "new");
        let r = grammar::resolution(&grammar::entries(&patched)[0]).unwrap();
        let mut restored = patched.clone();
        restored.replace_range(r.range.clone(), &r.rewrite("original", None));
        let r = decode(&restored).unwrap();
        let entry = &r["packages"]["p@1.0.0"];
        assert_eq!(entry["integrity"], "original");
        assert_eq!(entry["custom"], serde_json::json!([1, 2]));
        assert!(entry.get("resolution").is_none());
    }
}

#[test]
fn v13_ambiguous_incomplete_and_future_project_documents_fail_closed() {
    for text in [
        PROJECT.replace("13.0", "13.1"),
        PROJECT.replace("13.0", "14.0"),
        PROJECT.replace(r#""tar""#, r#""unknown""#),
        PROJECT.replace("\"packages\":", "/* invalid */ \"packages\":"),
        PROJECT.replace("\"integrity\":", "\"integrity\":\"other\",\"integrity\":"),
        PROJECT.replace("\"packages\":", "\"packages\":{}, \"packages\":"),
        PROJECT.replace("\"@s/pkg@1.2.3\"", r#""@s\u002fpkg@1.2.3""#),
        PROJECT.replace("\"projects\":", "\"importers\":"),
        PROJECT.trim_end().trim_end_matches('}').to_owned(),
        format!("{PROJECT}---\n{PROJECT}"),
    ] {
        assert!(checked_project(&text).is_err(), "{text}");
        assert!(PnpmLock::parse(&text).entries().is_none(), "{text}");
    }
}

#[test]
fn v13_deduped_optional_peers_cannot_be_safely_rekeyed() {
    // pnpm 12.19 and 12.25 can collapse a missing and a resolved
    // optional peer into one binding. Its next install can split them,
    // keeping the original release alongside the overridden one.
    let source = r#"{
        "lockfileVersion":"13.0",
        "settings":{"dedupePeerDependents":true},
        "packages":{
            "host@1.0.0":{"integrity":"sha512-I"},
            "user@1.0.0":{"peerDependencies":{
                "host":{"specifier":"^1.0.0","version":"1.0.0","optional":true}
            }}
        }
    }"#;
    let mut graph = Graph::parse(source).unwrap();
    let entry = graph.package("host@1.0.0").unwrap().clone();
    let change = Move {
        name: "host",
        version: "1.0.0",
        from: "1.0.0",
        to: "socket-11111111:1.0.0",
        direction: Direction::Override,
    };
    let why = graph.move_release(&change, entry).unwrap_err();
    assert!(why.contains("optional peer"), "{why}");
    assert_eq!(graph.render(), source);
}

#[test]
fn v13_moves_nested_peer_bindings_without_touching_ranges_or_other_releases() {
    let src = r#"{
        "lockfileVersion":"13.0",
        "projects":{"apps/web":{"optionalDependencies":{
            "p":{"specifier":"~1.0.0","version":"1.0.0","optional":true},
            "a":{"specifier":"2.0.0","with":{"b":{"version":"3.0.0","with":{"p":"1.0.0"}}}}
        }}},
        "packages":{
            "p@1.0.0":{"integrity":"sha512-I"},
            "p@2.0.0":{"integrity":"sha512-J"},
            "a@2.0.0":{
                "peerDependencies":{"p":"1.0.0"},
                "snapshots":[
                    {"peerDependencies":{"p":{"version":"1.0.0","below":true}}},
                    {"peerDependencies":{"p":{"version":"2.0.0","below":true}}}
                ]
            },
            "b@3.0.0":{"optionalDependencies":{"p":"1.0.0"}}
        },
        "time":{"p@1.0.0":"2026-06-01"},
        "other":{"p":"1.0.0"}
    }"#;
    let mut graph = Graph::parse(src).unwrap();
    let spec = "file:.socket/vendor/npm/patch/p-1.0.0.tgz";
    let change = Move {
        name: "p",
        version: "1.0.0",
        from: "1.0.0",
        to: spec,
        direction: Direction::Override,
    };
    let original = graph.package("p@1.0.0").unwrap().clone();
    let specs = graph.move_release(&change, original.clone()).unwrap();
    assert!(graph
        .render()
        .contains(r#""p":{"version":"2.0.0","below":true}"#));
    let result = decode(&graph.render()).unwrap();
    let deps = &result["projects"]["apps/web"]["optionalDependencies"];
    assert_eq!(
        deps["p"]["specifier"],
        "file:../../.socket/vendor/npm/patch/p-1.0.0.tgz"
    );
    assert_eq!(deps["p"]["version"], spec);
    assert_eq!(deps["p"]["optional"], true);
    assert_eq!(deps["a"]["with"]["b"]["with"]["p"], spec);
    let a = &result["packages"]["a@2.0.0"];
    assert_eq!(a["peerDependencies"]["p"], "1.0.0");
    assert_eq!(
        a["snapshots"][0]["peerDependencies"]["p"]["version"],
        "2.0.0"
    );
    assert!(find_reference(a, &|name, v| name == "p" && v == spec).is_some());
    assert_eq!(
        result["packages"]["b@3.0.0"]["optionalDependencies"]["p"],
        spec
    );
    assert_eq!(result["other"]["p"], "1.0.0");
    assert_eq!(result["time"][format!("p@{spec}")], "2026-06-01");
    let inverse = Move {
        name: "p",
        version: "1.0.0",
        from: spec,
        to: "1.0.0",
        direction: Direction::Restore(&|project, _| {
            specs.get(project).map(|(original, _)| original.clone())
        }),
    };
    graph.move_release(&inverse, original).unwrap();
    assert_eq!(decode(&graph.render()).unwrap(), decode(src).unwrap());
}

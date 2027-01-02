//! Scratch probe of the ledger's `tools/rows/pnpmgates` (never on `main`):
//! the two "a hosted parent depends on the target" refusals, the YAML
//! lock's (`check_hosted_dependents`, behind `check_rewritable_refs_with`)
//! and the JSON lock's (`v13::preflight`), on the same dependency shapes.
use super::*;

const HOSTED: &str = "https://patch.socket.dev/patch/npm/mid/1.0.0/\
     9ee29ee2-9ee2-49ee-829e-e29ee29ee29e/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb/mid-1.0.0.tgz";
const LOCAL: &str = "file:.socket/vendor/npm/bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb/mid-1.0.0.tgz";
const OTHER: &str = "https://registry.npmjs.org/mid/-/mid-1.0.0.tgz";
const ELSEWHERE: &str = "https://example.com/tarballs/mid-1.0.0.tgz";

#[derive(Clone, Copy)]
struct Parent {
    what: &'static str,
    /// The token after `mid@` in the packages key.
    token: &'static str,
    tarball: Option<&'static str>,
}

const PARENTS: &[Parent] = &[
    Parent {
        what: "the default registry",
        token: "1.0.0",
        tarball: None,
    },
    Parent {
        what: "a hosted pin in place",
        token: "1.0.0",
        tarball: Some(HOSTED),
    },
    Parent {
        what: "a hosted pin by named registry",
        token: "socket-bbbbbbbb:1.0.0",
        tarball: Some(HOSTED),
    },
    Parent {
        what: "the registry, tarball recorded",
        token: "1.0.0",
        tarball: Some(OTHER),
    },
    Parent {
        what: "a tarball on another host",
        token: "1.0.0",
        tarball: Some(ELSEWHERE),
    },
    Parent {
        what: "a vendored file",
        token: LOCAL,
        tarball: Some(LOCAL),
    },
];

fn v9(parent: Parent, group: &str, leaf_ref: &str) -> String {
    let resolution = match parent.tarball {
        Some(t) => format!("{{integrity: sha512-MID==, tarball: {t}}}"),
        None => "{integrity: sha512-MID==}".to_string(),
    };
    let key = format!("mid@{}", parent.token);
    format!(
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      mid:\n        \
         specifier: 1.0.0\n        version: {token}\n\npackages:\n\n  leaf@1.0.0:\n    resolution: \
         {{integrity: sha512-LEAF==}}\n\n  {key}:\n    resolution: {resolution}\n\nsnapshots:\n\n  \
         leaf@1.0.0: {{}}\n\n  {key}:\n    {group}:\n      leaf: {leaf_ref}\n",
        token = parent.token,
    )
}

fn v13(parent: Parent, group: &str, leaf_ref: &str, peer: bool) -> String {
    let resolution = match parent.tarball {
        Some(t) => format!("\"resolution\": {{\"tarball\": \"{t}\"}}, "),
        None => String::new(),
    };
    let edge = if peer {
        format!("{{\"version\": \"{leaf_ref}\"}}")
    } else {
        format!("\"{leaf_ref}\"")
    };
    format!(
        "{{\"lockfileVersion\": \"13.0\", \"settings\": {{\"autoInstallPeers\": true}}, \
         \"projects\": {{\".\": {{\"dependencies\": {{\"mid\": \"{token}\"}}}}}}, \"packages\": {{\
         \"leaf@1.0.0\": {{\"integrity\": \"sha512-LEAF==\"}}, \"mid@{token}\": {{{resolution}\
         \"integrity\": \"sha512-MID==\", \"{group}\": {{\"leaf\": {edge}}}}}}}}}",
        token = parent.token,
    )
}

fn short(detail: &str) -> String {
    let d = detail.replace(HOSTED, "<hosted>");
    d.chars().take(96).collect()
}

fn ask_v9(text: &str) -> String {
    let lines = split_lines(text);
    let index = LockIndex::build(&lines);
    let new_key = "leaf@file:.socket/vendor/npm/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/leaf-1.0.0.tgz";
    for indexed in [None, Some(&index)] {
        let first = check_rewritable_refs_with(&lines, "leaf", "1.0.0", indexed, Some(new_key));
        let second = check_hosted_dependents(&lines, "leaf", "1.0.0", indexed);
        if indexed.is_some() {
            return match (first, second) {
                (Err(e), _) => format!("REFUSED (shape): {}", short(&e)),
                (Ok(()), Err(e)) => format!("REFUSED (hosted parent): {}", short(&e)),
                (Ok(()), Ok(())) => "ok".to_string(),
            };
        }
    }
    unreachable!()
}

fn ask_v13(text: &str) -> String {
    let graph = match Graph::parse(text) {
        Ok(graph) => graph,
        Err(e) => return format!("UNPARSED: {e}"),
    };
    match v13::preflight(&graph, "leaf", "1.0.0") {
        Ok(()) => "ok".to_string(),
        Err(outcome) => match *outcome {
            VendorOutcome::Refused { code, detail } => {
                let kind = if detail.contains("from a hosted patch") {
                    "hosted parent"
                } else {
                    "shape"
                };
                format!("REFUSED ({kind}; {code}): {}", short(&detail))
            }
            VendorOutcome::Done { .. } => "done?".to_string(),
        },
    }
}

#[test]
fn zz_probe_hosted_parent_gates() {
    let verdict = |s: &str| {
        if s.starts_with("REFUSED (hosted parent") {
            "refuse"
        } else if s.starts_with("REFUSED") {
            "shape"
        } else if s == "ok" {
            "ok"
        } else {
            "other"
        }
    };
    let mut differ = 0;
    for parent in PARENTS {
        for (group, leaf_ref) in [
            ("dependencies", "1.0.0"),
            ("optionalDependencies", "1.0.0"),
            ("dependencies", "2.0.0"),
        ] {
            let a = ask_v9(&v9(*parent, group, leaf_ref));
            let b = ask_v13(&v13(*parent, group, leaf_ref, false));
            let same = verdict(&a) == verdict(&b);
            differ += usize::from(!same);
            println!(
                "ROW {:<32} {:<22} leaf {:<6} | yaml: {:<8} | json: {:<8} | {}",
                parent.what,
                group,
                leaf_ref,
                verdict(&a),
                verdict(&b),
                if same { "agree" } else { "DIFFER" }
            );
            if !same || verdict(&a) == "other" || verdict(&b) == "other" {
                println!("    yaml: {a}\n    json: {b}");
            }
        }
        // A peer the parent binds to the target: the JSON lock states the
        // binding on the parent; the YAML lock lists a resolved peer among
        // the snapshot's dependencies under a suffixed key.
        let yaml = v9(*parent, "dependencies", "1.0.0").replacen(
            &format!("snapshots:\n\n  leaf@1.0.0: {{}}\n\n  mid@{}:", parent.token),
            &format!(
                "snapshots:\n\n  leaf@1.0.0: {{}}\n\n  mid@{}(leaf@1.0.0):",
                parent.token
            ),
            1,
        );
        let a = ask_v9(&yaml);
        let b = ask_v13(&v13(*parent, "peerDependencies", "1.0.0", true));
        let same = verdict(&a) == verdict(&b);
        differ += usize::from(!same);
        println!(
            "ROW {:<32} {:<22} leaf {:<6} | yaml: {:<8} | json: {:<8} | {}",
            parent.what,
            "a bound peer",
            "1.0.0",
            verdict(&a),
            verdict(&b),
            if same { "agree" } else { "DIFFER" }
        );
        if !same || verdict(&a) == "other" || verdict(&b) == "other" {
            println!("    yaml: {a}\n    json: {b}");
        }
    }
    println!("ROWS that differ: {differ}");
}

/// The refusals of `v13::preflight` no test runs (the 01-02 04Z mutants
/// 120 to 126), each on `main`'s code.
#[test]
fn zz_probe_v13_preflight_guards() {
    let ask = |what: &str, text: &str| println!("GUARD {what:<58} | {}", ask_v13(text));
    let head = "{\"lockfileVersion\": \"13.0\", \"settings\": {\"autoInstallPeers\": true}, ";
    ask(
        "a control: one registry entry, declared by version",
        &format!("{head}\"projects\": {{\".\": {{\"dependencies\": {{\"leaf\": \"1.0.0\"}}}}}}, \"packages\": {{\"leaf@1.0.0\": {{\"integrity\": \"sha512-LEAF==\"}}}}}}"),
    );
    ask(
        "no packages entry for the release",
        &format!("{head}\"projects\": {{\".\": {{\"dependencies\": {{\"leaf\": \"2.0.0\"}}}}}}, \"packages\": {{\"leaf@2.0.0\": {{\"integrity\": \"sha512-LEAF==\"}}}}}}"),
    );
    ask(
        "the release under its registry key and a vendored key",
        &format!("{head}\"projects\": {{\".\": {{\"dependencies\": {{\"leaf\": \"1.0.0\"}}}}}}, \"packages\": {{\"leaf@1.0.0\": {{\"integrity\": \"sha512-LEAF==\"}}, \"leaf@file:.socket/vendor/npm/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/leaf-1.0.0.tgz\": {{\"resolution\": {{\"tarball\": \"file:.socket/vendor/npm/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/leaf-1.0.0.tgz\"}}, \"integrity\": \"sha512-LEAF==\", \"version\": \"1.0.0\"}}}}}}"),
    );
    ask(
        "an entry with no registry integrity (a git resolution)",
        &format!("{head}\"projects\": {{\".\": {{\"dependencies\": {{\"leaf\": \"1.0.0\"}}}}}}, \"packages\": {{\"leaf@1.0.0\": {{\"resolution\": {{\"type\": \"git\", \"repo\": \"https://example.com/leaf.git\", \"commit\": \"abc\"}}}}}}}}"),
    );
    ask(
        "a revision-pinned entry",
        &format!("{head}\"projects\": {{\".\": {{\"dependencies\": {{\"leaf\": \"1.0.0\"}}}}}}, \"packages\": {{\"leaf@1.0.0\": {{\"integrity\": \"sha512-LEAF==\", \"revision\": \"r1\"}}}}}}"),
    );
    ask(
        "the release installed under another name (an alias)",
        &format!("{head}\"projects\": {{\".\": {{\"dependencies\": {{\"pad\": {{\"specifier\": \"npm:leaf@1.0.0\", \"version\": \"leaf@1.0.0\"}}}}}}}}, \"packages\": {{\"leaf@1.0.0\": {{\"integrity\": \"sha512-LEAF==\"}}}}}}"),
    );
    ask(
        "declared by a range that admits the release",
        &format!("{head}\"projects\": {{\".\": {{\"dependencies\": {{\"leaf\": {{\"specifier\": \"^1.0.0\", \"version\": \"1.0.0\"}}}}}}}}, \"packages\": {{\"leaf@1.0.0\": {{\"integrity\": \"sha512-LEAF==\"}}}}}}"),
    );
    ask(
        "declared by a dist-tag",
        &format!("{head}\"projects\": {{\".\": {{\"dependencies\": {{\"leaf\": {{\"specifier\": \"latest\", \"version\": \"1.0.0\"}}}}}}}}, \"packages\": {{\"leaf@1.0.0\": {{\"integrity\": \"sha512-LEAF==\"}}}}}}"),
    );
    ask(
        "resolved through a catalog whose range admits it",
        &format!("{{\"lockfileVersion\": \"13.0\", \"settings\": {{\"autoInstallPeers\": true, \"catalogs\": {{\"default\": {{\"leaf\": {{\"specifier\": \"^1.0.0\", \"version\": \"1.0.0\"}}}}}}}}, \"projects\": {{\".\": {{\"dependencies\": {{\"leaf\": \"catalog:\"}}}}}}, \"packages\": {{\"leaf@1.0.0\": {{\"integrity\": \"sha512-LEAF==\"}}}}}}"),
    );
    ask(
        "a catalog entry nobody consumes",
        &format!("{{\"lockfileVersion\": \"13.0\", \"settings\": {{\"autoInstallPeers\": true, \"catalogs\": {{\"default\": {{\"leaf\": {{\"specifier\": \"^1.0.0\", \"version\": \"1.0.0\"}}}}}}}}, \"projects\": {{\".\": {{\"dependencies\": {{\"leaf\": \"1.0.0\"}}}}}}, \"packages\": {{\"leaf@1.0.0\": {{\"integrity\": \"sha512-LEAF==\"}}}}}}"),
    );
    ask(
        "an optional peer of another package, peers deduplicated",
        &format!("{{\"lockfileVersion\": \"13.0\", \"settings\": {{\"autoInstallPeers\": true, \"dedupePeerDependents\": true}}, \"projects\": {{\".\": {{\"dependencies\": {{\"leaf\": \"1.0.0\", \"host\": \"1.0.0\"}}}}}}, \"packages\": {{\"leaf@1.0.0\": {{\"integrity\": \"sha512-LEAF==\"}}, \"host@1.0.0\": {{\"integrity\": \"sha512-HOST==\", \"peerDependencies\": {{\"leaf\": {{\"version\": \"1.0.0\", \"optional\": true}}}}}}}}}}"),
    );
}

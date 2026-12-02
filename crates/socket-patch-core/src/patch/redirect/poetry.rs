//! Hosted (URL-source) redirects for `poetry.lock`, every lock generation
//! Poetry 1.0+ has written. Poetry 0.12 (format `"0"`) ignores URL sources and
//! is refused by the shared rewriter. See `crate::utils::poetry_lock`.

use std::collections::BTreeMap;

use serde_json::Value;

use super::{DepOverride, FileEdit, RewriteResult, RewriteWarning};
use crate::crawlers::python_crawler::canonicalize_pypi_name;
use crate::utils::poetry_lock::{
    lock_wiring, lock_writer, pyproject_source_constraints, rewrite_poetry_lock_all_with_version,
    source_constraint_advisory, source_constraint_break, source_constraint_refusal, LockBatch,
    LockStep, LockWriter, PoetryLockDep,
};

pub(super) fn rewrite_poetry(
    files: &BTreeMap<String, String>,
    overrides: &[DepOverride],
    result: &mut RewriteResult,
) {
    let locks: Vec<(&String, &String)> = files
        .iter()
        .filter(|(path, _)| path.as_str() == "poetry.lock" || path.ends_with("/poetry.lock"))
        .collect();
    if locks.is_empty() {
        return;
    }
    // Intake gate ONCE per dep, not once per lock file (uv parity).
    let mut usable: Vec<(&DepOverride, &str)> = Vec::new();
    for dep in overrides.iter().filter(|dep| dep.ecosystem == "pypi") {
        result.python_lock_uuids.insert(dep.patch_uuid.clone());
        match dep.integrity.sha256.as_deref() {
            Some(sha256) => usable.push((dep, sha256)),
            None => result.warnings.push(RewriteWarning {
                code: "redirect_poetry_missing_sha256".into(),
                detail: format!("{} has no SHA-256 integrity", dep.name),
            }),
        }
    }
    for (path, original) in locks {
        // A pyproject `source = "…"` constraint on the dep (#1282). Poetry
        // 1.3 – 2.2 fail every install of a lock that sources it from a URL,
        // and every 1.3+ fails a lock-version 1.0 / 1.1 one (#1503), so such
        // a lock is refused; Poetry 2.3+'s are warned. The constraint lives in
        // the pyproject beside the lock.
        let pyproject_path = format!(
            "{}pyproject.toml",
            path.strip_suffix("poetry.lock").unwrap_or("")
        );
        let constraints = files
            .get(&pyproject_path)
            .map(|text| pyproject_source_constraints(text))
            .unwrap_or_default();
        let constraint = |dep: &DepOverride| constraints.get(&canonicalize_pypi_name(&dep.name));
        let mut usable = usable.clone();
        let breaks = if constraints.is_empty() {
            None
        } else {
            source_constraint_break(original)
        };
        if let Some(why) = &breaks {
            usable.retain(|&(dep, _)| {
                // A dep the lock doesn't list keeps its `entry_not_found`
                // report; one it lists (even already redirected) is refused.
                let Some(source) = constraint(dep) else {
                    return true;
                };
                let Some(wired) = lock_wiring(original, &dep.name, &dep.version) else {
                    return true;
                };
                result
                    .refused_python_lock_uuids
                    .insert(dep.patch_uuid.clone());
                result.warnings.push(RewriteWarning {
                    code: "redirect_poetry_lock_unsupported".into(),
                    detail: format!(
                        "{path}: {}",
                        source_constraint_refusal(
                            &pyproject_path,
                            path,
                            &dep.name,
                            &dep.version,
                            source,
                            "URL",
                            wired,
                            why,
                        )
                    ),
                });
                false
            });
        }
        let deps: Vec<PoetryLockDep> = usable
            .iter()
            .map(|&(dep, sha256)| PoetryLockDep {
                name: &dep.name,
                version: &dep.version,
                source_type: "url",
                source_url: &dep.artifact_url,
                filename: dep.artifact_url.rsplit('/').next().unwrap_or(""),
                sha256,
            })
            .collect();
        // Every dep is rewritten over one parse and one render of the lock.
        let (
            LockBatch {
                text: content,
                steps,
            },
            batch_lock_version,
        ) = rewrite_poetry_lock_all_with_version(original, &deps);
        let mut stale_warned = false;
        // `lock_writer` reads only the first line and `[metadata]
        // lock-version`, which no package rewrite touches: judged once, from
        // the batch's parse when it has one.
        let mut stale_writer: Option<Option<LockWriter>> = None;
        for (&(dep, _), step) in usable.iter().zip(steps) {
            match step {
                LockStep::Rewritten(edits) => {
                    for (original, new) in edits {
                        result.edits.push(FileEdit {
                            path: path.clone(),
                            kind: "redirect_poetry_lock_package".into(),
                            action: "rewritten".into(),
                            key: Some(format!("{}@{}", dep.name, dep.version)),
                            original: Some(Value::String(original)),
                            new: Some(Value::String(new)),
                        });
                    }
                    result
                        .confirmed_python_lock_uuids
                        .insert(dep.patch_uuid.clone());
                    if let Some(source) = constraint(dep) {
                        result.warnings.push(RewriteWarning {
                            code: "redirect_poetry_source_constraint".into(),
                            detail: source_constraint_advisory(
                                &pyproject_path,
                                path,
                                &dep.name,
                                source,
                            ),
                        });
                    }
                    if !stale_warned {
                        if let Some(writer) = *stale_writer.get_or_insert_with(|| {
                            lock_writer(&content, batch_lock_version.as_deref())
                                .filter(|writer| writer.is_pre_1_4())
                        }) {
                            stale_warned = true;
                            // Poetry 1.0 installs url sources through pip, which reads
                            // the hash from the URL fragment; pip 22.3–23.0 take the
                            // rest of the fragment (`&#egg=<name>`, appended by Poetry)
                            // as part of the digest and refuse the install (measured;
                            // pip <= 22.2 and >= 23.1 install and verify).
                            let pip_note = if writer == LockWriter::Format("1.0") {
                                " Poetry 1.0 installs through pip: pip 22.3–23.0 misparse the \
                                 hash fragment and refuse the install (fail-closed) — use pip \
                                 <= 22.2 or >= 23.1 in the virtualenv."
                            } else {
                                ""
                            };
                            result.warnings.push(RewriteWarning {
                                code: "redirect_poetry_stale_install_risk".into(),
                                detail: format!(
                                    "{path} was written by Poetry < 1.4, which does not replace \
                                     an already-installed package at the same version: an \
                                     existing virtualenv keeps the upstream {} until it is \
                                     recreated (or the package is `pip uninstall`ed) before \
                                     `poetry install`; fresh installs pick up the patched \
                                     wheel.{pip_note}",
                                    dep.name
                                ),
                            });
                        }
                    }
                }
                // Already redirected to this artifact (idempotent re-scan).
                LockStep::Unchanged => {
                    result
                        .confirmed_python_lock_uuids
                        .insert(dep.patch_uuid.clone());
                    if let Some(source) = constraint(dep) {
                        result.warnings.push(RewriteWarning {
                            code: "redirect_poetry_source_constraint".into(),
                            detail: source_constraint_advisory(
                                &pyproject_path,
                                path,
                                &dep.name,
                                source,
                            ),
                        });
                    }
                }
                LockStep::NotFound => result.warnings.push(RewriteWarning {
                    code: "redirect_poetry_entry_not_found".into(),
                    detail: format!("no {path} entry for {}@{}", dep.name, dep.version),
                }),
                LockStep::Refused(detail) => {
                    result
                        .refused_python_lock_uuids
                        .insert(dep.patch_uuid.clone());
                    result.warnings.push(RewriteWarning {
                        code: "redirect_poetry_lock_unsupported".into(),
                        detail: format!("{path}: {detail}"),
                    });
                }
            }
        }
        if content != *original {
            result.files.insert(path.clone(), content);
        }
    }
}

#[cfg(test)]
mod equivalence_tests {
    use super::*;
    use crate::patch::redirect::Integrity;

    const VERSIONS: &[&str] = &[
        "0.12.17", "1.0.10", "1.1.15", "1.2.2", "1.3.2", "1.4.2", "1.5.1", "1.6.1", "1.7.1",
        "1.8.5", "2.0.1", "2.1.4", "2.2.1", "2.3.4", "2.4.3",
    ];
    const SHA: &str = "34b97092d7e0a3a8cf7cd10e386f401b3737364026c45e622aa02903dffe0f07";

    fn fixture(version: &str) -> String {
        std::fs::read_to_string(format!(
            "{}/tests/fixtures/poetry/{version}/poetry.lock",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
        .replace("\r\n", "\n")
    }

    /// The single-package native fixture grown to `extra` more packages
    /// (clones of the urllib3 unit, with their legacy integrity entries).
    fn grown(version: &str, extra: usize) -> String {
        let lock = fixture(version);
        let meta = lock.find("\n[metadata]").unwrap();
        let first = lock.find("[[package]]").unwrap();
        let unit = &lock[first..meta];
        let mut out = lock[..meta].to_string();
        for i in 0..extra {
            out.push('\n');
            out.push_str(&unit.replace("name = \"urllib3\"", &format!("name = \"pkg{i}\"")));
        }
        let mut tail = lock[meta..].to_string();
        let entries: String = (0..extra).map(|i| format!("\npkg{i} = []")).collect();
        tail = tail.replacen("\nurllib3 = []", &format!("\nurllib3 = []{entries}"), 1);
        out + &tail
    }

    fn dep(name: &str, version: &str, sha256: Option<&str>, uuid: usize) -> DepOverride {
        let wheel = format!("{name}-{version}-py2.py3-none-any.whl");
        DepOverride {
            ecosystem: "pypi".into(),
            name: name.into(),
            namespace: None,
            version: version.into(),
            token: String::new(),
            patch_uuid: format!("00000000-0000-4000-8000-{uuid:012}"),
            artifact_url: format!("https://patch.socket.dev/patch/pypi/{name}/{uuid}/{wheel}"),
            npm_registry_url: None,
            registry_override: None,
            integrity: Integrity {
                sha256: sha256.map(str::to_string),
                ..Default::default()
            },
        }
    }

    fn overrides(extra: usize) -> Vec<DepOverride> {
        let mut deps = vec![dep("urllib3", "1.26.18", Some(SHA), 0)];
        for i in 0..extra {
            deps.push(dep(&format!("pkg{i}"), "1.26.18", Some(SHA), i + 1));
        }
        deps.push(dep("absent", "1.0.0", Some(SHA), 900)); // entry not found
        deps.push(dep("pkg0", "9.9.9", Some(SHA), 901)); // other version
        deps.push(dep("nosha", "1.0.0", None, 902)); // intake refusal
        deps.push(dep("pkg1", "1.26.18", Some("not-a-sha"), 903)); // rewriter refusal
        deps
    }

    fn run(
        f: fn(&BTreeMap<String, String>, &[DepOverride], &mut RewriteResult),
        files: &BTreeMap<String, String>,
        deps: &[DepOverride],
    ) -> RewriteResult {
        let mut result = RewriteResult::default();
        f(files, deps, &mut result);
        result
    }

    /// Every lock generation, LF and CRLF, in two lock files, then again over
    /// the rewritten output (the idempotent re-scan): the rewriter's files,
    /// edits, warnings and uuid sets, pinned by golden.
    #[test]
    fn rewrite_matches_golden_on_every_lock_generation() {
        let mut g = crate::golden::Golden::new(
            "poetry_rewrite",
            "One grown poetry.lock pair and its deps, rewritten, then re-run over the result.",
        );
        for version in VERSIONS {
            for extra in [0, 3] {
                for crlf in [false, true] {
                    let mut lock = grown(version, extra);
                    if crlf {
                        lock = lock.replace('\n', "\r\n");
                    }
                    let files = BTreeMap::from([
                        ("poetry.lock".to_string(), lock.clone()),
                        ("sub/poetry.lock".to_string(), lock),
                        ("unrelated.txt".to_string(), "x".to_string()),
                    ]);
                    let deps = overrides(extra);
                    let what = format!("{version} extra={extra} crlf={crlf}");
                    let got = run(rewrite_poetry, &files, &deps);
                    g.case(&what, &(&files, &deps), &format!("{got:?}"));
                    assert!(
                        version.starts_with("0.") || !got.edits.is_empty(),
                        "{what}: the corpus exercises the rewrite path"
                    );

                    let mut again = files.clone();
                    again.extend(got.files.clone());
                    let got = run(rewrite_poetry, &again, &deps);
                    g.case(
                        format!("{what}/re-run"),
                        &(&again, &deps),
                        &format!("{got:?}"),
                    );
                }
            }
        }
        g.finish();
    }

    /// A dependency the pyproject pins to a named source (`source = "pypi"`)
    /// has no trace in the lock. Rewriting it to a URL source breaks every
    /// `poetry install` on Poetry 1.3 – 2.2, and on every Poetry 1.3+ over a
    /// lock-version 1.0 / 1.1 lock (which they re-solve), so such a lock is
    /// refused before any write; Poetry 2.3+'s locks are rewritten with a
    /// warning (#1282, #1447, #1503). A sibling lock whose pyproject has no
    /// constraint is rewritten as before.
    #[test]
    fn source_constrained_dependency_is_refused_unless_poetry_2_3_installs_it() {
        const PYPROJECTS: &[&str] = &[
            "[tool.poetry.dependencies]\nurllib3 = {version = \"1.26.18\", source = \"pypi\"}\n",
            "[tool.poetry.dependencies.URLLib3]\nversion = \"1.26.18\"\nsource = \"PyPI\"\n",
            "[tool.poetry.group.dev.dependencies]\nurllib3 = {version = \"*\", source = \"pypi\"}\n",
            "[tool.poetry.dev-dependencies]\nurllib3 = {version = \"*\", source = \"pypi\"}\n",
            "[tool.poetry.dependencies]\nurllib3 = [\n  {version = \"1.26.18\", python = \">=3.8\", source = \"pypi\"},\n  {version = \"1.26.17\", python = \"<3.8\"},\n]\n",
            "[[tool.poetry.dependencies.urllib3]]\nversion = \"1.26.18\"\npython = \">=3.8\"\nsource = \"pypi\"\n\n[[tool.poetry.dependencies.urllib3]]\nversion = \"1.26.17\"\npython = \"<3.8\"\n",
        ];
        for version in VERSIONS.iter().filter(|version| !version.starts_with("0.")) {
            // Every lock-version 1.0 / 1.1 lock (Poetry 1.0 – 1.2) is
            // re-solved by any Poetry 1.3+ on install, which then
            // refuses the constraint like 1.3 – 2.2 do (#1503).
            let old_format = matches!(*version, "1.0.10" | "1.1.15" | "1.2.2");
            let broken = old_format
                || matches!(
                    *version,
                    "1.3.2"
                        | "1.4.2"
                        | "1.5.1"
                        | "1.6.1"
                        | "1.7.1"
                        | "1.8.5"
                        | "2.0.1"
                        | "2.1.4"
                        | "2.2.1"
                );
            for pyproject in PYPROJECTS {
                let lock = fixture(version);
                let files = BTreeMap::from([
                    ("poetry.lock".to_string(), lock.clone()),
                    ("pyproject.toml".to_string(), pyproject.to_string()),
                    ("sub/poetry.lock".to_string(), lock.clone()),
                    (
                        "sub/pyproject.toml".to_string(),
                        "[tool.poetry.dependencies]\nurllib3 = \"1.26.18\"\n".to_string(),
                    ),
                ]);
                let deps = [dep("urllib3", "1.26.18", Some(SHA), 0)];
                let got = run(rewrite_poetry, &files, &deps);
                let what = format!("{version} {pyproject:?}: {:?}", got.warnings);
                assert!(got.files.contains_key("sub/poetry.lock"), "{what}");
                // The sibling is rewritten, and a pre-1.4 one (1.3) also
                // warns about stale installs; nothing else may name it.
                let sibling_stale = |w: &RewriteWarning| {
                    w.code == "redirect_poetry_stale_install_risk"
                        && w.detail.starts_with("sub/poetry.lock ")
                };
                let codes: Vec<&str> = got
                    .warnings
                    .iter()
                    .filter(|w| !sibling_stale(w))
                    .map(|w| w.code.as_str())
                    .collect();
                if broken {
                    assert!(!got.files.contains_key("poetry.lock"), "{what}");
                    assert!(
                        got.edits.iter().all(|edit| edit.path == "sub/poetry.lock"),
                        "{what}"
                    );
                    assert!(
                        got.refused_python_lock_uuids.contains(&deps[0].patch_uuid),
                        "{what}"
                    );
                    assert_eq!(codes, ["redirect_poetry_lock_unsupported"], "{what}");
                    assert!(got.warnings[0].detail.contains("source ="), "{what}");
                    assert_eq!(
                        got.warnings[0].detail.contains("lock-version"),
                        old_format,
                        "{what}"
                    );
                    // Nothing is wired yet, so re-locking is the whole remedy.
                    assert!(!got.warnings[0].detail.contains("rollback"), "{what}");
                } else {
                    assert!(got.files.contains_key("poetry.lock"), "{what}");
                    assert!(got.refused_python_lock_uuids.is_empty(), "{what}");
                    assert!(
                        codes.contains(&"redirect_poetry_source_constraint"),
                        "{what}"
                    );
                }

                // A lock a pre-#1282 run already redirected: still refused
                // (never confirmed) on 1.3 – 2.2, still warned elsewhere.
                let mut again = files.clone();
                again.insert("poetry.lock".into(), got.files["sub/poetry.lock"].clone());
                let got = run(rewrite_poetry, &again, &deps);
                let codes: Vec<&str> = got
                    .warnings
                    .iter()
                    .filter(|w| !sibling_stale(w))
                    .map(|w| w.code.as_str())
                    .collect();
                assert!(!got.files.contains_key("poetry.lock"), "{what}");
                if broken {
                    assert!(
                        got.refused_python_lock_uuids.contains(&deps[0].patch_uuid),
                        "{what}"
                    );
                    assert_eq!(codes, ["redirect_poetry_lock_unsupported"], "{what}");
                    // Re-locking would drop the live pin: roll back first.
                    let detail = &got.warnings[0].detail;
                    let rollback = detail
                        .find("socket-patch rollback pkg:pypi/urllib3@1.26.18")
                        .expect(detail);
                    assert!(rollback < detail.find("re-lock").unwrap(), "{detail}");
                } else {
                    assert!(got.refused_python_lock_uuids.is_empty(), "{what}");
                    assert!(
                        codes.contains(&"redirect_poetry_source_constraint"),
                        "{what}"
                    );
                }
            }
        }
    }

    /// A package pinned to a private index already carries that index as a
    /// `[package.source]` in the lock. The rewriter refuses it as a
    /// user-authored source, as before #1282: the source-pin refusal (whose
    /// remedy is to drop the `source` key) must not take it over.
    #[test]
    fn private_index_pin_keeps_the_user_authored_source_refusal() {
        for version in ["1.8.5", "2.2.1", "2.4.3"] {
            let lock = fixture(version).replacen(
                "\n[metadata]",
                "\n[package.source]\ntype = \"legacy\"\nurl = \"https://pypi.corp.example/simple\"\nreference = \"corp\"\n\n[metadata]",
                1,
            );
            let files = BTreeMap::from([
                ("poetry.lock".to_string(), lock),
                (
                    "pyproject.toml".to_string(),
                    "[tool.poetry.dependencies]\nurllib3 = {version = \"1.26.18\", source = \"corp\"}\n"
                        .to_string(),
                ),
            ]);
            let deps = [dep("urllib3", "1.26.18", Some(SHA), 0)];
            let got = run(rewrite_poetry, &files, &deps);
            assert!(got.files.is_empty(), "{version}: {:?}", got.warnings);
            assert_eq!(got.warnings.len(), 1, "{version}: {:?}", got.warnings);
            let detail = &got.warnings[0].detail;
            assert_eq!(got.warnings[0].code, "redirect_poetry_lock_unsupported");
            assert!(
                detail.contains("refusing to replace an existing Poetry source"),
                "{version}: {detail}"
            );
            assert!(!detail.contains("source ="), "{version}: {detail}");
        }
    }

    /// #2287: the lock records a private index with the credentials it was
    /// locked with. The refusal names the index without them.
    #[test]
    fn a_refused_private_index_is_named_without_its_credentials() {
        let lock = fixture("2.2.1").replacen(
            "\n[metadata]",
            "\n[package.source]\ntype = \"legacy\"\nurl = \"https://bot:S3CRET@pypi.corp.example/simple\"\nreference = \"corp\"\n\n[metadata]",
            1,
        );
        let files = BTreeMap::from([("poetry.lock".to_string(), lock)]);
        let deps = [dep("urllib3", "1.26.18", Some(SHA), 0)];
        let got = crate::patch::redirect::rewrite_registry_redirect(&files, &deps);
        assert!(got.files.is_empty(), "{:?}", got.warnings);
        let reported = crate::hosted::render::rewrite_warnings_json(&got.warnings);
        let details: Vec<&str> = reported
            .iter()
            .filter(|w| w["code"] == "redirect_poetry_lock_unsupported")
            .filter_map(|w| w["detail"].as_str())
            .collect();
        assert_eq!(details.len(), 1, "{reported:?}");
        assert!(
            details[0].contains(
                "an existing Poetry source (legacy https://<redacted>@pypi.corp.example/simple)"
            ),
            "{}",
            details[0]
        );
        assert!(!format!("{reported:?}").contains("S3CRET"), "{reported:?}");
    }

    /// A dozen patched packages in one lock cost one whole-lock render and
    /// re-parse, not one per package (#760).
    #[test]
    fn many_patches_render_the_lock_once() {
        use crate::utils::lock_fragments::{PARSES, RENDERS, SCANS};
        for version in VERSIONS.iter().filter(|version| !version.starts_with("0.")) {
            for crlf in [false, true] {
                let mut lock = grown(version, 11);
                // Give every clone its own populated legacy integrity entry,
                // as Poetry writes them.
                if let Some(start) = lock.find("\nurllib3 = [\n") {
                    let end = start + lock[start..].find("\n]").unwrap() + 2;
                    let entry = lock[start..end].to_string();
                    let clones: String = (0..11)
                        .map(|i| entry.replacen("urllib3 =", &format!("pkg{i} ="), 1))
                        .collect();
                    lock.insert_str(end, &clones);
                }
                if crlf {
                    lock = lock.replace('\n', "\r\n");
                }
                let files = BTreeMap::from([("poetry.lock".to_string(), lock)]);
                let mut deps = vec![dep("urllib3", "1.26.18", Some(SHA), 0)];
                deps.extend((0..11).map(|i| dep(&format!("pkg{i}"), "1.26.18", Some(SHA), i + 1)));
                RENDERS.with(|renders| renders.set(0));
                PARSES.with(|parses| parses.set(0));
                SCANS.with(|scans| scans.set(0));
                let got = run(rewrite_poetry, &files, &deps);
                assert_eq!(got.confirmed_python_lock_uuids.len(), 12, "{version}");
                assert_eq!(
                    RENDERS.with(|renders| renders.get()),
                    1,
                    "{version} crlf={crlf}"
                );
                // The batch parses the lock and its rendering, and the
                // stale-install check reads the batch's parse instead of its
                // own; the fragments are found and counted in one pass over
                // the original and one over the result (#1473).
                assert_eq!(
                    PARSES.with(|parses| parses.get()),
                    2,
                    "{version} crlf={crlf}"
                );
                assert_eq!(SCANS.with(|scans| scans.get()), 2, "{version} crlf={crlf}");
            }
        }
    }
}

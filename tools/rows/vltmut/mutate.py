#!/usr/bin/env python3
"""Mutants of the vendored vlt backend's gates (L1622; entry 12-30 17Z).
usage: mutate.py <crates/socket-patch-core/src>      (a clean tree; `git checkout -- crates` afterwards)
One build serves every mutant: `SPMUT=<n>` turns one on (read once per process), unset is `main`'s code.
 vlt_lock.rs   1 a foreign-registry node of the package is not refused      2 a node outside the default registry
               3 a transitive target is not refused                         4 a dependency declared in several fields
               5 an importer spec out of sync with the lock                 6 a linked importer
               7 a member's stray lock                                      8 bundleDependencies (the store copy)
               9 build steps (the store copy)                              10 a gitignored uuid dir
              11 the legacy-lockfile warning
 npm_dir.rs   12-17 vlt_build_steps drops preinstall, install, postinstall, preprepare, prepare, postprepare
              18 vlt_build_steps drops binding.gyp                         19 build steps (the staged tree)
              20 build steps (an already vendored dir)                     21 devDependencies are not cut
              22 <uuid>/.gitignore without the node_modules lines          23 <uuid>/.gitattributes: the legacy text
              24 bundleDependencies (the staged tree)
"""
import sys, pathlib
root = pathlib.Path(sys.argv[1])
def edit(rel, pairs):
    p = root / rel; t = p.read_text()
    for old, new in pairs:
        n = t.count(old)
        if n != 1: sys.exit(f"{rel}: {n} matches for {old!r}")
        t = t.replace(old, new)
    p.write_text(t)
M = lambda n: f"!crate::zzmut({n})"
edit("lib.rs", [("mod test_env;\n", "mod test_env;\n#[doc(hidden)]\npub fn zzmut(n: u32) -> bool {\n    static V: std::sync::OnceLock<u32> = std::sync::OnceLock::new();\n    *V.get_or_init(|| std::env::var(\"SPMUT\").ok().and_then(|v| v.parse().ok()).unwrap_or(0)) == n\n}\n")])
edit("vendor/vlt_lock.rs", [
    ("    if let Some(i) = foreign {", f"    if let Some(i) = foreign.filter(|_| {M(1)}) {{"),
    ("    if let Some(i) = outside {", f"    if let Some(i) = outside.filter(|_| {M(2)}) {{"),
    ("        if !is_importer_dep_id(edge.from()) {", f"        if !is_importer_dep_id(edge.from()) && {M(3)} {{"),
    ("        if declared > 1 {", f"        if declared > 1 && {M(4)} {{"),
    ("        if current != Some(edge.spec.as_str()) && current != Some(ours.as_str()) {", f"        if current != Some(edge.spec.as_str()) && current != Some(ours.as_str()) && {M(5)} {{"),
    ("        if let Some(detail) = linked_importer(project_root, &edge.pkg_rel()) {", f"        if let Some(detail) = linked_importer(project_root, &edge.pkg_rel()).filter(|_| {M(6)}) {{"),
    ("    if let Some(refusal) = super::npm_flavor::member_stray_lock_refusal(project_root).await {", f"    if let Some(refusal) = super::npm_flavor::member_stray_lock_refusal(project_root).await.filter(|_| {M(7)}) {{"),
    ("            if super::npm_common::declares_bundled_deps(&pkg) {", f"            if super::npm_common::declares_bundled_deps(&pkg) && {M(8)} {{"),
    ("            if !steps.is_empty() {", f"            if !steps.is_empty() && {M(9)} {{"),
    ("            super::npm_dir::gitignored(project_root, &[format!(\"{uuid_dir}/\")]).await\n", f"            super::npm_dir::gitignored(project_root, &[format!(\"{{uuid_dir}}/\")]).await.filter(|_| {M(10)})\n"),
    ("    if analysis.doc.is_era_a() {", f"    if analysis.doc.is_era_a() && {M(11)} {{"),
])
drops = "".join(f"        if crate::zzmut({n}) && **k == \"{s}\" {{\n            return false;\n        }}\n" for n, s in
                zip(range(12, 18), ["preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare"]))
edit("vendor/npm_dir.rs", [
    ("    .filter(|k| {\n        scripts\n            .and_then(|s| s.get(**k))", "    .filter(|k| {\n" + drops + "        scripts\n            .and_then(|s| s.get(**k))"),
    ("    if has_binding_gyp {", f"    if has_binding_gyp && {M(18)} {{"),
    ("        if let Some(refusal) = build_steps_refusal(stage, &pkg, name, version).await {", f"        if let Some(refusal) = build_steps_refusal(stage, &pkg, name, version).await.filter(|_| {M(19)}) {{"),
    ("                    build_steps_refusal(&rel_abs, &pkg, &coords.name, &coords.version).await\n", f"                    build_steps_refusal(&rel_abs, &pkg, &coords.name, &coords.version).await.filter(|_| {M(20)})\n"),
    ("    match strip_dev_dependencies(&text) {\n        Ok(None) => Ok(()),", "    match (if crate::zzmut(21) { Ok(None) } else { strip_dev_dependencies(&text) }) {\n        Ok(None) => Ok(()),"),
    ("    for (name, want) in [(GITIGNORE, gitignore), (GITATTRIBUTES, UUID_GITATTRIBUTES)] {",
     "    for (name, want) in [(GITIGNORE, if crate::zzmut(22) && gitignore == UUID_GITIGNORE { \"!*\\n\" } else { gitignore }), (GITATTRIBUTES, if crate::zzmut(23) { LEGACY_UUID_GITATTRIBUTES } else { UUID_GITATTRIBUTES })] {"),
    ("    if let Ok(pkg) = read_manifest(stage).await {\n        if declares_bundled_deps(&pkg) {", f"    if let Ok(pkg) = read_manifest(stage).await {{\n        if declares_bundled_deps(&pkg) && {M(24)} {{"),
])
print("24 mutants applied")

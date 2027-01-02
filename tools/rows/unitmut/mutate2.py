#!/usr/bin/env python3
"""The second set of runtime-switched mutants (README.md, "01-02 01Z").

    python3 mutate2.py <repository>

48 mutants in 46 edits, numbered 30 to 79, behind the same `socket_patch_core::spmut(<n>)` helper as
mutate.py (this script adds the helper too; do not run both on one tree).
Every replacement must match exactly once; the script stops before writing
anything if one does not. `git checkout -- crates` undoes it.
"""
import sys
from pathlib import Path

CORE = "crates/socket-patch-core/src/"

HELPER = '''
/// Mutation switch of the ledger's `tools/rows/unitmut`: never on `main`.
#[doc(hidden)]
pub fn spmut(n: u32) -> bool {
    static ON: std::sync::OnceLock<Vec<u32>> = std::sync::OnceLock::new();
    ON.get_or_init(|| {
        std::env::var("SPMUT")
            .ok()
            .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
            .unwrap_or_default()
    })
    .contains(&n)
}
'''

M = "crate::spmut"

EDITS = [
    # ---- the run-level "no PyPI file" warning (patch/redirect/mod.rs)
    ("patch/redirect/mod.rs",
     "if wired || crate::utils::hatch::is_hatch(files) {",
     f"if wired || (!{M}(30) && crate::utils::hatch::is_hatch(files)) {{"),
    ("patch/redirect/mod.rs",
     "&& pypi_lock_step(files, false).is_none()",
     f"&& pypi_lock_step(files, {M}(31)).is_none()"),
    ("patch/redirect/mod.rs",
     "|| crate::utils::python_lock::is_python_lock_name(key)",
     f"|| (!{M}(32) && crate::utils::python_lock::is_python_lock_name(key))"),
    ("patch/redirect/mod.rs",
     "if files.contains_key(\"Pipfile\") {",
     f"if !{M}(33) && files.contains_key(\"Pipfile\") {{"),
    ("patch/redirect/mod.rs",
     "|| backend.starts_with(&format!(\"{tool}_\"))",
     f"|| (!{M}(34) && backend.starts_with(&format!(\"{{tool}}_\")))"),
    ("patch/redirect/mod.rs",
     "    if !overrides.iter().any(|dep| dep.ecosystem == \"pypi\") {\n        return;\n    }\n    let wired = files.keys().any(|key| {",
     f"    if !{M}(35) && !overrides.iter().any(|dep| dep.ecosystem == \"pypi\") {{\n        return;\n    }}\n    let wired = files.keys().any(|key| {{"),
    ("patch/redirect/mod.rs",
     "        key == crate::formats::governing_locks::PYPI_REQUIREMENTS\n            || crate::formats::governing_locks::PYPI_TOOL_LOCKS.contains(&key.as_str())",
     f"        (!{M}(36) && key == crate::formats::governing_locks::PYPI_REQUIREMENTS)\n            || (!{M}(37)\n                && crate::formats::governing_locks::PYPI_TOOL_LOCKS.contains(&key.as_str()))"),
    # ---- yarn 1's offline mirror (patch/redirect/yarnrc.rs)
    ("patch/redirect/yarnrc.rs",
     "            MirrorValue::Disabled => return None,",
     f"            MirrorValue::Disabled if {M}(40) => {{}}\n            MirrorValue::Disabled => return None,"),
    ("patch/redirect/yarnrc.rs",
     "        if line.starts_with('[') {",
     f"        if !{M}(41) && line.starts_with('[') {{"),
    ("patch/redirect/yarnrc.rs",
     ".filter(|(named, _)| named.parent().is_some())",
     f".filter(|(named, _)| {M}(42) || named.parent().is_some())"),
    ("patch/redirect/yarnrc.rs",
     "        RcScalar::Bool(false) => Some(MirrorValue::Disabled),",
     f"        RcScalar::Bool(false) if {M}(43) => None,\n        RcScalar::Bool(false) => Some(MirrorValue::Disabled),"),
    ("patch/redirect/yarnrc.rs",
     ".or_else(|| unread_rc_above(project)),",
     f".or_else(|| unread_rc_above(project).filter(|_| !{M}(44))),"),
    ("patch/redirect/yarnrc.rs",
     "    let member = members.iter().find(|member| !bound.contains(member))?;",
     f"    let member = members\n        .iter()\n        .find(|member| !{M}(45) && !bound.contains(member))?;"),
    ("patch/redirect/yarnrc.rs",
     ".is_ok_and(|lock| !super::is_berry_lock(&lock));",
     f".is_ok_and(|lock| {M}(46) || !super::is_berry_lock(&lock));"),
    ("patch/redirect/yarnrc.rs",
     "            if home != user_home {",
     f"            if home != user_home && !{M}(47) {{"),
    ("patch/redirect/yarnrc.rs",
     "        outer\n            .env\n            .clone()\n            .or_else(|| {",
     f"        outer\n            .env\n            .clone()\n            .filter(|_| !{M}(48))\n            .or_else(|| {{"),
    ("patch/redirect/yarnrc.rs",
     "    mirror.filter(|s| matches!(&s.value, MirrorValue::Path(p) if !p.is_empty()))",
     f"    mirror.filter(|s| {M}(49) || matches!(&s.value, MirrorValue::Path(p) if !p.is_empty()))"),
    # ---- the repository patch policy (policy/mod.rs)
    ("policy/mod.rs",
     "        let hit = matcher.check(path, *is_dir)?;\n        first_hit.get_or_insert(hit);\n    }\n    first_hit",
     f"        let Some(hit) = matcher.check(path, *is_dir) else {{\n            if {M}(50) {{\n                continue;\n            }}\n            return None;\n        }};\n        first_hit.get_or_insert(hit);\n    }}\n    first_hit"),
    ("policy/mod.rs",
     "if severity_order <= floor && severity_name(severity_order).is_some() {",
     f"if severity_order <= floor && ({M}(51) || severity_name(severity_order).is_some()) {{"),
    ("policy/mod.rs",
     "            if !a.same_policy(b) {",
     f"            if !{M}(52) && !a.same_policy(b) {{"),
    ("policy/mod.rs",
     "                Ok(RootFile::PresentWithoutContent) => {",
     f"                Ok(RootFile::PresentWithoutContent) if {M}(53) => {{}}\n                Ok(RootFile::PresentWithoutContent) => {{"),
    ("policy/mod.rs",
     "        let ignore = if root.explicit {",
     f"        let ignore = if root.explicit && !{M}(54) {{"),
    ("policy/mod.rs",
     "            policy.source = PolicySource::Bypassed;\n            policy.apply_overrides(overrides);",
     f"            policy.source = PolicySource::Bypassed;\n            if !{M}(55) {{\n                policy.apply_overrides(overrides);\n            }}"),
    ("policy/mod.rs",
     "        if let Some(hit) = self.filter.as_ref().and_then(|f| f.skips_root(&subjects)) {",
     f"        if let Some(hit) = self\n            .filter\n            .as_ref()\n            .filter(|_| !{M}(56))\n            .and_then(|f| f.skips_root(&subjects))\n        {{"),
    ("policy/mod.rs",
     "        if let Some(spec) = self\n            .ignore_packages\n            .iter()\n            .find(|s| package_spec_matches(s, purl))\n        {",
     f"        if let Some(spec) = self\n            .ignore_packages\n            .iter()\n            .filter(|_| {{\n                !{M}(57)\n                    || !self\n                        .packages\n                        .as_ref()\n                        .is_some_and(|p| p.iter().any(|s| package_spec_matches(s, purl)))\n            }})\n            .find(|s| package_spec_matches(s, purl))\n        {{"),
    ("policy/mod.rs",
     "        if let Some(include) = &self.include {\n            if !subjects\n                .iter()\n                .any(|(path, is_dir)| include.check(path, *is_dir).is_some())",
     f"        if let Some(include) = &self.include {{\n            if !{M}(58)\n                && !subjects\n                    .iter()\n                    .any(|(path, is_dir)| include.check(path, *is_dir).is_some())"),
    # ---- pnpm's Cargo directory source (patch/pnpm_cargo.rs)
    ("patch/pnpm_cargo.rs",
     "            && p.checksum.as_deref() == Some(checksum)",
     f"            && ({M}(60) || p.checksum.as_deref() == Some(checksum))"),
    ("patch/pnpm_cargo.rs",
     "    if sidecar[\"package\"].as_str() != Some(checksum) || !sidecar[\"files\"].is_object() {",
     f"    if !{M}(61)\n        && (sidecar[\"package\"].as_str() != Some(checksum) || !sidecar[\"files\"].is_object())\n    {{"),
    ("patch/pnpm_cargo.rs",
     "                if !kind.is_dir() && !kind.is_file() {",
     f"                if !{M}(62) && !kind.is_dir() && !kind.is_file() {{"),
    ("patch/pnpm_cargo.rs",
     "                if fs::read_link(&self.link)? != self.original {",
     f"                if !{M}(63) && fs::read_link(&self.link)? != self.original {{"),
    ("patch/pnpm_cargo.rs",
     "            || !same_tree(&source, &slot)?",
     f"            || (!{M}(64) && !same_tree(&source, &slot)?)"),
    ("patch/pnpm_cargo.rs",
     "            || fs::read_dir(&dir)?.count() != 2",
     f"            || (!{M}(65) && fs::read_dir(&dir)?.count() != 2)"),
    ("patch/pnpm_cargo.rs",
     "    Ok(count == crate::utils::fs::walk_dir(b).into_iter().count())",
     f"    Ok({M}(66) || count == crate::utils::fs::walk_dir(b).into_iter().count())"),
    ("patch/pnpm_cargo.rs",
     "            if fs::metadata(path)?.permissions().mode() != expected {",
     f"            if !{M}(67) && fs::metadata(path)?.permissions().mode() != expected {{"),
    ("patch/pnpm_cargo.rs",
     "                && same_tree(&self.source, &candidate.join(\"source\")).ok()?)",
     f"                && ({M}(68) || same_tree(&self.source, &candidate.join(\"source\")).ok()?))"),
    ("patch/pnpm_cargo.rs",
     "    if !is_slot(slot) || !super::path_safety::is_safe_name_version(&name, &version) {",
     f"    if (!{M}(69) && !is_slot(slot))\n        || !super::path_safety::is_safe_name_version(&name, &version)\n    {{"),
    ("patch/pnpm_cargo.rs",
     "            && p.replace.is_none()",
     f"            && ({M}(59) || p.replace.is_none())"),
    ("patch/pnpm_cargo.rs",
     "            || fs::read_link(&link)? != target",
     f"            || (!{M}(79) && fs::read_link(&link)? != target)"),
    # ---- what Maven selects (crawlers/maven_selection.rs)
    ("crawlers/maven_selection.rs",
     "            pa.len() < pb.len()\n        }",
     f"            if {M}(70) {{\n                pa.len() <= pb.len()\n            }} else {{\n                pa.len() < pb.len()\n            }}\n        }}"),
    ("crawlers/maven_selection.rs",
     "            parsed[a] > parsed[b]",
     f"            if {M}(71) {{\n                parsed[a] < parsed[b]\n            }} else {{\n                parsed[a] > parsed[b]\n            }}"),
    ("crawlers/maven_selection.rs",
     "        if let (true, Some(why)) = (selected, &module.uncached) {",
     f"        if let (true, Some(why)) = (selected && !{M}(72), &module.uncached) {{"),
    ("crawlers/maven_selection.rs",
     "        match (selected, pick.ranged) {",
     f"        match (selected, pick.ranged && !{M}(73)) {{"),
    ("crawlers/maven_selection.rs",
     "        if let Some(why) = pick.doubt.clone().or_else(|| unread(pick.depth)) {",
     f"        if let Some(why) = pick\n            .doubt\n            .clone()\n            .filter(|_| !{M}(74))\n            .or_else(|| unread(pick.depth).filter(|_| !{M}(78)))\n        {{"),
    ("crawlers/maven_selection.rs",
     "    if wrapper.is_some_and(|(major, _, _)| major >= 4)",
     f"    if wrapper.is_some_and(|(major, _, _)| major >= 4 && !{M}(75))"),
    ("crawlers/maven_selection.rs",
     "read(\"pom.xml\").is_some_and(|pom| pom.contains(\"maven.apache.org/POM/4.1.0\"))",
     f"read(\"pom.xml\")\n            .is_some_and(|pom| !{M}(76) && pom.contains(\"maven.apache.org/POM/4.1.0\"))"),
    ("crawlers/maven_selection.rs",
     "        match undetermined.or_else(|| self.incomplete.clone()) {",
     f"        match undetermined.or_else(|| self.incomplete.clone().filter(|_| !{M}(77))) {{"),
]


def main():
    repo = Path(sys.argv[1])
    texts = {}
    for rel, old, new in EDITS:
        path = repo / CORE / rel
        text = texts.setdefault(path, path.read_text())
        if text.count(old) != 1:
            sys.exit(f"{rel}: {text.count(old)} matches of {old[:70]!r}")
        texts[path] = text.replace(old, new)
    lib = repo / CORE / "lib.rs"
    texts[lib] = lib.read_text() + HELPER
    for path, text in texts.items():
        path.write_text(text)
    print(f"{len(EDITS)} edits in {len(texts) - 1} files")


if __name__ == "__main__":
    main()

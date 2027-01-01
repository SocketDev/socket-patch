#!/usr/bin/env python3
"""Apply the runtime-switched mutants of README.md to a checkout.

    python3 mutate.py <repository>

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

EDITS = [
    # ---- the Cargo hosted lock's one parse (formats/cargo/hosted.rs)
    ("formats/cargo/hosted.rs",
     "                if let Some(found) = model.packages.get_mut(package) {\n                    found.source = Some(source);",
     "                if let Some(found) = model.packages.get_mut(package).filter(|_| !crate::spmut(1)) {\n                    found.source = Some(source);"),
    ("formats/cargo/hosted.rs",
     "            Some(Some(model)) if local => {",
     "            Some(Some(model)) if local || crate::spmut(2) => {"),
    ("formats/cargo/hosted.rs",
     "        if self.has_repointed(crate_name, version) {",
     "        if !crate::spmut(3) && self.has_repointed(crate_name, version) {"),
    ("formats/cargo/hosted.rs",
     "        if touches_pending {",
     "        if touches_pending && !crate::spmut(4) {"),
    # ---- the platform wheel refusal (patch/redirect/mod.rs, vendor/pypi_distribution.rs)
    ("patch/redirect/mod.rs",
     "    let file_name = path.rsplit('/').next().unwrap_or_default();\n    // An sdist carries no platform tags.",
     "    let path = if crate::spmut(5) { dep.artifact_url.as_str() } else { path };\n    let file_name = path.rsplit('/').next().unwrap_or_default();\n    // An sdist carries no platform tags."),
    ("vendor/pypi_distribution.rs",
     "            *abi != \"none\" || *plat != \"any\" || !py.split('.').any(is_generic_py3_tag)",
     "            *abi != \"none\" || *plat != \"any\" || (!crate::spmut(6) && !py.split('.').any(is_generic_py3_tag))"),
    ("vendor/pypi_distribution.rs",
     "fn is_generic_py3_tag(tag: &str) -> bool {\n",
     "fn is_generic_py3_tag(tag: &str) -> bool {\n    if crate::spmut(7) && tag.starts_with(\"py2\") {\n        return true;\n    }\n"),
    ("patch/redirect/mod.rs",
     "            result.warnings.push(warning);\n        }\n    }\n    withhold(overrides, &refused)\n}",
     "            result.warnings.push(warning);\n        }\n    }\n    if crate::spmut(20) {\n        return Cow::Borrowed(overrides);\n    }\n    if crate::spmut(21) && !refused.is_empty() {\n        refused.extend(overrides.iter().filter(|d| d.ecosystem == \"pypi\").map(|d| d.patch_uuid.clone()));\n    }\n    withhold(overrides, &refused)\n}"),
    # ---- the Python lock inventory's union (vendor/lock_inventory/pypi.rs)
    ("vendor/lock_inventory/pypi.rs",
     "            if let Some(entries) = python_lock_inventory(&text) {\n                found = true;\n                uv_lock |= path == \"uv.lock\";",
     "            if crate::spmut(9) && path == \"uv.lock\" {\n                uv_lock = true;\n            }\n            if let Some(entries) = python_lock_inventory(&text) {\n                found = true;\n                uv_lock |= path == \"uv.lock\" && !crate::spmut(8);"),
    ("vendor/lock_inventory/pypi.rs",
     "        if let Some(entries) = inventory_poetry_lock(view).await {\n            found = true;\n            out.extend(entries);\n",
     "        if let Some(entries) = inventory_poetry_lock(view).await {\n            found = true;\n            out.extend(entries);\n            if crate::spmut(10) {\n                if let Some(entries) = inventory_requirements_txt(view).await {\n                    out.extend(entries);\n                }\n            }\n"),
    ("vendor/lock_inventory/pypi.rs",
     "            if !is_portable_wheel_url(url) {",
     "            if !crate::spmut(11) && !is_portable_wheel_url(url) {"),
    ("vendor/lock_inventory/pypi.rs",
     "            if let Some(entries) = inventory_pipfile_lock(view).await {\n                found = true;\n                out.extend(entries);\n            }\n            if let Some(entries) = inventory_requirements_txt(view).await {",
     "            let mut sp_pipfile = false;\n            if let Some(entries) = inventory_pipfile_lock(view).await {\n                found = true;\n                sp_pipfile = true;\n                out.extend(entries);\n            }\n            if let Some(entries) = inventory_requirements_txt(view)\n                .await\n                .filter(|_| !(crate::spmut(12) && sp_pipfile))\n            {"),
    # ---- a pylock Pipenv installs from: the rule and its four callers
    ("utils/python_lock.rs",
     "        && !crate::formats::governing_locks::pypi_tool_lock_shadowed(\"Pipfile.lock\", in_dir)\n        && !in_dir(\"Pipfile.lock\")",
     "        && (crate::spmut(13)\n            || !crate::formats::governing_locks::pypi_tool_lock_shadowed(\"Pipfile.lock\", in_dir))\n        && (crate::spmut(14) || !in_dir(\"Pipfile.lock\"))"),
    ("patch/redirect/mod.rs",
     "        let pipenv_reads = pipenv_reads_pylock(path, |rel| files.contains_key(rel));",
     "        let pipenv_reads =\n            !crate::spmut(15) && pipenv_reads_pylock(path, |rel| files.contains_key(rel));"),
    ("vex/discover/pypi_locks.rs",
     "    if pipenv_reads_pylock(lock, |rel| present.contains(&rel)) {",
     "    if !crate::spmut(16) && pipenv_reads_pylock(lock, |rel| present.contains(&rel)) {"),
    ("vendor/pypi.rs",
     "    if pipenv_pylock_matches {\n        if governing.is_none() {",
     "    if pipenv_pylock_matches {\n        if governing.is_none() && !crate::spmut(17) {"),
    ("patch/redirect/requirements.rs",
     "                && !pipenv_reads_pylock(\"pylock.toml\", |rel| files.contains_key(rel))",
     "                && (crate::spmut(18)\n                    || !pipenv_reads_pylock(\"pylock.toml\", |rel| files.contains_key(rel)))"),
    # ---- the NuGet release identity of a PurlKey (utils/purl_key.rs)
    ("utils/purl_key.rs",
     "    match composer_identity(&base).or_else(|| nuget_identity(&base)) {",
     "    match composer_identity(&base)\n        .or_else(|| nuget_identity(&base).filter(|_| !crate::spmut(19)))\n    {"),
]


def main() -> int:
    repo = Path(sys.argv[1])
    texts = {}
    for rel, old, new in EDITS:
        path = repo / CORE / rel
        text = texts.get(path) or path.read_text()
        if text.count(old) != 1:
            print(f"{rel}: {text.count(old)} matches of {old[:60]!r}", file=sys.stderr)
            return 1
        texts[path] = text.replace(old, new)
    lib = repo / CORE / "lib.rs"
    texts[lib] = lib.read_text().rstrip("\n") + "\n" + HELPER
    for path, text in texts.items():
        path.write_text(text)
    print(f"{len(EDITS)} replacements in {len(texts) - 1} files, and the helper")
    return 0


if __name__ == "__main__":
    sys.exit(main())

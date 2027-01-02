#!/usr/bin/env python3
"""The fourth set of runtime-switched mutants (README.md, "01-02 05Z").

    python3 mutate4.py <repository>

Mutants numbered 160 to 207, behind the same `socket_patch_core::spmut(<n>)`
helper as mutate.py, mutate2.py and mutate3.py (this script adds the helper
too; do not run two of them on one tree). Every replacement must match
exactly once; the script stops before writing anything if one does not.
`git checkout -- crates` undoes it.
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

NF = "vendor/lock_inventory/npm_family.rs"
INV = "vendor/lock_inventory/mod.rs"
GO = "vendor/lock_inventory/golang.rs"
NPM = "vendor/lock_inventory/npm.rs"
YARN = "vendor/lock_inventory/yarn.rs"
RED = "patch/redirect/mod.rs"
COMP = "formats/composer/hosted.rs"
PNPMH = "formats/pnpm/hosted.rs"
POM = "crawlers/maven_crawler.rs"

EDITS = [
    # ---- the npm-family inventory: the value guard at each of its six call sites
    (NF,
     "fn guard_npm(raw: Vec<LockfileEntry>) -> Vec<LockfileEntry> {",
     "fn guard_npm_m(n: u32, raw: Vec<LockfileEntry>) -> Vec<LockfileEntry> {\n    if crate::spmut(n) {\n        raw\n    } else {\n        guard_npm(raw)\n    }\n}\n\nfn guard_npm(raw: Vec<LockfileEntry>) -> Vec<LockfileEntry> {"),
    (NF,
     "        out.extend(guard_npm(inventory_rush_pnpm_locks_in(view).await));",
     "        out.extend(guard_npm_m(160, inventory_rush_pnpm_locks_in(view).await));"),
    (NF,
     "                        return Ok(Some((flavor, guard_npm(entries))));",
     "                        return Ok(Some((flavor, guard_npm_m(161, entries))));"),
    (NF,
     "                            return Ok(Some((NpmLockFlavor::Pnpm, guard_npm(pnpm))));",
     "                            return Ok(Some((NpmLockFlavor::Pnpm, guard_npm_m(162, pnpm))));"),
    (NF,
     "                    return Ok(Some((NpmLockFlavor::PnpmLegacy, guard_npm(legacy))));",
     "                    return Ok(Some((NpmLockFlavor::PnpmLegacy, guard_npm_m(163, legacy))));"),
    (NF,
     "                    return Ok(Some((NpmLockFlavor::Pnpm, guard_npm(members))));",
     "                    return Ok(Some((NpmLockFlavor::Pnpm, guard_npm_m(164, members))));"),
    (NF,
     "    Ok(raw.map(|raw| (flavor, guard_npm(raw))))",
     "    Ok(raw.map(|raw| (flavor, guard_npm_m(165, raw))))"),
    # ---- a hosted pin in a lock pnpm does not read keeps no integrity
    (NF,
     "        if !rush && entries.iter().any(is_hosted) && lockfile_disabled(view, false).await.is_some()",
     f"        if !{M}(166) && ({M}(167) || !rush) && entries.iter().any(is_hosted) && lockfile_disabled(view, false).await.is_some()"),
    # ---- the router's fallbacks
    (NF,
     "            if code == \"vendor_lockfile_missing\" {",
     f"            if {M}(174) || code == \"vendor_lockfile_missing\" {{"),
    (NF,
     "            if code == \"vendor_lockfile_version_unsupported\" {",
     f"            if {M}(175) || code == \"vendor_lockfile_version_unsupported\" {{"),
    (NF,
     "            if matches!(\n                code,\n                \"vendor_yarn_berry_unsupported\" | \"vendor_pnpm_pnp_unsupported\"\n            ) {",
     f"            if !{M}(176) && matches!(\n                code,\n                \"vendor_yarn_berry_unsupported\" | \"vendor_pnpm_pnp_unsupported\"\n            ) {{"),
    (NF,
     "            if members.is_empty() {\n                root",
     f"            if {M}(181) || members.is_empty() {{\n                root"),
    (NF,
     "            None => match invalid_package_lock_in(view).await {",
     f"            None => match invalid_package_lock_in(view).await.filter(|_| !{M}(182)) {{"),
    (NF,
     "                    None => match unsupported_bun_lock_in(view).await {",
     f"                    None => match unsupported_bun_lock_in(view).await.filter(|_| !{M}(183)) {{"),
    # ---- the collapse and the union (lock_inventory/mod.rs)
    (INV,
     "    let rank = |e: &LockfileEntry| (!e.pnpm_env, e.integrity != LockIntegrity::None);",
     f"    let rank = |e: &LockfileEntry| (\n        !{M}(169) && !e.pnpm_env,\n        !{M}(168) && e.integrity != LockIntegrity::None,\n    );"),
    (INV,
     "    (raw.starts_with(\"https://\") || raw.starts_with(\"http://\")).then(|| raw.to_string())",
     f"    ({M}(173) || raw.starts_with(\"https://\") || raw.starts_with(\"http://\")).then(|| raw.to_string())"),
    (INV,
     "            Err(diag) => unsupported.push(diag),\n        }\n    }\n    if include(Ecosystem::Gem) {\n        unsupported.extend(gem::unsupported_gem_layout_in(view).await);\n    }",
     f"            Err(diag) => {{\n                if !{M}(184) {{\n                    unsupported.push(diag)\n                }}\n            }}\n        }}\n    }}\n    if include(Ecosystem::Gem) && !{M}(185) {{\n        unsupported.extend(gem::unsupported_gem_layout_in(view).await);\n    }}"),
    (INV,
     "    let include = |ecosystem| selected.is_none_or(|set| set.contains(&ecosystem));",
     f"    let include = |ecosystem| {M}(186) || selected.is_none_or(|set| set.contains(&ecosystem));"),
    (INV,
     "            Ok(entries) if every => out.extend(entries),",
     f"            Ok(entries) if every && !{M}(187) => out.extend(entries),"),
    (INV,
     "    entries.iter().find(|e| PurlKey::new(&e.purl) == key)",
     f"    entries.iter().find(|e| {{\n        if {M}(188) {{\n            e.purl == purl\n        }} else {{\n            PurlKey::new(&e.purl) == key\n        }}\n    }})"),
    # ---- go.sum
    (GO,
     "        if line.go_mod || !line.hash.starts_with(\"h1:\") {",
     f"        if (!{M}(170) && line.go_mod) || (!{M}(171) && !line.hash.starts_with(\"h1:\")) {{"),
    (GO,
     "        let Some(purl) = golang_purl(line.module, line.version) else {",
     f"        let Some(purl) = golang_purl(line.module, line.version).or_else(|| {{\n            {M}(172).then(|| format!(\"pkg:golang/{{}}@{{}}\", line.module, line.version))\n        }}) else {{"),
    # ---- our own vendored entries are no registry dependency
    (NPM,
     "            .is_some_and(|r| crate::vendor::path::recognize_vendor_path_anywhere(r).is_some())\n        {\n            continue;",
     f"            .is_some_and(|r| {{\n                !{M}(177) && crate::vendor::path::recognize_vendor_path_anywhere(r).is_some()\n            }})\n        {{\n            continue;"),
    (YARN,
     "        if yarn_classic_lock::block_points_into_vendor(&block.lines) {",
     f"        if !{M}(178) && yarn_classic_lock::block_points_into_vendor(&block.lines) {{"),
    # ---- the hosted rewriters behind the golden sweeps
    (RED,
     "        if !go_sum_edit::is_h1_dirhash(zip_h1) || !go_sum_edit::is_h1_dirhash(gomod_h1) {",
     f"        if !{M}(200)\n            && (!go_sum_edit::is_h1_dirhash(zip_h1) || !go_sum_edit::is_h1_dirhash(gomod_h1))\n        {{"),
    (RED,
     "                    if target.link {\n                        result.bundled_skipped_uuids.insert(dep.patch_uuid.clone());",
     f"                    if !{M}(201) && target.link {{\n                        result.bundled_skipped_uuids.insert(dep.patch_uuid.clone());"),
    (RED,
     "                .any(|p| split_classic_pattern(p).is_some_and(|(n, _)| n == fname))\n            {\n                alias_skipped = true;",
     f"                .any(|p| {M}(202) || split_classic_pattern(p).is_some_and(|(n, _)| n == fname))\n            {{\n                alias_skipped = true;"),
    (RED,
     "        let Some(sha1) = dep.integrity.sha1.as_deref().filter(|s| !s.is_empty()) else {\n            result.warnings.push(RewriteWarning {\n                code: \"redirect_yarn_classic_missing_sha1\".into(),",
     f"        let Some(sha1) = dep\n            .integrity\n            .sha1\n            .as_deref()\n            .filter(|s| {M}(203) || !s.is_empty())\n        else {{\n            result.warnings.push(RewriteWarning {{\n                code: \"redirect_yarn_classic_missing_sha1\".into(),"),
    (COMP,
     "            .is_some_and(|url| url.replace(\"\\\\/\", \"/\").starts_with(\".socket/vendor/\"))\n        {\n            result.warnings.push(RewriteWarning {\n                code: \"redirect_composer_vendored_entry\".into(),",
     f"            .is_some_and(|url| {{\n                !{M}(204) && url.replace(\"\\\\/\", \"/\").starts_with(\".socket/vendor/\")\n            }})\n        {{\n            result.warnings.push(RewriteWarning {{\n                code: \"redirect_composer_vendored_entry\".into(),"),
    (PNPMH,
     "            if newly_hosted {\n                if let Some(local) = local_dependency(lock, hits, &fname, &dep.version) {",
     f"            if !{M}(205) && newly_hosted {{\n                if let Some(local) = local_dependency(lock, hits, &fname, &dep.version) {{"),
    (POM,
     "        if skip_depth > 0 || saw_section_close {\n            continue;\n        }\n\n        // Track parent section",
     f"        if skip_depth > 0 || (!{M}(206) && saw_section_close) {{\n            continue;\n        }}\n\n        // Track parent section"),
    (POM,
     "                    if val.contains(\"${\") {\n                        // Property reference in parent — skip",
     f"                    if !{M}(207) && val.contains(\"${{\") {{\n                        // Property reference in parent — skip"),
]


def main():
    repo = Path(sys.argv[1])
    texts = {}
    for path, old, new in EDITS:
        f = repo / CORE / path
        text = texts.get(path) or f.read_text()
        n = text.count(old)
        if n != 1:
            sys.exit(f"{path}: {n} matches for:\n{old}")
        texts[path] = text.replace(old, new)
    lib = repo / CORE / "lib.rs"
    lib_text = lib.read_text()
    if "pub fn spmut" in lib_text:
        sys.exit("the helper is already in lib.rs: git checkout -- crates first")
    for path, text in texts.items():
        (repo / CORE / path).write_text(text)
    lib.write_text(lib_text + HELPER)
    print(f"{len(EDITS)} edits in {len(texts)} files")


if __name__ == "__main__":
    main()

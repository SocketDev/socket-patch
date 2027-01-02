#!/usr/bin/env python3
"""The third set of runtime-switched mutants (README.md, "01-02 03Z").

    python3 mutate3.py <repository>

Mutants numbered 80 to 157, behind the same `socket_patch_core::spmut(<n>)`
helper as mutate.py and mutate2.py (this script adds the helper too; do not
run two of them on one tree). Every replacement must match exactly once; the
script stops before writing anything if one does not.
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

SBT = "crawlers/sbt_evidence.rs"
REC = "vendor/lock_inventory/recover.rs"
V13 = "vendor/pnpm_lock/v13.rs"
TAR = "vendor/pnpm_lock/tar_overrides.rs"
GRAPH = "formats/pnpm/v13/graph.rs"
JVM = "crawlers/jvm_cache.rs"
MVN = "crawlers/maven_crawler.rs"

EDITS = [
    # ---- the sbt evidence walk (crawlers/sbt_evidence.rs)
    (SBT,
     "            if ft.is_symlink() {\n                continue;\n            }\n            rel.push(name);",
     f"            if !{M}(80) && ft.is_symlink() {{\n                continue;\n            }}\n            rel.push(name);"),
    (SBT,
     "                    || (rel.len() == 1 && name == \"out\")",
     f"                    || (!{M}(81) && rel.len() == 1 && name == \"out\")"),
    (SBT,
     "                    || rel.len() >= MAX_TARGET_DEPTH",
     f"                    || (!{M}(82) && rel.len() >= MAX_TARGET_DEPTH)"),
    (SBT,
     "        let oldest_project = per_project.values().flatten().min().copied();",
     f"        let oldest_project = if {M}(83) {{\n            per_project.values().flatten().max().copied()\n        }} else {{\n            per_project.values().flatten().min().copied()\n        }};"),
    (SBT,
     "        if is_meta_record(&record, declared.as_ref(), &out.root_name) {",
     f"        if !{M}(84) && is_meta_record(&record, declared.as_ref(), &out.root_name) {{"),
    (SBT,
     "        out.wiring_newer = walk.generated.is_some_and(|g| g > newest);",
     f"        out.wiring_newer = !{M}(85) && walk.generated.is_some_and(|g| g > newest);"),
    (SBT,
     "        if self.files > MAX_FILES || self.bytes > MAX_TOTAL_BYTES {",
     f"        if !{M}(86) && (self.files > MAX_FILES || self.bytes > MAX_TOTAL_BYTES) {{"),
    (SBT,
     "        if len > MAX_FILE_BYTES {\n            return Err(format!(\n                \"{rel} is over the {MAX_FILE_BYTES}-byte {what} cap\"\n            ));\n        }\n        if",
     f"        if !{M}(87) && len > MAX_FILE_BYTES {{\n            return Err(format!(\n                \"{{rel}} is over the {{MAX_FILE_BYTES}}-byte {{what}} cap\"\n            ));\n        }}\n        if"),
    (SBT,
     "        if rel.ends_with(\"/inputs\") {\n            self.dated.push((rel.to_string(), meta.modified().ok()));",
     f"        if rel.ends_with(\"/inputs\") {{\n            if !{M}(88) {{\n                self.dated.push((rel.to_string(), meta.modified().ok()));\n            }}"),
    (SBT,
     "        .filter(|((_, _, v), _)| crate::formats::maven::split_socket_version(v).is_some())",
     f"            .filter(|((_, _, v), _)| {{\n                {M}(89) || crate::formats::maven::split_socket_version(v).is_some()\n            }})"),
    (SBT,
     "                Some(bytes) if is_foreign(&String::from_utf8_lossy(&bytes)) => {",
     f"                Some(bytes) if !{M}(90) && is_foreign(&String::from_utf8_lossy(&bytes)) => {{"),
    (SBT,
     "        .filter(|r| !r.path.components().any(|c| c.as_os_str() == \".socket\") && r.path.is_dir())",
     f"            .filter(|r| {{\n                ({M}(91) || !r.path.components().any(|c| c.as_os_str() == \".socket\"))\n                    && r.path.is_dir()\n            }})"),
    (SBT,
     "    if !marker(BUILD_SBT) && !marker(BUILD_PROPERTIES) {",
     f"        if !{M}(92) && !marker(BUILD_SBT) && !marker(BUILD_PROPERTIES) {{"),
    (SBT,
     "            if self.entries > MAX_ENTRIES {",
     f"            if !{M}(93) && self.entries > MAX_ENTRIES {{"),
    (SBT,
     "            Ok(bytes) if bytes.len() as u64 > MAX_FILE_BYTES => Err(format!(",
     f"            Ok(bytes) if !{M}(94) && bytes.len() as u64 > MAX_FILE_BYTES => Err(format!("),
    (SBT,
     "    let read_error = (res.is_none() && !evidence.files.is_empty())",
     f"    let read_error = (!{M}(95) && res.is_none() && !evidence.files.is_empty())"),
    (SBT,
     "            if matches!(layout, JvmCacheLayout::Coursier | JvmCacheLayout::Maven2) {",
     f"            if {M}(96) || matches!(layout, JvmCacheLayout::Coursier | JvmCacheLayout::Maven2) {{"),
    (SBT,
     "            SourceKind::Definition\n                | SourceKind::Subproject\n                | SourceKind::Meta\n                | SourceKind::Properties\n        ) {",
     f"            SourceKind::Definition\n                | SourceKind::Subproject\n                | SourceKind::Meta\n                | SourceKind::Properties\n        ) && !({M}(97) && matches!(kind, SourceKind::Properties))\n        {{"),
    # ---- recovery from the vendor ledger (vendor/lock_inventory/recover.rs)
    (REC,
     "                .filter(|c| is_hex(c, 64))",
     f"                .filter(|c| {M}(100) || is_hex(c, 64))"),
    (REC,
     "                .dist_str(\"url\")\n                .and_then(http_url)",
     f"                .dist_str(\"url\")\n                .and_then(|u| if {M}(101) {{ Some(u.to_string()) }} else {{ http_url(u) }})"),
    (REC,
     "                [one] => http_url(one).ok_or_else(|| {",
     f"                [one] if {M}(102) => {{\n                    http_url(one).unwrap_or_else(|| \"https://rubygems.org\".to_string())\n                }}\n                [one] => http_url(one).ok_or_else(|| {{"),
    (REC,
     "                several => {\n                    // The vendored spec's own GEM section is gone",
     f"                _ if {M}(103) => \"https://rubygems.org\".to_string(),\n                several => {{\n                    // The vendored spec's own GEM section is gone"),
    (REC,
     "            if entry.artifact.platform_locked == Some(true) {",
     f"            if !{M}(104) && entry.artifact.platform_locked == Some(true) {{"),
    (REC,
     "                            candidate.name == canonical_name\n                                && candidate.version == version",
     f"                            ({M}(105) || candidate.name == canonical_name)\n                                && ({M}(118) || candidate.version == version)"),
    (REC,
     "                                && candidate.integrity != LockIntegrity::None",
     f"                                && ({M}(106) || candidate.integrity != LockIntegrity::None)"),
    (REC,
     "            .get(\"integrity\")\n            .and_then(serde_json::Value::as_str)\n            .filter(|s| is_sri_pin(s))",
     f"            .get(\"integrity\")\n            .and_then(serde_json::Value::as_str)\n            .filter(|s| {M}(107) || is_sri_pin(s))"),
    (REC,
     "        if original.get(\"name\").and_then(Value::as_str) != Some(name)\n            || original.get(\"version\").and_then(Value::as_str) != Some(version)\n        {",
     f"        if !{M}(108)\n            && (original.get(\"name\").and_then(Value::as_str) != Some(name)\n                || original.get(\"version\").and_then(Value::as_str) != Some(version))\n        {{"),
    (REC,
     "                let pin = if tar {",
     f"                let pin = if tar && !{M}(109) {{"),
    (REC,
     "        if let Some(sri) = sri {\n            return Ok(mk(url, LockIntegrity::Sri(sri)));",
     f"        if let Some(sri) = sri.filter(|_| !{M}(110)) {{\n            return Ok(mk(url, LockIntegrity::Sri(sri)));"),
    (REC,
     "                    .is_some_and(|(k, b)| !k.is_empty() && !b.is_empty())",
     f"                    .is_some_and(|(k, b)| {M}(111) || (!k.is_empty() && !b.is_empty()))"),
    (REC,
     "                if digests.is_empty() {",
     f"                if !{M}(112) && digests.is_empty() {{"),
    (REC,
     "                            if gem == name && token.starts_with(&format!(\"{version}-\")) =>",
     f"                            if {M}(113)\n                                || (gem == name && token.starts_with(&format!(\"{{version}}-\"))) =>"),
    (REC,
     "    let name = name\n        .split('/')\n        .map(percent_decode_purl_component)\n        .collect::<Vec<_>>()\n        .join(\"/\");",
     f"    let name = if {M}(114) {{\n        name.to_string()\n    }} else {{\n        name.split('/')\n            .map(percent_decode_purl_component)\n            .collect::<Vec<_>>()\n            .join(\"/\")\n    }};"),
    (REC,
     "            if entry.flavor.as_deref() != Some(\"pipenv\")\n                && entry",
     f"            if !{M}(115)\n                && entry.flavor.as_deref() != Some(\"pipenv\")\n                && entry"),
    (REC,
     "            if pkg.dist.is_none() {",
     f"            if !{M}(116) && pkg.dist.is_none() {{"),
    (REC,
     "        .filter(|s| is_hex(s, 64))",
     f"        .filter(|s| {M}(117) || is_hex(s, 64))"),
    (REC,
     "            let pipenv_fragment = if entry.flavor.as_deref() == Some(\"pipenv\") {",
     f"            let pipenv_fragment = if !{M}(119) && entry.flavor.as_deref() == Some(\"pipenv\") {{"),
    (REC,
     "            if let Some(sri) = slot(2).filter(|s| is_sri_pin(s)) {",
     f"            if let Some(sri) = slot(2).filter(|s| {M}(98) || is_sri_pin(s)) {{"),
    (REC,
     "            .find(|tok| is_sri_pin(tok))",
     f"            .find(|tok| {M}(99) || is_sri_pin(tok))"),
    # ---- a v13 project lock (vendor/pnpm_lock/v13.rs)
    (V13,
     "    if matches.next().is_some() {",
     f"    if !{M}(120) && matches.next().is_some() {{"),
    (V13,
     "            .is_some()\n            && graph::find_reference(parent, &|dep, v| dep == name && v == from).is_some()",
     f"            .is_some()\n            && !{M}(121)\n            && graph::find_reference(parent, &|dep, v| dep == name && v == from).is_some()"),
    (V13,
     "        if live[\"integrity\"] != expected[\"integrity\"]\n            || live[\"resolution\"][\"tarball\"] != spec\n            || live[\"version\"] != version\n            || !original[\"integrity\"].is_string()",
     f"        if (!{M}(123) && live[\"integrity\"] != expected[\"integrity\"])\n            || live[\"resolution\"][\"tarball\"] != spec\n            || (!{M}(122) && live[\"version\"] != version)\n            || (!{M}(124) && !original[\"integrity\"].is_string())"),
    (V13,
     "        check_recorded_target(record, graph.tar_integrity())?;",
     f"        if !{M}(125) {{\n            check_recorded_target(record, graph.tar_integrity())?;\n        }}"),
    (V13,
     "    let out = graph.render();\n    if out",
     f"    let out = graph.render();\n    if !{M}(126)\n        && out"),
    (V13,
     "        (Some(a), Some(b)) if a != b => None,",
     f"        (Some(a), Some(b)) if a != b && !{M}(127) => None,"),
    (V13,
     "                        .filter(|s| {\n                            graph::catalog_name(s).is_some()",
     f"                        .filter(|s| {{\n                            {M}(128)\n                                || graph::catalog_name(s).is_some()"),
    (V13,
     "                        if ranges.insert(id, range).is_some_and(|old| old != range) {",
     f"                        if ranges.insert(id, range).is_some_and(|old| old != range) && !{M}(129) {{"),
    (V13,
     "                let original = (!ctx.is_ours(value)).then(|| value.clone());",
     f"                let original = ({M}(137) || !ctx.is_ours(value)).then(|| value.clone());"),
    (V13,
     "            original: (!vendored).then(|| {\n                let mut dep",
     f"            original: ({M}(138) || !vendored).then(|| {{\n                let mut dep"),
    (V13,
     "    let original = (!vendored).then(|| {\n        let mut fields = metadata(package);\n        if graph.tar_integrity() {",
     f"    let original = (!vendored).then(|| {{\n        let mut fields = metadata(package);\n        if !{M}(140) && graph.tar_integrity() {{"),
    (V13,
     "        if plan.obsolete.contains(key) {",
     f"        if !{M}(141) && plan.obsolete.contains(key) {{"),
    (V13,
     "    for id in catalogs.keys() {\n        if !specs",
     f"    for id in catalogs.keys() {{\n        if !{M}(142)\n            && !specs"),
    # ---- the parent selectors of a tar-integrity lock (vendor/pnpm_lock/tar_overrides.rs)
    (TAR,
     "        && semver::Version::parse(release).is_ok_and(|v| v.build.is_empty())",
     f"        && ({M}(130) || semver::Version::parse(release).is_ok_and(|v| v.build.is_empty()))"),
    (TAR,
     "        if !parents.contains(key)\n            && key",
     f"        if ({M}(131) || !parents.contains(key))\n            && key"),
    (TAR,
     "            && vendor_value_is_for(value, name, version)\n        {\n            obsolete.insert(key.to_owned());",
     f"            && ({M}(132) || vendor_value_is_for(value, name, version))\n        {{\n            obsolete.insert(key.to_owned());"),
    (TAR,
     "        if hit && (other || unknown.contains(&parent)) {",
     f"        if !{M}(133) && hit && (other || unknown.contains(&parent)) {{"),
    (TAR,
     "            hit &= vendor_value_is_for(&format!(\"file:{path}\"), parent, release);",
     f"            if !{M}(134) {{\n                hit &= vendor_value_is_for(&format!(\"file:{{path}}\"), parent, release);\n            }}"),
    (TAR,
     "                            if !matches!(workspace::strip_comment(rest).trim(), \"\" | \"{}\") {",
     f"                            if !{M}(135)\n                                && !matches!(workspace::strip_comment(rest).trim(), \"\" | \"{{}}\")\n                            {{"),
    (TAR,
     "                            if matches_child(decoded) && value != decoded {",
     f"                            if !{M}(136) && matches_child(decoded) && value != decoded {{"),
    (TAR,
     "                if other {\n                    unknown.insert(parent.to_owned());",
     f"                if other && !{M}(139) {{\n                    unknown.insert(parent.to_owned());"),
    (TAR,
     "                child == name\n                    && selector",
     f"                ({M}(143) || child == name)\n                    && selector"),
    # ---- the v13 graph (formats/pnpm/v13/graph.rs)
    (GRAPH,
     "            if self.package(&to_key).is_some() {",
     f"            if !{M}(144) && self.package(&to_key).is_some() {{"),
    (GRAPH,
     "            if deduped_peers && change.from == change.version {",
     f"            if !{M}(145) && deduped_peers && change.from == change.version {{"),
    (GRAPH,
     "                        if (name == change.name && version == Some(change.from))\n                            || version.and_then(|v| v.strip_prefix(\"npm:\")) == Some(&from_key)",
     f"                        if !{M}(146)\n                            && ((name == change.name && version == Some(change.from))\n                                || version.and_then(|v| v.strip_prefix(\"npm:\")) == Some(&from_key))"),
    (GRAPH,
     "    if old.contains_key(\"revision\") {",
     f"    if !{M}(147) && old.contains_key(\"revision\") {{"),
    (GRAPH,
     "    if old.get(\"integrity\").and_then(Value::as_str).is_none()\n        || old.get(\"resolution\").is_some_and(|v| {",
     f"    if !{M}(148)\n        && (old.get(\"integrity\").and_then(Value::as_str).is_none())\n        || old.get(\"resolution\").is_some_and(|v| {{\n            !{M}(149) &&"),
    # ---- the JVM cache roots (crawlers/jvm_cache.rs, crawlers/maven_crawler.rs)
    (JVM,
     "                    .is_some_and(|p| p.to_ascii_lowercase().contains(\"ivy\")) =>",
     f"                    .is_some_and(|p| {M}(150) || p.to_ascii_lowercase().contains(\"ivy\")) =>"),
    (JVM,
     "        if scheme.is_some_and(|at| parts.len() >= at + 3) {",
     f"        if scheme.is_some_and(|at| parts.len() >= at + if {M}(151) {{ 2 }} else {{ 3 }}) {{"),
    (JVM,
     "    if JvmCacheLayout::classify(&root.path) != root.layout {",
     f"    if !{M}(152) && JvmCacheLayout::classify(&root.path) != root.layout {{"),
    (JVM,
     "        .any(|r| r.path == root.path || canonical(&r.path) == key)",
     f"        .any(|r| r.path == root.path || (!{M}(153) && canonical(&r.path) == key))"),
    (JVM,
     "    if layout::has_build(cwd, layout::BuildTool::Gradle) {",
     f"    if !{M}(154) && layout::has_build(cwd, layout::BuildTool::Gradle) {{"),
    (JVM,
     "    if !layout::is_path_safe(group, artifact, version) || !classifier_ok || !ext_ok {",
     f"    if !{M}(156) && (!layout::is_path_safe(group, artifact, version) || !classifier_ok || !ext_ok) {{"),
    (JVM,
     "                        .is_some_and(super::gradle_cache::is_hash_dir_name)",
     f"                        .is_some_and(|n| {M}(157) || super::gradle_cache::is_hash_dir_name(n))"),
    (MVN,
     "        if !options.global && !scala_tool {\n            return roots;\n        }",
     f"        if !{M}(155) && !options.global && !scala_tool {{\n            return roots;\n        }}"),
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

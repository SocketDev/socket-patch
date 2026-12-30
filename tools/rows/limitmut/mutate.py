#!/usr/bin/env python3
"""mutate.py <crates/socket-patch-core/src>: 36 mutants of the archive, download and on-disk size limits
(core `patch/archive_limits.rs` and the readers that hold an archive to them), each behind
`crate::patch::archive_limits::zzmut(<n>)`, so one build serves them all. `SPMUT=<n>` (or a comma
list) turns mutants on; with the variable unset the code is `main`'s. Apply to a clean tree, build the
core unit tests once, run the binary once per number, then `git checkout -- crates`. Never commit.

 1 package.rs    within_budget ignores Bounded::over()        19 registry_fetch zip plan: total cap
 2 package.rs    the tarball entry count                      20 registry_fetch module hash: entry count
 3 package.rs    a member's declared size against the budget   21 registry_fetch module hash: declared entry size
 4 verify.rs     the zip entry count                          22 registry_fetch module hash: inflated entry size
 5 verify.rs     the zip's declared sum                       23 registry_fetch module hash: total
 6 verify.rs     the zip's inflated sum                       24 registry_fetch module extract: entry count
 7 registry_fetch untar ignores Bounded::over()               25 registry_fetch module extract: declared entry size
 8 registry_fetch a gem's data.tar.gz declared size           26 registry_fetch module extract: total
 9 digest.rs     tar_sha512_sri inflates without a budget     27 registry_fetch tar walk: entry count
10 zip_entry.rs  the central directory's entry cap            28 registry_fetch tar walk: declared entry size
11 jar_members   the jar's entry count (opened archive)       29 jar_members the digest loop's budget
12 jar_members   the jar's entry count (end record)           30 jar_members the sink loop's budget
13 jar_members   inflate_budget drops the ratio and floor     31 jar_members a member's declared size against the budget
14 archive_limits Bounded never fails                         32 vendor/mod.rs the committed artifact's on-disk cap
15 archive_limits budget() drops the ratio and floor          33 http.rs a download's declared Content-Length
16 verify.rs     read_artifact_bytes: the on-disk cap         34 http.rs a download's bytes mid-stream
17 registry_fetch zip plan: entry count                       35 verify.rs the on-disk cap, second site (line 1111)
18 registry_fetch zip plan: declared entry size               36 verify.rs the on-disk cap, third site (line 1484)
"""
import sys, pathlib
src = pathlib.Path(sys.argv[1])
Z = "crate::patch::archive_limits::zzmut"

def edit(rel, old, new, nth=None, count=1):
    p = src / rel; t = p.read_text()
    found = t.count(old)
    if nth is None:
        assert found == count, f"{rel}: {old!r} occurs {found} times, wanted {count}"
        t = t.replace(old, new)
    else:
        assert found >= nth, f"{rel}: {old!r} occurs {found} times, wanted the {nth}th"
        at = -1
        for _ in range(nth): at = t.index(old, at + 1)
        t = t[:at] + new + t[at + len(old):]
    p.write_text(t)

def gate(rel, cond, n, nth=None, count=1):
    """`if <cond> {` -> `if <cond> && !zzmut(n) {`"""
    edit(rel, f"if {cond} {{", f"if {cond} && !{Z}({n}) {{", nth, count)

A = "patch/archive_limits.rs"
edit(A, "const KIB: u64 = 1024;", '''/// SCRATCH, never committed: mutant `n` is on while `SPMUT` lists it.
pub(crate) fn zzmut(n: u32) -> bool {
    static ON: std::sync::OnceLock<Vec<u32>> = std::sync::OnceLock::new();
    ON.get_or_init(|| {
        std::env::var("SPMUT")
            .ok()
            .map(|v| v.split(',').filter_map(|s| s.trim().parse().ok()).collect())
            .unwrap_or_default()
    })
    .contains(&n)
}

const KIB: u64 = 1024;''')
edit(A, "let room = (self.budget - self.read).saturating_add(1);",
        "let room = if zzmut(14) { u64::MAX } else { (self.budget - self.read).saturating_add(1) };")
gate(A, "self.read > self.budget", 14)
edit(A, "            bytes: self\n                .max_inflated_bytes\n                .min(self.ratio_floor_bytes.max(by_ratio)),",
        "            bytes: if zzmut(15) { self.max_inflated_bytes } else { self\n                .max_inflated_bytes\n                .min(self.ratio_floor_bytes.max(by_ratio)) },")

P = "patch/package.rs"
edit(P, "_ if inflated.over() =>", f"_ if inflated.over() && !{Z}(1) =>")
gate(P, "*entry_count > limits.max_entries", 2)
gate(P, "size > budget.bytes().saturating_sub(unpacked)", 3)

V = "vendor/verify.rs"
gate(V, "zip.len() > limits.max_entries", 4)
gate(V, "declared > budget.bytes()", 5)
edit(V, ".take(budget.bytes() - actual + 1)", f".take(if {Z}(6) {{ u64::MAX }} else {{ budget.bytes() - actual + 1 }})")
gate(V, "actual > budget.bytes()", 6)
gate(V, "meta.len() > MAX_HEALTH_HASH_BYTES", 36, nth=3)
gate(V, "meta.len() > MAX_HEALTH_HASH_BYTES", 35, nth=2)
gate(V, "meta.len() > MAX_HEALTH_HASH_BYTES", 16, nth=1)
edit(V, "file.take(MAX_HEALTH_HASH_BYTES + 1)", f"file.take(if {Z}(16) {{ u64::MAX }} else {{ MAX_HEALTH_HASH_BYTES + 1 }})")
gate(V, "bytes.len() as u64 > MAX_HEALTH_HASH_BYTES", 16)

R = "vendor/registry_fetch.rs"
gate(R, "inflated.over()", 7)
gate(R, "e.header().size().unwrap_or(u64::MAX) > MAX_DOWNLOAD_BYTES", 8)
for old, nums in (("archive.len() > max_entries", (24, 20, 17)), ("declared > max_entry_bytes", (25, 21, 18)),
                  ("total > max_total_bytes", (26, 23, 19))):
    for nth, n in zip((3, 2, 1), nums): gate(R, old, n, nth=nth)
gate(R, "entry_bytes > max_entry_bytes", 22)
gate(R, "count > max_entries", 27)
gate(R, "size > max_entry_bytes", 28)

edit("utils/digest.rs", "let budget = ArchiveLimits::IN_MEMORY.budget(bytes.len() as u64);",
     f"let budget = if {Z}(9) {{ ArchiveLimits::inflated_only(u64::MAX).budget(bytes.len() as u64) }} else {{ ArchiveLimits::IN_MEMORY.budget(bytes.len() as u64) }};")

E = "utils/zip_entry.rs"
gate(E, "index == MAX_ENTRIES", 10)
edit(E, '    unreachable!("a header past the limit returns an error")',
        f'    if {Z}(10) {{ return Ok((limit - remaining, MAX_ENTRIES as u64 + 1)); }}\n    unreachable!("a header past the limit returns an error")')

J = "patch/jar_members.rs"
gate(J, "zip.len() > MAX_ENTRIES", 11)
gate(J, "entries > MAX_ENTRIES as u64", 12)
edit(J, "fn inflate_budget(archive_len: u64) -> u64 {", f"fn inflate_budget(archive_len: u64) -> u64 {{\n    if {Z}(13) {{ return MAX_INFLATED_BYTES; }}")
edit(J, "                if n as u64 > self.left {\n                    drop(entry);\n                    return Err(self.over_budget());\n                }",
        f"                if n as u64 > self.left {{\n                    if !{Z}(29) {{\n                    drop(entry);\n                    return Err(self.over_budget());\n                    }}\n                    self.left = n as u64;\n                }}")
edit(J, "                if n as u64 > left {\n                    drop(entry);\n                    return Err(self.over_budget());\n                }",
        f"                if n as u64 > left {{\n                    if !{Z}(30) {{\n                    drop(entry);\n                    return Err(self.over_budget());\n                    }}\n                    left = n as u64;\n                }}")
edit(J, "        if size > self.left {\n            drop(entry);\n            return Err(self.over_budget());\n        }",
        f"        if size > self.left {{\n            if !{Z}(31) {{\n            drop(entry);\n            return Err(self.over_budget());\n            }}\n            self.left = size;\n        }}")

edit("vendor/mod.rs", "m.len() <= MAX_ARTIFACT_BYTES)", f"(m.len() <= MAX_ARTIFACT_BYTES || {Z}(32)))", count=2)
H = "utils/http.rs"
gate(H, "len > max", 33)
gate(H, "bytes.len() as u64 + chunk.len() as u64 > max", 34)
print("36 mutants applied")

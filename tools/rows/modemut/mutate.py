#!/usr/bin/env python3
"""Env-gated mutants of the file-mode rule (ZZ_MUT=<n> turns one on).

One build serves every mutant: each edit keeps main's code unless
`crate::zz_mut(n)` is true. Every pattern must occur exactly once.
usage: mutate.py <crates/socket-patch-core/src>
"""
import sys, pathlib
src = pathlib.Path(sys.argv[1])
EDITS = [
 ('lib.rs', 'pub mod api;\n',
  'pub fn zz_mut(n: u32) -> bool {\n    std::env::var("ZZ_MUT").ok().and_then(|v| v.parse::<u32>().ok()) == Some(n)\n}\npub mod api;\n'),
 # 1: the group-write bit is no excess
 ('manifest/schema.rs', 'self.bits().map_or(0, |bits| file_mode & 0o022 & !bits)',
  'self.bits().map_or(0, |bits| file_mode & (if crate::zz_mut(1) { 0o002 } else { 0o022 }) & !bits)'),
 # 2: patched bytes under an excess bit read as patched
 ('patch/apply.rs', 'if excess_write_bits(&path, Some(mode)).await != 0 {',
  'if excess_write_bits(&path, Some(mode)).await != 0 && !crate::zz_mut(2) {'),
 # 3: a content write under a mode leaves the bits
 ('patch/apply.rs', '            hash,\n            mode: file_info.mode.clone(),\n        };\n        write = match stage_change(write, pkg_path, file_name, change).await {',
  '            hash,\n            mode: if crate::zz_mut(3) { None } else { file_info.mode.clone() },\n        };\n        write = match stage_change(write, pkg_path, file_name, change).await {'),
 # 4: clearing the bits drops setuid, setgid and sticky
 ('patch/apply.rs', '(excess != 0).then(|| std::fs::Permissions::from_mode(held & !excess))',
  '(excess != 0).then(|| std::fs::Permissions::from_mode(if crate::zz_mut(4) { held & 0o777 & !excess } else { held & !excess }))'),
 # 5: a tightening write clears every group and other write bit
 ('patch/apply.rs', '        let excess = mode.excess_write_bits(held);\n        (excess != 0)',
  '        let excess = if crate::zz_mut(5) && mode.excess_write_bits(held) != 0 { held & 0o022 } else { mode.excess_write_bits(held) };\n        (excess != 0)'),
 # 7: no whole-record refusal of an unreadable mode
 ('patch/apply.rs', '    if let Some((file_name, mode)) = unreadable_mode_entry(files) {\n        let message = unreadable_mode_message(mode);\n        result.fail(',
  '    if let Some((file_name, mode)) = unreadable_mode_entry(files).filter(|_| !crate::zz_mut(7)) {\n        let message = unreadable_mode_message(mode);\n        result.fail('),
 # 8: an added file with the patched bytes under an excess bit is a collision
 ('patch/apply.rs', '        && !verify.permissions_only\n    {\n        verify.status = VerifyStatus::HashMismatch;',
  '        && (!verify.permissions_only || crate::zz_mut(8))\n    {\n        verify.status = VerifyStatus::HashMismatch;'),
 # 9: a captured write that must clear bits is not refused
 ('patch/apply.rs', 'if crate::utils::group_commit::is_capturing(&dest) {\n                return Err(std::io::Error::new(\n                    std::io::ErrorKind::Unsupported,',
  'if crate::utils::group_commit::is_capturing(&dest) && !crate::zz_mut(9) {\n                return Err(std::io::Error::new(\n                    std::io::ErrorKind::Unsupported,'),
 # 11: vex judges an in-place copy by content alone
 ('vex/verify.rs', 'let judge = if vendor.is_some_and(|ctx| ctx.hosted_wired.contains(purl)) {',
  'let judge = if vendor.is_some_and(|ctx| ctx.hosted_wired.contains(purl)) || crate::zz_mut(11) {'),
 # 12: vex does not refuse a record with an unreadable mode
 ('vex/verify.rs', 'if judge == Judge::InPlace && crate::patch::apply::has_unreadable_mode(&record.files) {',
  'if judge == Judge::InPlace && crate::patch::apply::has_unreadable_mode(&record.files) && !crate::zz_mut(12) {'),
 # 13: a conda copy keeps the record's modes
 ('patch/apply.rs', '    let files = if conda_copy {\n        content_only = without_modes(files);',
  '    let files = if conda_copy && !crate::zz_mut(13) {\n        content_only = without_modes(files);'),
 # 14: a local Go patch copy keeps the record's modes
 ('patch/redirect/golang_local.rs', 'let content_only = crate::patch::apply::without_modes(files);',
  'let content_only = if crate::zz_mut(14) { std::borrow::Cow::Borrowed(files) } else { crate::patch::apply::without_modes(files) };'),
 # 16: a CRLF bin that is ready for its bits is not put in npm's form
 ('patch/apply.rs', 'if (verify.status == VerifyStatus::AlreadyPatched || verify.permissions_only)\n        && verify.current_hash.as_deref()',
  'if (verify.status == VerifyStatus::AlreadyPatched || (verify.permissions_only && !crate::zz_mut(16)))\n        && verify.current_hash.as_deref()'),
 # 18: a gem copy keeps a permissions-only entry whose file it lacks
 ('patch/gem_ext.rs', '    if !files.values().any(PatchFileInfo::is_permissions_only) {\n        return Box::pin(std::future::ready(files));',
  '    if crate::zz_mut(18) || !files.values().any(PatchFileInfo::is_permissions_only) {\n        return Box::pin(std::future::ready(files));'),
 # 19: a permissions-only entry is a build input of a native gem
 ('patch/gem_ext.rs', '        .filter(|(_, info)| !info.is_permissions_only())\n        .map(|(key, _)| key)\n',
  '        .filter(|(_, info)| crate::zz_mut(19) || !info.is_permissions_only())\n        .map(|(key, _)| key)\n'),
 # 20: a permissions-only library counts as brought for every Ruby
 ('patch/gem_ext.rs', '        .filter(|(_, info)| !info.is_permissions_only())\n        .map(|(file, _)| normalize_file_path(file))\n        .filter(|rel| is_library_name(leaf_of(rel), None))\n        .collect();\n    brought.iter().all(',
  '        .filter(|(_, info)| crate::zz_mut(20) || !info.is_permissions_only())\n        .map(|(file, _)| normalize_file_path(file))\n        .filter(|rel| is_library_name(leaf_of(rel), None))\n        .collect();\n    brought.iter().all('),
 # 21: a jar swap is not refused for an unreadable mode
 ('patch/jvm_jar.rs', 'if let Some((member, mode)) = crate::patch::apply::unreadable_mode_entry(swap.files) {',
  'if let Some((member, mode)) = crate::patch::apply::unreadable_mode_entry(swap.files).filter(|_| !crate::zz_mut(21)) {'),
 # 22: vex does not refuse a member-keyed record with an unreadable mode
 ('vex/verify.rs', '            if judge == Judge::InPlace\n                && crate::patch::apply::unreadable_mode_entry(&record.files).is_some() =>',
  '            if judge == Judge::InPlace\n                && !crate::zz_mut(22)\n                && crate::patch::apply::unreadable_mode_entry(&record.files).is_some() =>'),
 # 23: a gem with an unreadable mode counts as patched in place
 ('vex/verify.rs', '        && !crate::patch::apply::has_unreadable_mode(&record.files)\n        && matches!(\n            verify_every_gem_copy(purl, paths, record, Judge::InPlace).await,',
  '        && (crate::zz_mut(23) || !crate::patch::apply::has_unreadable_mode(&record.files))\n        && matches!(\n            verify_every_gem_copy(purl, paths, record, Judge::InPlace).await,'),
 # 25: the permissions-only write does not check the bytes it holds
 ('patch/apply.rs', 'if Some(hash.as_str()) != verified_hash {',
  'if Some(hash.as_str()) != verified_hash && !crate::zz_mut(25) {'),
 # 30: the gem writer does not see an unreadable mode
 ('patch/gem_ext.rs', 'let unreadable_mode = crate::patch::apply::unreadable_mode_entry(files).is_some();',
  'let unreadable_mode = crate::patch::apply::unreadable_mode_entry(files).is_some() && !crate::zz_mut(30);'),
]
for rel, old, new in EDITS:
    p = src / rel
    t = p.read_text()
    n = t.count(old)
    assert n == 1, f'{rel}: {n} matches of {old[:60]!r}'
    p.write_text(t.replace(old, new))
print(f'{len(EDITS)} edits applied')

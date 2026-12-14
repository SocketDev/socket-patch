//! A newer patch over an earlier one, for a gem record that names its
//! platform (#2376).
//!
//! A record qualified with `?platform=` is applied to a copy only when
//! the copy is the distribution it names. A copy that holds the output
//! of an earlier Socket patch for the same release matches neither hash
//! of the newer record, and used to be refused as "no matching variant
//! found": every update of a patched gem failed, for the project and for
//! a CI cache that still held the earlier patch.
//!
//! Behaviors pinned (all offline, the real binary over a synthetic
//! `vendor/bundle` tree whose copies have their gemspecs):
//!   * a `?platform=ruby` record over a ruby-platform copy holding an
//!     earlier patch: the newer patch is written, with the
//!     `content_mismatch_overwritten` warning, as for an unqualified
//!     record;
//!   * the same for a platform gem's copy and the record of its own
//!     platform;
//!   * with sibling records for other platforms in the manifest, only
//!     the copy's own record is written;
//!   * `--strict` still refuses;
//!   * what proves the distribution is the copy's gemspec, never the
//!     stored blob alone: a copy of ANOTHER platform that holds a stored
//!     blob, a platform copy under the ruby-platform record (which is
//!     matched to such a copy by its files alone), a copy with no gemspec
//!     and a copy with a local edit all stay refused and untouched;
//!   * a copy in a state ANOTHER record of the manifest describes is not
//!     one an earlier patch left: a platform copy that holds the
//!     ruby-platform record's patch keeps it, and its own platform's
//!     record is not written over it.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::apply_fixture::{
    install_gem, nokogiri_purl, one_file, patch_record, run_gem_apply, stage_blob, write_manifest,
    GEM_LOCAL, GEM_PRISTINE, GEM_QUALIFIED_PURL, NOKOGIRI_DARWIN_BEFORE, NOKOGIRI_LINUX_PRISTINE,
};
use crate::common::envelope::{
    assert_envelope_invariants, event_codes, event_purls, has_event, parse_json_envelope,
};
use crate::common::git_sha256;

const OVERWRITTEN: &str = "content_mismatch_overwritten";
const NO_VARIANT: &str = "no_matching_variant";
const RACK_BASE: &str = "pkg:gem/rack@3.1.0";
const NOKOGIRI_BASE: &str = "pkg:gem/nokogiri@1.16.5";
const UUID_B: &str = "52525252-5252-4252-8252-525252525252";

/// `before` with the marker of patch `which` appended.
fn patch_output(before: &[u8], which: &str) -> Vec<u8> {
    [before, format!("# SOCKET-PATCH-{which}\n").as_bytes()].concat()
}

/// The gemspec RubyGems writes beside the copy `file` belongs to
/// (`<home>/specifications/<leaf>.gemspec`), naming `platform` as a
/// platform gem's does.
fn write_gemspec(file: &Path, name: &str, version: &str, platform: Option<&str>) {
    // `<home>/gems/<leaf>/lib/<file>` -> `<home>`.
    let gem_dir = file.ancestors().nth(2).unwrap();
    let leaf = gem_dir.file_name().unwrap().to_str().unwrap();
    let specs = gem_dir.ancestors().nth(2).unwrap().join("specifications");
    std::fs::create_dir_all(&specs).unwrap();
    let platform = platform
        .map(|p| format!("  s.platform = \"{p}\".freeze\n"))
        .unwrap_or_default();
    std::fs::write(
        specs.join(format!("{leaf}.gemspec")),
        format!(
            "Gem::Specification.new do |s|\n  s.name = \"{name}\".freeze\n  \
             s.version = \"{version}\".freeze\n{platform}  \
             s.require_paths = [\"lib\".freeze]\nend\n"
        ),
    )
    .unwrap();
}

/// One installed copy: gem dir `leaf` holding `on_disk` in `lib/<name>.rb`,
/// with its gemspec when `spec` is set.
pub(crate) fn install_copy(
    root: &Path,
    name: &str,
    leaf: &str,
    on_disk: &[u8],
    spec: bool,
) -> PathBuf {
    let file = install_gem(root, leaf, &format!("lib/{name}.rb"), on_disk);
    if spec {
        let rest = leaf.strip_prefix(&format!("{name}-")).unwrap();
        let (version, platform) = match rest.split_once('-') {
            Some((version, platform)) => (version, Some(platform)),
            None => (rest, None),
        };
        write_gemspec(&file, name, version, platform);
    }
    file
}

/// The record `purl`: `lib/<name>.rb` from `before` to patch B's output,
/// with that blob staged. Returns patch B's output.
fn record_b(
    root: &Path,
    patches: &mut serde_json::Map<String, Value>,
    purl: &str,
    name: &str,
    before: &[u8],
) -> Vec<u8> {
    let patched = patch_output(before, "B");
    patches.insert(
        purl.to_string(),
        patch_record(
            UUID_B,
            one_file(&format!("lib/{name}.rb"), before, &patched),
        ),
    );
    stage_blob(root, &git_sha256(&patched), &patched);
    patched
}

/// Patch A's output for `before`, stored as `.socket/blobs/` keeps it
/// after an update to patch B. Returns the bytes.
fn earlier_patch(root: &Path, before: &[u8]) -> Vec<u8> {
    let earlier = patch_output(before, "A");
    std::fs::create_dir_all(root.join(".socket")).unwrap();
    stage_blob(root, &git_sha256(&earlier), &earlier);
    earlier
}

/// The run wrote `patched` to `file` for `purl` alone, with the overwrite
/// warning.
fn assert_updated(code: i32, stdout: &str, file: &Path, patched: &[u8], purl: &str) {
    assert_eq!(code, 0, "the newer patch must apply; stdout={stdout}");
    assert_eq!(std::fs::read(file).unwrap(), patched, "stdout={stdout}");
    let v = parse_json_envelope(stdout);
    assert_envelope_invariants(&v, "apply");
    assert_eq!(v["status"], "success", "{v:#}");
    assert_eq!(event_purls(&v, "applied"), [purl], "{v:#}");
    assert!(has_event(&v, "skipped", OVERWRITTEN, purl), "{v:#}");
    assert!(!event_codes(&v).iter().any(|c| c == NO_VARIANT), "{v:#}");
}

/// The run left `file` holding `on_disk` and failed the base as matching
/// no variant.
fn assert_refused(code: i32, stdout: &str, file: &Path, on_disk: &[u8], base: &str) {
    assert_eq!(code, 1, "the copy must be refused; stdout={stdout}");
    assert_eq!(std::fs::read(file).unwrap(), on_disk, "stdout={stdout}");
    let v = parse_json_envelope(stdout);
    assert_envelope_invariants(&v, "apply");
    assert_eq!(v["status"], "partialFailure", "{v:#}");
    assert!(event_purls(&v, "applied").is_empty(), "{v:#}");
    assert!(has_event(&v, "failed", NO_VARIANT, base), "{v:#}");
    assert!(!event_codes(&v).iter().any(|c| c == OVERWRITTEN), "{v:#}");
}

/// The issue: `rack` on the ruby platform holds patch A, the manifest's
/// `?platform=ruby` record is patch B.
#[test]
fn ruby_record_replaces_earlier_patch() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let earlier = earlier_patch(root, GEM_PRISTINE);
    let file = install_copy(root, "rack", "rack-3.1.0", &earlier, true);
    let mut patches = serde_json::Map::new();
    let patched = record_b(root, &mut patches, GEM_QUALIFIED_PURL, "rack", GEM_PRISTINE);
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_updated(code, &stdout, &file, &patched, GEM_QUALIFIED_PURL);

    // The second run finds the patch in place.
    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 0, "stdout={stdout}");
    assert_eq!(std::fs::read(&file).unwrap(), patched);
}

/// A platform gem's copy and the record written for its platform.
#[test]
fn own_platform_record_replaces_earlier_patch() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let earlier = earlier_patch(root, NOKOGIRI_LINUX_PRISTINE);
    let file = install_copy(
        root,
        "nokogiri",
        "nokogiri-1.16.5-x86_64-linux",
        &earlier,
        true,
    );
    let purl = nokogiri_purl("x86_64-linux");
    let mut patches = serde_json::Map::new();
    let patched = record_b(
        root,
        &mut patches,
        &purl,
        "nokogiri",
        NOKOGIRI_LINUX_PRISTINE,
    );
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_updated(code, &stdout, &file, &patched, &purl);
}

/// The ruby-platform record is applied to a platform gem's copy only
/// when its files match the record: the gemspec does not say the copy is
/// that record's distribution, so a stored blob there proves nothing and
/// the copy is refused as before.
#[test]
fn ruby_record_on_platform_copy_holding_a_stored_blob_stays_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let on_disk = earlier_patch(root, NOKOGIRI_LINUX_PRISTINE);
    let file = install_copy(
        root,
        "nokogiri",
        "nokogiri-1.16.5-x86_64-linux",
        &on_disk,
        true,
    );
    let mut patches = serde_json::Map::new();
    record_b(
        root,
        &mut patches,
        &nokogiri_purl("ruby"),
        "nokogiri",
        NOKOGIRI_LINUX_PRISTINE,
    );
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_refused(code, &stdout, &file, &on_disk, NOKOGIRI_BASE);
}

/// A platform copy patched by the ruby-platform record (its own
/// platform's record is for other bytes) is in a state the manifest
/// describes. Its own platform's record sees a stored blob in a copy of
/// its platform, and still must not be written over the patch in place.
#[test]
fn own_platform_record_is_not_written_over_a_sibling_records_patch() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let ruby = nokogiri_purl("ruby");
    let mut patches = serde_json::Map::new();
    let ruby_patched = record_b(root, &mut patches, &ruby, "nokogiri", b"# the source gem\n");
    let linux_patched = record_b(
        root,
        &mut patches,
        &nokogiri_purl("x86_64-linux"),
        "nokogiri",
        NOKOGIRI_LINUX_PRISTINE,
    );
    write_manifest(root, Value::Object(patches));
    let file = install_copy(
        root,
        "nokogiri",
        "nokogiri-1.16.5-x86_64-linux",
        &ruby_patched,
        true,
    );

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_eq!(code, 0, "stdout={stdout}");
    assert_eq!(
        std::fs::read(&file).unwrap(),
        ruby_patched,
        "stdout={stdout}"
    );
    assert_ne!(ruby_patched, linux_patched);
    let v = parse_json_envelope(&stdout);
    assert_envelope_invariants(&v, "apply");
    assert!(event_purls(&v, "applied").is_empty(), "{v:#}");
    assert!(has_event(&v, "skipped", "already_patched", &ruby), "{v:#}");
    assert!(!event_codes(&v).iter().any(|c| c == OVERWRITTEN), "{v:#}");
}

/// With records for two platforms, the copy takes the newer patch of its
/// own platform and nothing of the other's, although that record's file
/// holds a stored blob as well.
#[test]
fn sibling_platform_record_is_not_written_over_earlier_patch() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let earlier = earlier_patch(root, NOKOGIRI_LINUX_PRISTINE);
    let file = install_copy(
        root,
        "nokogiri",
        "nokogiri-1.16.5-x86_64-linux",
        &earlier,
        true,
    );
    let linux = nokogiri_purl("x86_64-linux");
    let mut patches = serde_json::Map::new();
    let patched = record_b(
        root,
        &mut patches,
        &linux,
        "nokogiri",
        NOKOGIRI_LINUX_PRISTINE,
    );
    record_b(
        root,
        &mut patches,
        &nokogiri_purl("arm64-darwin"),
        "nokogiri",
        NOKOGIRI_DARWIN_BEFORE,
    );
    record_b(
        root,
        &mut patches,
        &nokogiri_purl("ruby"),
        "nokogiri",
        b"# the source gem\n",
    );
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_updated(code, &stdout, &file, &patched, &linux);
}

/// `--strict` refuses every mismatch, an earlier patch included.
#[test]
fn strict_refuses_the_update() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let earlier = earlier_patch(root, GEM_PRISTINE);
    let file = install_copy(root, "rack", "rack-3.1.0", &earlier, true);
    let mut patches = serde_json::Map::new();
    record_b(root, &mut patches, GEM_QUALIFIED_PURL, "rack", GEM_PRISTINE);
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--strict", "--json"]);
    assert_eq!(code, 1, "stdout={stdout}");
    assert_eq!(std::fs::read(&file).unwrap(), earlier, "stdout={stdout}");
    let v = parse_json_envelope(&stdout);
    assert!(event_purls(&v, "applied").is_empty(), "{v:#}");
    assert!(!event_codes(&v).iter().any(|c| c == OVERWRITTEN), "{v:#}");
}

/// A copy of another platform is not the record's distribution, whatever
/// it holds: a lone `x86_64-linux` record is never written over an
/// `arm64-darwin` copy, here one whose file holds a stored blob.
#[test]
fn other_platform_copy_holding_a_stored_blob_stays_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let on_disk = earlier_patch(root, NOKOGIRI_DARWIN_BEFORE);
    let file = install_copy(
        root,
        "nokogiri",
        "nokogiri-1.16.5-arm64-darwin",
        &on_disk,
        true,
    );
    let mut patches = serde_json::Map::new();
    record_b(
        root,
        &mut patches,
        &nokogiri_purl("x86_64-linux"),
        "nokogiri",
        NOKOGIRI_LINUX_PRISTINE,
    );
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_refused(code, &stdout, &file, &on_disk, NOKOGIRI_BASE);
}

/// Without its gemspec nothing says which distribution a copy is, so a
/// stored blob in it proves nothing and the copy is refused as before.
#[test]
fn copy_without_gemspec_holding_a_stored_blob_stays_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let earlier = earlier_patch(root, GEM_PRISTINE);
    let file = install_copy(root, "rack", "rack-3.1.0", &earlier, false);
    let mut patches = serde_json::Map::new();
    record_b(root, &mut patches, GEM_QUALIFIED_PURL, "rack", GEM_PRISTINE);
    write_manifest(root, Value::Object(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_refused(code, &stdout, &file, &earlier, RACK_BASE);
}

/// A local edit is no Socket content: the copy is refused as before,
/// gemspec or not.
#[test]
fn local_edit_stays_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file = install_copy(root, "rack", "rack-3.1.0", GEM_LOCAL, true);
    let mut patches = serde_json::Map::new();
    record_b(root, &mut patches, GEM_QUALIFIED_PURL, "rack", GEM_PRISTINE);
    write_manifest(root, json!(patches));

    let (code, stdout, _) = run_gem_apply(root, &["--json"]);
    assert_refused(code, &stdout, &file, GEM_LOCAL, RACK_BASE);
}

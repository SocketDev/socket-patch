use crate::utils::serde::serialize_sorted;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Information about a vulnerability fixed by a patch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VulnerabilityInfo {
    pub cves: Vec<String>,
    pub summary: String,
    pub severity: String,
    pub description: String,
}

/// The permission bits a patched file may have, for a patch that fixes a
/// package's file permissions: the `mode` of a file entry, spelled `0` and
/// three octal digits (`"0644"`, `"0755"`).
///
/// It is an upper bound on the write bits of the installed file, never a
/// mode to set: a file is patched while it has no group-write or
/// other-write bit that the mode lacks ([`FileMode::excess_write_bits`]),
/// and patching it clears exactly those bits. Read, execute and owner bits
/// are never changed, so a read-only (`0444`) or owner-only (`0600`) copy
/// satisfies `"0644"` as it is.
///
/// A `mode` in any other spelling still loads, and is written back as it
/// was read: it is one this release cannot read
/// ([`FileMode::is_readable`]), so the patch it belongs to can be neither
/// applied in place nor reported as applied, and every other patch of the
/// manifest works as before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMode(ModeRepr);

#[derive(Debug, Clone, PartialEq, Eq)]
enum ModeRepr {
    /// `0` and three octal digits: the permission bits.
    Bits(u16),
    /// Any other value, as the manifest or the API response holds it.
    /// Boxed: a `Value` is several times the size of the bits, and every
    /// file entry would carry the room for one.
    Unreadable(Box<serde_json::Value>),
}

impl FileMode {
    /// The mode `text` spells: exactly `0` and three octal digits.
    /// Anything else is `None`.
    pub fn parse(text: &str) -> Option<Self> {
        let digits = text.strip_prefix('0')?;
        if digits.len() != 3 {
            return None;
        }
        digits
            .bytes()
            .try_fold(0u16, |bits, digit| match digit {
                b'0'..=b'7' => Some(bits << 3 | u16::from(digit - b'0')),
                _ => None,
            })
            .map(|bits| Self(ModeRepr::Bits(bits)))
    }

    /// The permission bits (`0o644`); `None` for a mode this release
    /// cannot read.
    pub fn bits(&self) -> Option<u32> {
        match &self.0 {
            ModeRepr::Bits(bits) => Some(u32::from(*bits)),
            ModeRepr::Unreadable(_) => None,
        }
    }

    /// Whether this release can read the mode. A file whose entry has one
    /// it cannot read is never patched and never reported as patched
    /// ([`VerifyStatus::UnreadableMode`](crate::patch::apply::VerifyStatus::UnreadableMode)).
    pub fn is_readable(&self) -> bool {
        self.bits().is_some()
    }

    /// The group-write and other-write bits a file with permission bits
    /// `file_mode` has and this mode does not grant: what makes the file
    /// unpatched, and what patching it clears. `0` when it has none, and
    /// for a mode this release cannot read, which names no bit to clear
    /// (such an entry is refused before its file's bits are looked at).
    pub fn excess_write_bits(&self, file_mode: u32) -> u32 {
        self.bits().map_or(0, |bits| file_mode & 0o022 & !bits)
    }
}

/// `0644` for a mode this release reads; the JSON it was read from
/// (`"0o644"`, `420`) for one it does not.
impl std::fmt::Display for FileMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            ModeRepr::Bits(bits) => write!(f, "0{bits:03o}"),
            ModeRepr::Unreadable(value) => write!(f, "{value}"),
        }
    }
}

impl Serialize for FileMode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.0 {
            ModeRepr::Bits(_) => serializer.collect_str(self),
            ModeRepr::Unreadable(value) => value.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for FileMode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(value
            .as_str()
            .and_then(Self::parse)
            .unwrap_or_else(|| Self(ModeRepr::Unreadable(Box::new(value)))))
    }
}

/// Hash information for a single patched file.
///
/// Both hashes are lowercase hex once deserialized, whatever case the
/// manifest spells them in (#707): apply and rollback verification, blob
/// names and vendored pins then compare them to a computed (lowercase)
/// git-sha256 with plain `==`, and no comparison site needs its own case
/// rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PatchFileInfo {
    #[serde(deserialize_with = "deserialize_hash")]
    pub before_hash: String,
    #[serde(deserialize_with = "deserialize_hash")]
    pub after_hash: String,
    /// Set when the file's permissions are part of the fix (see
    /// [`FileMode`]). Such an entry may leave the content as it is
    /// (`before_hash == after_hash`): the fix is the permission bits alone.
    /// Absent on every other entry, which is patched by its content only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<FileMode>,
}

impl PatchFileInfo {
    /// Whether the entry fixes the file's permissions and nothing else: it
    /// has a `mode` and leaves the content as it is. Such an entry changes
    /// no byte, so it is no build input and no stale-bytecode source.
    pub fn is_permissions_only(&self) -> bool {
        self.mode.is_some() && !self.after_hash.is_empty() && self.before_hash == self.after_hash
    }
}

/// The manifest's hash case policy: a loaded hash is lowercase hex.
fn deserialize_hash<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut hash = String::deserialize(deserializer)?;
    hash.make_ascii_lowercase();
    Ok(hash)
}

/// A single patch record in the manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PatchRecord {
    pub uuid: String,
    pub exported_at: String,
    /// Maps relative file path -> hash info.
    #[serde(serialize_with = "serialize_sorted")]
    pub files: HashMap<String, PatchFileInfo>,
    /// Maps vulnerability ID (e.g., "GHSA-...") -> vulnerability info.
    #[serde(serialize_with = "serialize_sorted")]
    pub vulnerabilities: HashMap<String, VulnerabilityInfo>,
    pub description: String,
    pub license: String,
    pub tier: String,
}

/// Legacy `setup` configuration, written by the `setup` command that v5
/// removed. Still parsed and kept on rewrite (so a v4 manifest round-trips
/// byte-stably) but read by nothing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct SetupConfig {
    /// Workspace-member paths (relative to the repo root, forward-slashed) that
    /// the removed `setup` skipped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Ecosystems (by `Ecosystem::cli_name`, e.g. `"pypi"`) the pre-v5 `vex`
    /// attested with no install hook wired.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manual: Vec<String>,
}

impl SetupConfig {
    /// Whether this carries no setup state (so the manifest can omit the key).
    fn is_empty(&self) -> bool {
        self.exclude.is_empty() && self.manual.is_empty()
    }
}

/// Whether the optional `setup` block should be omitted from the serialized
/// manifest. It's omitted both when absent (`None`) *and* when present but
/// carrying no state (`Some` of an empty [`SetupConfig`]) — the two are
/// logically identical ("no setup state"), so collapsing them keeps the
/// on-disk `.socket/manifest.json` byte-stable regardless of which in-memory
/// representation produced it.
fn setup_is_absent(setup: &Option<SetupConfig>) -> bool {
    setup.as_ref().is_none_or(SetupConfig::is_empty)
}

/// The top-level patch manifest structure.
/// Stored as `.socket/manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PatchManifest {
    /// Maps package PURL (e.g., "pkg:npm/lodash@4.17.21") -> patch record.
    #[serde(serialize_with = "serialize_sorted")]
    pub patches: HashMap<String, PatchRecord>,
    /// Optional legacy `setup` state (see [`SetupConfig`]).
    /// Absent on manifests that predate / don't use it (serde default), and
    /// omitted from the serialized form when empty so existing manifests are
    /// byte-stable.
    #[serde(default, skip_serializing_if = "setup_is_absent")]
    pub setup: Option<SetupConfig>,
}

impl PatchManifest {
    /// Create an empty manifest.
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_manifest_roundtrip() {
        let manifest = PatchManifest::new();
        let json = serde_json::to_string_pretty(&manifest).unwrap();
        let parsed: PatchManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.patches.len(), 0);
    }

    #[test]
    fn test_manifest_with_patch_roundtrip() {
        let json = r#"{
  "patches": {
    "pkg:npm/simplehttpserver@0.0.6": {
      "uuid": "12345678-1234-1234-1234-123456789abc",
      "exportedAt": "2024-01-15T10:00:00Z",
      "files": {
        "package/lib/server.js": {
          "beforeHash": "aaaa000000000000000000000000000000000000000000000000000000000000",
          "afterHash": "bbbb000000000000000000000000000000000000000000000000000000000000"
        }
      },
      "vulnerabilities": {
        "GHSA-jrhj-2j3q-xf3v": {
          "cves": ["CVE-2024-1234"],
          "summary": "Path traversal vulnerability",
          "severity": "high",
          "description": "A path traversal vulnerability exists in simplehttpserver"
        }
      },
      "description": "Fix path traversal vulnerability",
      "license": "MIT",
      "tier": "free"
    }
  }
}"#;

        let manifest: PatchManifest = serde_json::from_str(json).unwrap();
        assert_eq!(manifest.patches.len(), 1);

        let patch = manifest
            .patches
            .get("pkg:npm/simplehttpserver@0.0.6")
            .unwrap();
        assert_eq!(patch.uuid, "12345678-1234-1234-1234-123456789abc");
        assert_eq!(patch.files.len(), 1);
        assert_eq!(patch.vulnerabilities.len(), 1);
        assert_eq!(patch.tier, "free");

        let file_info = patch.files.get("package/lib/server.js").unwrap();
        assert_eq!(
            file_info.before_hash,
            "aaaa000000000000000000000000000000000000000000000000000000000000"
        );

        let vuln = patch.vulnerabilities.get("GHSA-jrhj-2j3q-xf3v").unwrap();
        assert_eq!(vuln.cves, vec!["CVE-2024-1234"]);
        assert_eq!(vuln.severity, "high");

        // Verify round-trip
        let serialized = serde_json::to_string_pretty(&manifest).unwrap();
        let reparsed: PatchManifest = serde_json::from_str(&serialized).unwrap();
        assert_eq!(manifest, reparsed);
    }

    #[test]
    fn test_camel_case_serialization() {
        let file_info = PatchFileInfo {
            before_hash: "aaa".to_string(),
            after_hash: "bbb".to_string(),
            mode: None,
        };
        let json = serde_json::to_string(&file_info).unwrap();
        assert!(json.contains("beforeHash"));
        assert!(json.contains("afterHash"));
        assert!(!json.contains("before_hash"));
        assert!(!json.contains("after_hash"));
    }

    #[test]
    fn test_patch_record_camel_case() {
        let record = PatchRecord {
            uuid: "test-uuid".to_string(),
            exported_at: "2024-01-01T00:00:00Z".to_string(),
            files: HashMap::new(),
            vulnerabilities: HashMap::new(),
            description: "test".to_string(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
        };
        let json = serde_json::to_string(&record).unwrap();
        assert!(json.contains("exportedAt"));
        assert!(!json.contains("exported_at"));
    }

    // ── Regression: pin the on-the-wire JSON contract with the TS schema ──
    //
    // schema.rs is a pure serde DTO whose only job is to match the
    // camelCase shape that the legacy TS tool (manifest-schema.ts) reads and
    // writes. The tests below lock that contract so a dropped or mistyped
    // `rename_all`, a renamed field, or a removed field fails loudly rather
    // than silently producing a manifest the TS tooling can't read.

    // The camelCase rename must be ENFORCED on input, not merely emitted on
    // output. A manifest carrying snake_case keys (as a naive serializer
    // without `rename_all` would produce) must be rejected, otherwise the two
    // implementations could silently drift apart.
    #[test]
    fn test_patch_file_info_rejects_snake_case_keys() {
        let snake = r#"{"before_hash": "a", "after_hash": "b"}"#;
        assert!(
            serde_json::from_str::<PatchFileInfo>(snake).is_err(),
            "snake_case keys must not deserialize -- the wire contract is camelCase"
        );

        let camel = r#"{"beforeHash": "a", "afterHash": "b"}"#;
        let parsed: PatchFileInfo = serde_json::from_str(camel).unwrap();
        assert_eq!(parsed.before_hash, "a");
        assert_eq!(parsed.after_hash, "b");
    }

    // Likewise for `exportedAt` on a record: snake_case must be rejected.
    #[test]
    fn test_patch_record_rejects_snake_case_exported_at() {
        let json = r#"{
            "uuid": "11111111-1111-4111-8111-111111111111",
            "exported_at": "2024-01-01T00:00:00Z",
            "files": {},
            "vulnerabilities": {},
            "description": "d",
            "license": "MIT",
            "tier": "free"
        }"#;
        assert!(
            serde_json::from_str::<PatchRecord>(json).is_err(),
            "exported_at must be rejected; the contract field is exportedAt"
        );
    }

    // VulnerabilityInfo intentionally has NO `rename_all` (all fields are
    // single lowercase words). Pin its exact keys so nobody "helpfully" adds a
    // rename that would break the contract, and exercise an empty `cves` array
    // (the medium-severity shape from the TS test suite).
    #[test]
    fn test_vulnerability_info_exact_keys_and_empty_cves() {
        let json = r#"{
            "cves": [],
            "summary": "Some vuln",
            "severity": "medium",
            "description": "A medium severity vulnerability"
        }"#;
        let vuln: VulnerabilityInfo = serde_json::from_str(json).unwrap();
        assert!(vuln.cves.is_empty());
        assert_eq!(vuln.severity, "medium");

        let serialized = serde_json::to_string(&vuln).unwrap();
        for key in ["\"cves\"", "\"summary\"", "\"severity\"", "\"description\""] {
            assert!(serialized.contains(key), "missing key {key}");
        }
    }

    // Every PatchRecord field is required (mirroring the TS zod schema, which
    // rejects records missing any field). Dropping any one must fail.
    #[test]
    fn test_patch_record_requires_all_fields() {
        // A complete record, used as the baseline.
        let complete = serde_json::json!({
            "uuid": "11111111-1111-4111-8111-111111111111",
            "exportedAt": "2024-01-01T00:00:00Z",
            "files": {},
            "vulnerabilities": {},
            "description": "d",
            "license": "MIT",
            "tier": "free"
        });
        assert!(serde_json::from_value::<PatchRecord>(complete.clone()).is_ok());

        for field in [
            "uuid",
            "exportedAt",
            "files",
            "vulnerabilities",
            "description",
            "license",
            "tier",
        ] {
            let mut partial = complete.clone();
            partial.as_object_mut().unwrap().remove(field);
            assert!(
                serde_json::from_value::<PatchRecord>(partial).is_err(),
                "a record missing `{field}` must be rejected"
            );
        }
    }

    // A multi-patch manifest mirroring the TS test suite (a free/MIT patch and
    // a paid/Apache-2.0 patch) must survive a full deserialize -> serialize ->
    // deserialize round-trip with deep equality, guarding against a serializer
    // that drops nested records, files, or vulnerabilities.
    #[test]
    fn test_multi_patch_manifest_deep_roundtrip() {
        let json = r#"{
  "patches": {
    "pkg:npm/pkg-a@1.0.0": {
      "uuid": "550e8400-e29b-41d4-a716-446655440001",
      "exportedAt": "2024-01-01T00:00:00Z",
      "files": {
        "package/lib/index.js": { "beforeHash": "aaa", "afterHash": "bbb" }
      },
      "vulnerabilities": {},
      "description": "Patch A",
      "license": "MIT",
      "tier": "free"
    },
    "pkg:npm/pkg-b@2.0.0": {
      "uuid": "550e8400-e29b-41d4-a716-446655440002",
      "exportedAt": "2024-02-01T00:00:00Z",
      "files": {
        "package/src/main.js": { "beforeHash": "ccc", "afterHash": "ddd" }
      },
      "vulnerabilities": {
        "GHSA-xxxx-yyyy-zzzz": {
          "cves": [],
          "summary": "Some vuln",
          "severity": "medium",
          "description": "A medium severity vulnerability"
        }
      },
      "description": "Patch B",
      "license": "Apache-2.0",
      "tier": "paid"
    }
  }
}"#;

        let manifest: PatchManifest = serde_json::from_str(json).unwrap();
        assert_eq!(manifest.patches.len(), 2);

        let serialized = serde_json::to_string_pretty(&manifest).unwrap();
        let reparsed: PatchManifest = serde_json::from_str(&serialized).unwrap();
        assert_eq!(manifest, reparsed);

        let b = reparsed.patches.get("pkg:npm/pkg-b@2.0.0").unwrap();
        assert_eq!(b.license, "Apache-2.0");
        assert_eq!(b.tier, "paid");
        assert_eq!(b.vulnerabilities.len(), 1);
        assert!(b
            .vulnerabilities
            .get("GHSA-xxxx-yyyy-zzzz")
            .unwrap()
            .cves
            .is_empty());
    }

    // ── Regression: deterministic, sorted serialization ──
    //
    // The manifest is persisted as `.socket/manifest.json` and committed to git.
    // The maps are `HashMap`s, whose iteration order is randomized per instance,
    // so a naive derive would emit keys in arbitrary order and churn the file on
    // every write. `serialize_sorted` pins the keys to sorted order. These tests
    // guard that contract (and would fail if the `serialize_with` attribute were
    // dropped, surfacing the non-deterministic order).

    // Top-level `patches` keys (PURLs) must be emitted in sorted order, no matter
    // what order they were inserted in.
    #[test]
    fn test_manifest_patches_serialize_in_sorted_order() {
        let mk = |uuid: &str| PatchRecord {
            uuid: uuid.to_string(),
            exported_at: "2024-01-01T00:00:00Z".to_string(),
            files: HashMap::new(),
            vulnerabilities: HashMap::new(),
            description: "d".to_string(),
            license: "MIT".to_string(),
            tier: "free".to_string(),
        };

        // Insert in deliberately reverse-sorted order.
        let mut patches = HashMap::new();
        patches.insert("pkg:npm/zzz@1.0.0".to_string(), mk("u-z"));
        patches.insert("pkg:npm/mmm@1.0.0".to_string(), mk("u-m"));
        patches.insert("pkg:npm/aaa@1.0.0".to_string(), mk("u-a"));
        let manifest = PatchManifest {
            patches,
            setup: None,
        };

        let json = serde_json::to_string(&manifest).unwrap();
        let a = json.find("pkg:npm/aaa@1.0.0").unwrap();
        let m = json.find("pkg:npm/mmm@1.0.0").unwrap();
        let z = json.find("pkg:npm/zzz@1.0.0").unwrap();
        assert!(
            a < m && m < z,
            "patches must serialize in sorted key order, got: {json}"
        );
    }

    // Serialization must be byte-stable: two distinct HashMaps (which may have
    // different internal iteration orders) holding the same logical content must
    // produce identical JSON. Re-inserting in a different order proves the output
    // doesn't depend on HashMap iteration order.
    #[test]
    fn test_manifest_serialization_is_byte_stable() {
        let mk = |uuid: &str| {
            let mut files = HashMap::new();
            files.insert(
                "package/z.js".to_string(),
                PatchFileInfo {
                    before_hash: "b1".to_string(),
                    after_hash: "a1".to_string(),
                    mode: None,
                },
            );
            files.insert(
                "package/a.js".to_string(),
                PatchFileInfo {
                    before_hash: "b2".to_string(),
                    after_hash: "a2".to_string(),
                    mode: None,
                },
            );
            let mut vulns = HashMap::new();
            vulns.insert(
                "GHSA-zzzz".to_string(),
                VulnerabilityInfo {
                    cves: vec![],
                    summary: "s".to_string(),
                    severity: "low".to_string(),
                    description: "d".to_string(),
                },
            );
            vulns.insert(
                "GHSA-aaaa".to_string(),
                VulnerabilityInfo {
                    cves: vec![],
                    summary: "s".to_string(),
                    severity: "low".to_string(),
                    description: "d".to_string(),
                },
            );
            PatchRecord {
                uuid: uuid.to_string(),
                exported_at: "2024-01-01T00:00:00Z".to_string(),
                files,
                vulnerabilities: vulns,
                description: "d".to_string(),
                license: "MIT".to_string(),
                tier: "free".to_string(),
            }
        };

        // Two manifests with the same content but opposite patch-insertion order.
        let mut p1 = HashMap::new();
        p1.insert("pkg:npm/aaa@1.0.0".to_string(), mk("u-a"));
        p1.insert("pkg:npm/zzz@1.0.0".to_string(), mk("u-z"));
        let m1 = PatchManifest {
            patches: p1,
            setup: None,
        };

        let mut p2 = HashMap::new();
        p2.insert("pkg:npm/zzz@1.0.0".to_string(), mk("u-z"));
        p2.insert("pkg:npm/aaa@1.0.0".to_string(), mk("u-a"));
        let m2 = PatchManifest {
            patches: p2,
            setup: None,
        };

        assert_eq!(
            serde_json::to_string_pretty(&m1).unwrap(),
            serde_json::to_string_pretty(&m2).unwrap(),
            "manifest JSON must be byte-stable regardless of HashMap order"
        );

        // And the nested `files` / `vulnerabilities` keys must themselves be sorted.
        let json = serde_json::to_string(&m1).unwrap();
        assert!(json.find("package/a.js").unwrap() < json.find("package/z.js").unwrap());
        assert!(json.find("GHSA-aaaa").unwrap() < json.find("GHSA-zzzz").unwrap());
    }

    // ── Regression: the optional `setup` block is omitted when it carries no
    // state ──
    //
    // The field doc promises `setup` is "omitted from the serialized form when
    // empty so existing manifests are byte-stable." A `Some` of an empty
    // `SetupConfig` (which a load of `"setup": {}` produces) must not leak a
    // spurious `"setup":{}` key, so the skip predicate (`setup_is_absent`)
    // checks emptiness, not just `Option::is_none`.

    // A `Some` of an empty config must serialize byte-identically to `None`:
    // no `setup` key at all.
    #[test]
    fn test_empty_setup_some_serializes_identically_to_none() {
        let with_none = PatchManifest {
            patches: HashMap::new(),
            setup: None,
        };
        let with_empty_some = PatchManifest {
            patches: HashMap::new(),
            setup: Some(SetupConfig::default()),
        };

        let none_json = serde_json::to_string_pretty(&with_none).unwrap();
        let empty_some_json = serde_json::to_string_pretty(&with_empty_some).unwrap();

        assert!(
            !none_json.contains("setup"),
            "a None setup must not emit a `setup` key, got: {none_json}"
        );
        assert!(
            !empty_some_json.contains("setup"),
            "a Some(empty) setup must also be omitted (byte-stability), got: {empty_some_json}"
        );
        assert_eq!(
            none_json, empty_some_json,
            "None and Some(empty) setup must serialize byte-identically"
        );
    }

    // A manifest deserialized from a literal `"setup": {}` must re-serialize
    // without the empty block (the normalization the byte-stability contract
    // depends on).
    #[test]
    fn test_loaded_empty_setup_object_is_dropped_on_reserialize() {
        let json = r#"{ "patches": {}, "setup": {} }"#;
        let manifest: PatchManifest = serde_json::from_str(json).unwrap();
        // The empty object parses into a (logically empty) config...
        assert!(manifest.setup.as_ref().is_none_or(SetupConfig::is_empty));
        // ...but must not survive into the serialized form.
        let reserialized = serde_json::to_string(&manifest).unwrap();
        assert!(
            !reserialized.contains("setup"),
            "an empty `setup` block must be dropped on re-serialize, got: {reserialized}"
        );
    }

    // A *non-empty* setup block must still round-trip in full — the fix must
    // omit only the empty case, never drop real state.
    #[test]
    fn test_populated_setup_roundtrips() {
        let manifest = PatchManifest {
            patches: HashMap::new(),
            setup: Some(SetupConfig {
                exclude: vec!["crates/member-a".to_string()],
                manual: vec!["pypi".to_string()],
            }),
        };
        let json = serde_json::to_string(&manifest).unwrap();
        assert!(
            json.contains("\"setup\""),
            "populated setup must be emitted"
        );
        assert!(json.contains("crates/member-a"));
        assert!(json.contains("pypi"));

        let reparsed: PatchManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(
            manifest, reparsed,
            "populated setup must round-trip exactly"
        );
        let setup = reparsed.setup.unwrap();
        assert_eq!(setup.exclude, vec!["crates/member-a".to_string()]);
        assert_eq!(setup.manual, vec!["pypi".to_string()]);
    }

    // A manifest missing the top-level `patches` key must be rejected (the TS
    // schema requires it; `{}` is not a valid manifest).
    #[test]
    fn test_manifest_requires_patches_field() {
        assert!(
            serde_json::from_str::<PatchManifest>("{}").is_err(),
            "a manifest without a `patches` field must be rejected"
        );
    }

    /// A file entry's `mode` is `0` and three octal digits, kept as
    /// written; an entry without one neither reads nor writes the key, so
    /// every manifest written before the field existed round-trips
    /// byte-for-byte.
    #[test]
    fn test_patch_file_info_mode_round_trips_and_is_absent_by_default() {
        let plain: PatchFileInfo =
            serde_json::from_str(r#"{"beforeHash": "a", "afterHash": "b"}"#).unwrap();
        assert_eq!(plain.mode, None);
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            r#"{"beforeHash":"a","afterHash":"b"}"#
        );

        for (text, bits) in [
            ("0644", 0o644),
            ("0755", 0o755),
            ("0000", 0),
            ("0777", 0o777),
        ] {
            let json = format!(r#"{{"beforeHash":"a","afterHash":"a","mode":"{text}"}}"#);
            let parsed: PatchFileInfo = serde_json::from_str(&json).unwrap();
            let mode = parsed.mode.as_ref().unwrap();
            assert!(mode.is_readable(), "{text}");
            assert_eq!(mode.bits(), Some(bits), "{text}");
            assert_eq!(mode.to_string(), text);
            assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
        }
    }

    /// A mode in any other spelling is one this release cannot read. The
    /// entry still loads, so one such entry cannot take the rest of the
    /// manifest with it, and the mode is written back exactly as it was
    /// read, so a rewrite of the manifest never drops or changes it.
    #[test]
    fn test_patch_file_info_keeps_a_mode_it_cannot_read_as_written() {
        for mode in [
            r#""644""#,
            r#""00644""#,
            r#""0o644""#,
            r#""0788""#,
            r#""4755""#,
            r#""rw-r--r--""#,
            r#""""#,
            r#""0644 ""#,
            "420",
            "true",
            r#"["0644"]"#,
            r#"{"bits":"0644","owner":"root"}"#,
        ] {
            let json = format!(r#"{{"beforeHash":"a","afterHash":"a","mode":{mode}}}"#);
            let parsed: PatchFileInfo = serde_json::from_str(&json).unwrap();
            let held = parsed.mode.as_ref().unwrap();
            assert!(!held.is_readable(), "mode {mode} must not be read");
            assert_eq!(held.bits(), None, "{mode}");
            assert_eq!(held.excess_write_bits(0o777), 0, "{mode}");
            assert_eq!(held.to_string(), mode, "{mode}");
            assert_eq!(serde_json::to_string(&parsed).unwrap(), json, "{mode}");
        }
        // An explicit null is an absent mode, and is not written back.
        let null: PatchFileInfo =
            serde_json::from_str(r#"{"beforeHash":"a","afterHash":"b","mode":null}"#).unwrap();
        assert_eq!(null.mode, None);
        assert_eq!(
            serde_json::to_string(&null).unwrap(),
            r#"{"beforeHash":"a","afterHash":"b"}"#
        );
    }

    /// One entry with a mode this release cannot read leaves the manifest
    /// loadable, every other record as it was, and its own mode in place
    /// through a load and a save.
    #[test]
    fn test_manifest_with_an_unreadable_mode_loads_and_round_trips() {
        let json = r#"{
  "patches": {
    "pkg:gem/a@1.0.0": {
      "uuid": "11111111-1111-4111-8111-111111111111",
      "exportedAt": "2026-01-01T00:00:00Z",
      "files": {
        "lib/a.rb": { "beforeHash": "aa", "afterHash": "aa", "mode": "u=rw,go=r" }
      },
      "vulnerabilities": {},
      "description": "a",
      "license": "MIT",
      "tier": "free"
    },
    "pkg:gem/b@1.0.0": {
      "uuid": "22222222-2222-4222-8222-222222222222",
      "exportedAt": "2026-01-01T00:00:00Z",
      "files": {
        "lib/b.rb": { "beforeHash": "bb", "afterHash": "cc", "mode": "0644" },
        "lib/c.rb": { "beforeHash": "dd", "afterHash": "ee" }
      },
      "vulnerabilities": {},
      "description": "b",
      "license": "MIT",
      "tier": "free"
    }
  }
}"#;
        let manifest: PatchManifest = serde_json::from_str(json).unwrap();
        let unreadable = &manifest.patches["pkg:gem/a@1.0.0"].files["lib/a.rb"];
        assert!(!unreadable.mode.as_ref().unwrap().is_readable());
        let other = &manifest.patches["pkg:gem/b@1.0.0"].files;
        assert_eq!(other["lib/b.rb"].mode, FileMode::parse("0644"));
        assert_eq!(other["lib/c.rb"].mode, None);

        let saved = serde_json::to_value(&manifest).unwrap();
        assert_eq!(
            saved,
            serde_json::from_str::<serde_json::Value>(json).unwrap()
        );
    }

    /// The write bits a mode does not grant are the group-write and
    /// other-write bits it lacks, and nothing else of a file's mode.
    #[test]
    fn test_file_mode_excess_write_bits() {
        let mode = |text| FileMode::parse(text).unwrap();
        assert_eq!(mode("0644").excess_write_bits(0o666), 0o022);
        assert_eq!(mode("0644").excess_write_bits(0o664), 0o020);
        assert_eq!(mode("0644").excess_write_bits(0o646), 0o002);
        assert_eq!(mode("0755").excess_write_bits(0o777), 0o022);
        assert_eq!(mode("0664").excess_write_bits(0o666), 0o002);
        for held in [0o644, 0o444, 0o600, 0o755, 0o4755, 0o100644, 0o711] {
            assert_eq!(mode("0644").excess_write_bits(held), 0, "{held:o}");
        }
        assert_eq!(mode("0666").excess_write_bits(0o7777), 0);
    }

    /// #707: a hand-edited or third-party manifest may spell its hashes in
    /// uppercase. They load as lowercase, the case every computed
    /// git-sha256 and every blob name uses; an empty `beforeHash` (a
    /// patch-added file) stays empty.
    #[test]
    fn test_patch_file_info_loads_hashes_lowercase() {
        let upper = "ABCDEF0123456789".repeat(4);
        let json = format!(r#"{{"beforeHash": "{upper}", "afterHash": "{upper}"}}"#);
        let parsed: PatchFileInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.before_hash, upper.to_ascii_lowercase());
        assert_eq!(parsed.after_hash, upper.to_ascii_lowercase());

        let added: PatchFileInfo =
            serde_json::from_str(r#"{"beforeHash": "", "afterHash": "AB"}"#).unwrap();
        assert_eq!(added.before_hash, "");
        assert_eq!(added.after_hash, "ab");

        // Re-serializing writes the normalized spelling.
        let json = serde_json::to_string(&parsed).unwrap();
        assert!(!json.contains(&upper), "{json}");
    }

    /// #707 end to end: the same patch, with its hashes uppercased in the
    /// manifest, verifies, applies and rolls back exactly like the
    /// lowercase one. Before the load normalized them, apply and rollback
    /// compared the computed (lowercase) hash with `==` and reported
    /// `HashMismatch` for bytes that matched.
    #[tokio::test]
    async fn test_uppercase_manifest_hashes_apply_and_roll_back() {
        use crate::hash::git_sha256::compute_git_sha256_from_bytes;
        use crate::patch::apply::{
            apply_package_patch, verify_file_patch, MismatchPolicy, PatchSources, VerifyStatus,
        };
        use crate::patch::rollback::{
            rollback_package_patch, verify_file_rollback, VerifyRollbackStatus,
        };

        let original = b"module.exports = 'vulnerable';\n";
        let patched = b"module.exports = 'fixed';\n";
        let before = compute_git_sha256_from_bytes(original);
        let after = compute_git_sha256_from_bytes(patched);

        for upper in [false, true] {
            let spell = |h: &str| {
                if upper {
                    h.to_ascii_uppercase()
                } else {
                    h.to_string()
                }
            };
            let manifest_json = format!(
                r#"{{"patches": {{"pkg:npm/demo@1.0.0": {{
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "exportedAt": "2024-01-01T00:00:00Z",
                    "files": {{"package/index.js": {{"beforeHash": "{}", "afterHash": "{}"}}}},
                    "vulnerabilities": {{}},
                    "description": "d", "license": "MIT", "tier": "free"
                }}}}}}"#,
                spell(&before),
                spell(&after)
            );
            let dir = tempfile::tempdir().unwrap();
            let manifest_path = dir.path().join("manifest.json");
            std::fs::write(&manifest_path, manifest_json).unwrap();
            let manifest = crate::manifest::operations::read_manifest(&manifest_path)
                .await
                .unwrap()
                .unwrap();
            let files = &manifest.patches["pkg:npm/demo@1.0.0"].files;
            let info = &files["package/index.js"];

            let pkg = dir.path().join("pkg");
            std::fs::create_dir_all(&pkg).unwrap();
            std::fs::write(pkg.join("index.js"), original).unwrap();
            // Blobs are stored under the lowercase name blob download uses.
            let blobs = dir.path().join("blobs");
            std::fs::create_dir_all(&blobs).unwrap();
            std::fs::write(blobs.join(&before), original).unwrap();
            std::fs::write(blobs.join(&after), patched).unwrap();

            let verify = verify_file_patch(&pkg, "package/index.js", info).await;
            assert_eq!(
                verify.status,
                VerifyStatus::Ready,
                "upper={upper}: {verify:?}"
            );
            let applied = apply_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                "pkg:npm/demo@1.0.0",
                &pkg,
                files,
                &PatchSources::blobs_only(&blobs),
                false,
                MismatchPolicy::Strict,
            )
            .await;
            assert!(applied.success, "upper={upper}: {:?}", applied.error);
            assert_eq!(std::fs::read(pkg.join("index.js")).unwrap(), patched);

            let verify = verify_file_rollback(&pkg, "package/index.js", info, &blobs).await;
            assert_eq!(
                verify.status,
                VerifyRollbackStatus::Ready,
                "upper={upper}: {verify:?}"
            );
            let rolled = rollback_package_patch(
                crate::utils::repo_root::ReadScope::Workspace,
                "pkg:npm/demo@1.0.0",
                &pkg,
                files,
                &blobs,
                false,
            )
            .await;
            assert!(rolled.success, "upper={upper}: {:?}", rolled.error);
            assert_eq!(std::fs::read(pkg.join("index.js")).unwrap(), original);
        }
    }
}

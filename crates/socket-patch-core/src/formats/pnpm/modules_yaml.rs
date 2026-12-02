//! pnpm's install record, `node_modules/.modules.yaml`: JSON on pnpm 10+,
//! YAML before. Its top-level fields are read here, once, so the crawler,
//! the version gate and the redirect upstream agree on quoting and on
//! which of two duplicate keys wins (#1918).

use crate::formats::text::strip_bom;

/// The top-level string `key` of a `.modules.yaml`: from the JSON object
/// on pnpm 10+, else the last top-level YAML scalar (the shared pnpm
/// settings reader, [`super::workspace::top_level_scalar`]). An empty
/// value is `Some("")`; callers that read empty as unset filter it.
pub(crate) fn field(text: &str, key: &str) -> Option<String> {
    let text = strip_bom(text);
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
        return value.get(key)?.as_str().map(str::to_string);
    }
    super::workspace::top_level_scalar(text, key)
}

/// The fields of a `.modules.yaml` that say how the install is laid out
/// on disk.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Layout {
    layout_version: Option<u64>,
    node_linker: Option<String>,
    /// pnpm <= 4's spelling of a `publicHoistPattern` of `*`.
    shamefully_hoist: Option<bool>,
    public_hoist_pattern: Option<Vec<String>>,
    /// The virtual store, relative to `node_modules` (absolute on old
    /// pnpm, and on Windows).
    pub(crate) virtual_store_dir: Option<String>,
}

/// The `layoutVersion` pnpm 6 to 12 record: a flat virtual store of
/// `<entry>/node_modules/<name>` dirs.
const FLAT_STORE_LAYOUT_VERSION: u64 = 5;

impl Layout {
    /// Read a record, JSON or YAML; `None` when it parses as neither, or
    /// a field holds a value that is not of its type.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let text = strip_bom(text);
        serde_json::from_str(text)
            .ok()
            .or_else(|| serde_saphyr::from_str(text).ok())
    }

    /// Whether the install is one of pnpm's isolated linker over a flat
    /// virtual store, without `shamefully-hoist`: every package is then a
    /// dir of a store entry, reached through links alone. A record of
    /// another linker (`hoisted`, `pnp`), of another store layout or of a
    /// `publicHoistPattern` of `*` is not.
    pub(crate) fn is_isolated(&self) -> bool {
        self.layout_version == Some(FLAT_STORE_LAYOUT_VERSION)
            && self
                .node_linker
                .as_deref()
                .is_none_or(|linker| linker == "isolated")
            && self.shamefully_hoist != Some(true)
            && !self
                .public_hoist_pattern
                .iter()
                .flatten()
                .any(|pattern| pattern == "*")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The records pnpm 12.25.1 (JSON) and pnpm 9.15.9 (YAML) write for a
    /// default install, the paths shortened.
    const PNPM_12_RECORD: &str = r#"{
  "hoistedDependencies": {},
  "hoistPattern": [
    "*"
  ],
  "included": {
    "dependencies": true,
    "devDependencies": true,
    "optionalDependencies": true
  },
  "layoutVersion": 5,
  "nodeLinker": "isolated",
  "packageManager": "pnpm@12.25.1",
  "pendingBuilds": [],
  "prunedAt": "Tue, 01 Dec 2026 14:46:07 GMT",
  "publicHoistPattern": [],
  "skipped": [],
  "storeDir": "/home/dev/.local/share/pnpm/store/v11",
  "virtualStoreDir": ".pnpm",
  "virtualStoreDirMaxLength": 120,
  "allowBuilds": {}
}"#;
    const PNPM_9_RECORD: &str = "hoistPattern:\n  - '*'\nhoistedDependencies: {}\nincluded:\n  \
        dependencies: true\n  devDependencies: true\n  optionalDependencies: true\n\
        injectedDeps: {}\nlayoutVersion: 5\nnodeLinker: isolated\npackageManager: pnpm@9.15.9\n\
        pendingBuilds: []\nprunedAt: Tue, 01 Dec 2026 14:59:43 GMT\npublicHoistPattern:\n  \
        - '*eslint*'\n  - '*prettier*'\nregistries:\n  default: https://registry.npmjs.org/\n\
        skipped: []\nstoreDir: /home/dev/.local/share/pnpm/store/v3\nvirtualStoreDir: .pnpm\n\
        virtualStoreDirMaxLength: 120\n";

    #[test]
    fn layout_reads_the_isolated_linker_of_json_and_yaml_records() {
        for record in [PNPM_12_RECORD, PNPM_9_RECORD] {
            let layout = Layout::parse(record).unwrap();
            assert!(layout.is_isolated(), "{record}");
            assert_eq!(layout.virtual_store_dir.as_deref(), Some(".pnpm"));
        }
        // pnpm 6 records no linker: it has the isolated one alone.
        let pnpm_6 = PNPM_9_RECORD.replace("nodeLinker: isolated\n", "");
        assert!(Layout::parse(&pnpm_6).unwrap().is_isolated());
    }

    #[test]
    fn layout_is_not_isolated_for_another_linker_layout_or_public_hoist() {
        for (from, to) in [
            ("nodeLinker: isolated", "nodeLinker: hoisted"),
            ("nodeLinker: isolated", "nodeLinker: pnp"),
            ("layoutVersion: 5", "layoutVersion: 4"),
            ("layoutVersion: 5\n", ""),
            ("  - '*eslint*'\n", "  - '*'\n"),
            (
                "layoutVersion: 5",
                "layoutVersion: 5\nshamefullyHoist: true",
            ),
        ] {
            let record = PNPM_9_RECORD.replace(from, to);
            assert_ne!(record, PNPM_9_RECORD, "{from}");
            assert!(!Layout::parse(&record).unwrap().is_isolated(), "{record}");
        }
        for (from, to) in [
            (r#""nodeLinker": "isolated""#, r#""nodeLinker": "hoisted""#),
            (
                r#""publicHoistPattern": []"#,
                r#""publicHoistPattern": ["*"]"#,
            ),
        ] {
            let record = PNPM_12_RECORD.replace(from, to);
            assert_ne!(record, PNPM_12_RECORD, "{from}");
            assert!(!Layout::parse(&record).unwrap().is_isolated(), "{record}");
        }
    }

    #[test]
    fn layout_of_an_unreadable_record_is_never_isolated() {
        for record in [
            "",
            "{ not json",
            "- a\n- list\n",
            r#"{"layoutVersion": [5], "nodeLinker": "isolated"}"#,
            "layoutVersion: five\nnodeLinker: isolated\n",
            "publicHoistPattern: '*'\nlayoutVersion: 5\n",
        ] {
            assert!(
                !Layout::parse(record).is_some_and(|layout| layout.is_isolated()),
                "{record:?}"
            );
        }
    }

    #[test]
    fn reads_json_and_yaml_records_alike() {
        for text in [
            "{\"packageManager\":\"pnpm@9.1.0\"}",
            "\u{feff}{\"packageManager\":\"pnpm@9.1.0\"}",
            "packageManager: pnpm@9.1.0\n",
            "\u{feff}layoutVersion: 5\npackageManager: 'pnpm@9.1.0'\n",
            "packageManager: pnpm@8.0.0\npackageManager: \"pnpm@9.1.0\" # last\n",
        ] {
            assert_eq!(
                field(text, "packageManager").as_deref(),
                Some("pnpm@9.1.0"),
                "{text:?}"
            );
        }
        assert_eq!(field("{}", "packageManager"), None);
        assert_eq!(field("{\"packageManager\":1}", "packageManager"), None);
        assert_eq!(
            field("packageManager: ''\n", "packageManager").as_deref(),
            Some("")
        );
        assert_eq!(field("layoutVersion: 5\n", "packageManager"), None);
    }
}

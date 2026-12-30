
// Scratch (not for main): appended to crates/socket-patch-core/src/formats/sbt/evidence.rs.
// SCRATCH_SBT20_RECORD / SCRATCH_SBT21_RECORD: the `update/update_cache/output` file real
// sbt 2.0.9 and real sbt 2.1.4 write for one tiny project after `sbt update`.
#[cfg(test)]
mod scratch_sbt21 {
    use super::*;

    fn record(var: &str) -> Vec<u8> {
        std::fs::read(std::env::var(var).unwrap_or_else(|_| panic!("set {var}"))).unwrap()
    }

    /// The record sbt 2.1 writes for a project, beside the record an older sbt
    /// left for the same project under its own `scala-*` directory.
    #[test]
    fn scratch_an_unreadable_newer_record_is_not_passed_over_for_an_older_one() {
        let old = record("SCRATCH_SBT20_RECORD");
        let new = record("SCRATCH_SBT21_RECORD");
        assert!(old.starts_with(b"{"), "sbt 2.0 writes plain JSON");
        assert!(new.starts_with(&[0x1f, 0x8b]), "sbt 2.1 writes gzip");
        let files = vec![
            ("target/out/jvm/scala-3.8.4/app/update/update_cache_3/output".to_string(), old),
            ("target/out/jvm/scala-3.9.0/app/update/update_cache_3/output".to_string(), new),
        ];
        for (rel, _) in &files {
            assert!(classify_path(rel, "proj").is_some(), "{rel} is an evidence path");
        }
        let res = resolution(&files, None, "proj");
        let read: Vec<String> = res
            .iter()
            .flat_map(|r| r.modules.iter())
            .flat_map(|((g, a), versions)| versions.iter().map(move |(v, from)| format!("{g}:{a}:{v} from {from:?}")))
            .filter(|m| m.contains("commons-lang3"))
            .collect();
        println!("SCRATCH resolution: {}; commons-lang3 as read: {read:?}", if res.is_some() { "Some" } else { "None" });
        assert!(
            res.is_none(),
            "sbt 2.1's record was skipped and the older sbt's record taken as the build's resolution: {read:?}"
        );
    }

    #[test]
    fn scratch_a_gzip_record_is_not_the_0_13_binary_cache() {
        let new = record("SCRATCH_SBT21_RECORD");
        let path = classify_path("target/out/jvm/scala-3.9.0/app/update/update_cache_3/output", "proj").unwrap();
        let got = parse_into(&path, "r", &new, &mut JvmResolution::default());
        println!("SCRATCH parse_into on the sbt 2.1 record: {got:?}");
        assert!(
            !matches!(got, Err(EvidenceError::NotJson)),
            "sbt 2.1's record is classed as sbt 0.13's binary cache, which the caller skips"
        );
    }
}

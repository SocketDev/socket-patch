
// Scratch (not for main): appended to crates/socket-patch-core/src/vendor/ledger_snapshots.rs.
// Fuzzes the version-2 ledger encoding: line_diff's ops must rebuild the target,
// and encode -> JSON bytes -> decode must give back the version-1 ledger.
#[cfg(test)]
mod scratch_fuzz {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    fn apply(base: &str, ops: &[Op<'_>]) -> String {
        let mut out = String::new();
        for op in ops {
            match op {
                Op::Copy(s, l) => out.push_str(&base[*s..*s + *l]),
                Op::Insert(t) => out.push_str(t),
            }
        }
        out
    }

    fn line(rng: &mut Rng, alphabet: usize) -> String {
        let i = rng.below(alphabet);
        match i % 8 {
            0 => String::new(),
            1 => format!("  <dependency>{i}</dependency>"),
            2 => "é✓".repeat(1 + i % 5),
            3 => format!("x{i}\r"),
            4 => "}".to_string(),
            5 => "long ".repeat(20 + i),
            6 => format!("\u{feff}bom{i}"),
            _ => format!("l{i}"),
        }
    }

    fn join(lines: &[String], final_newline: bool) -> String {
        let mut s = lines.join("\n");
        if final_newline && !lines.is_empty() {
            s.push('\n');
        }
        s
    }

    fn mutate(rng: &mut Rng, base: &[String], edits: usize, alphabet: usize) -> Vec<String> {
        let mut t = base.to_vec();
        for _ in 0..edits {
            match rng.below(6) {
                0 => {
                    let at = rng.below(t.len() + 1);
                    t.insert(at, line(rng, alphabet));
                }
                1 if !t.is_empty() => {
                    let at = rng.below(t.len());
                    t.remove(at);
                }
                2 if !t.is_empty() => {
                    let at = rng.below(t.len());
                    t[at] = line(rng, alphabet);
                }
                3 if t.len() > 3 => {
                    // duplicate a block
                    let a = rng.below(t.len() - 2);
                    let len = 1 + rng.below((t.len() - a).min(6));
                    let block: Vec<String> = t[a..a + len].to_vec();
                    let at = rng.below(t.len() + 1);
                    for (i, l) in block.into_iter().enumerate() {
                        t.insert(at + i, l);
                    }
                }
                4 if t.len() > 3 => {
                    // move a block
                    let a = rng.below(t.len() - 2);
                    let len = 1 + rng.below((t.len() - a).min(6));
                    let block: Vec<String> = t.drain(a..a + len).collect();
                    let at = rng.below(t.len() + 1);
                    for (i, l) in block.into_iter().enumerate() {
                        t.insert(at + i, l);
                    }
                }
                _ if t.len() > 1 => {
                    let a = rng.below(t.len());
                    let b = rng.below(t.len());
                    t.swap(a, b);
                }
                _ => {}
            }
        }
        t
    }

    fn ledger_of(kind: &str, original: &str, new: &str) -> Value {
        serde_json::json!({ "version": 1, "entries": { "pkg:x/a@1": { "wiring": [
            { "file": "pom.xml", "kind": kind, "action": "modified", "original": original, "new": new }
        ] } } })
    }

    fn check(base: &str, target: &str, tag: &str, stats: &mut (usize, usize, usize)) {
        if let Some(ops) = line_diff(base, target) {
            stats.0 += 1;
            let rebuilt = apply(base, &ops);
            assert_eq!(rebuilt, target, "{tag}: line_diff ops do not rebuild the target\nbase={base:?}\ntarget={target:?}");
        } else {
            stats.1 += 1;
        }
        for kind in ["maven_pom_repository", "python_lock_document"] {
            let plain = ledger_of(kind, base, target);
            let mut enc = plain.clone();
            encode(&mut enc);
            if enc["version"] == 2 {
                stats.2 += 1;
            }
            let bytes = serde_json::to_vec_pretty(&enc).unwrap();
            let mut dec: Value = serde_json::from_slice(&bytes).unwrap();
            if may_have_snapshots(&bytes) {
                decode(&mut dec).unwrap_or_else(|e| panic!("{tag}: decode refused what encode wrote: {e}\nbase={base:?}\ntarget={target:?}"));
            } else {
                assert_eq!(enc["version"], 1, "{tag}: a version-2 ledger the cheap scan misses");
            }
            assert_eq!(dec, plain, "{tag}: encode/decode changed the ledger");
        }
    }

    #[test]
    fn scratch_exhaustive_tiny_pairs() {
        // Every pair of line sequences over {a, b} of up to 6 lines, with and
        // without a final newline: 254 x 254 pairs, straight through line_diff.
        let mut texts: Vec<String> = Vec::new();
        for len in 0..=6usize {
            for bits in 0..(1u32 << len) {
                let lines: Vec<String> = (0..len)
                    .map(|i| if bits >> i & 1 == 1 { "b".to_string() } else { "a".to_string() })
                    .collect();
                texts.push(join(&lines, true));
                if len > 0 {
                    texts.push(join(&lines, false));
                }
            }
        }
        let mut pairs = 0usize;
        for base in &texts {
            for target in &texts {
                let ops = line_diff(base, target).expect("tiny pairs are within the diff bound");
                assert_eq!(apply(base, &ops), *target, "base={base:?} target={target:?}");
                pairs += 1;
            }
        }
        println!("SCRATCH tiny texts={} pairs={pairs}", texts.len());
    }

    #[test]
    fn scratch_fuzz_related_and_unrelated_texts() {
        let mut rng = Rng(0x9e3779b97f4a7c15);
        let mut stats = (0usize, 0usize, 0usize);
        let cases: usize = std::env::var("SCRATCH_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(60_000);
        for case in 0..cases {
            let alphabet = [2, 3, 5, 9, 40, 400][rng.below(6)];
            let n = [0, 1, 2, 5, 30, 120, 400][rng.below(7)];
            let base_lines: Vec<String> = (0..n).map(|_| line(&mut rng, alphabet)).collect();
            let edits = [0, 1, 2, 3, 8, 30, 120][rng.below(7)];
            let target_lines = if rng.below(12) == 0 {
                let m = [0, 1, 3, 40, 300][rng.below(5)];
                (0..m).map(|_| line(&mut rng, alphabet)).collect()
            } else {
                mutate(&mut rng, &base_lines, edits, alphabet)
            };
            let base = join(&base_lines, rng.below(4) != 0);
            let target = join(&target_lines, rng.below(4) != 0);
            check(&base, &target, &format!("case {case}"), &mut stats);
        }
        println!(
            "SCRATCH cases={cases} diffed={} over-bound={} stored-as-edit={}",
            stats.0, stats.1, stats.2
        );
    }

    #[test]
    fn scratch_the_diff_bound_edge() {
        // Distances just under, at and just over MAX_DIFF_LINES.
        let mut stats = (0usize, 0usize, 0usize);
        for extra in [1020usize, 1023, 1024, 1025, 1030, 2048] {
            let base: String = (0..50).map(|i| format!("keep {i}\n")).collect();
            let mut target = base.clone();
            for i in 0..extra {
                target.push_str(&format!("added {i}\n"));
            }
            check(&base, &target, &format!("append {extra}"), &mut stats);
            // all deleted and all replaced
            let big: String = (0..extra).map(|i| format!("old {i}\n")).collect();
            let small = "x\n".repeat(600);
            check(&big, &small, &format!("replace {extra}"), &mut stats);
            let half: String = (0..extra / 2).map(|i| format!("old {i}\n")).collect();
            let other: String = (0..extra - extra / 2).map(|i| format!("new {i} {}\n", "pad".repeat(4))).collect();
            check(&half, &other, &format!("disjoint {extra}"), &mut stats);
        }
        println!("SCRATCH bound diffed={} over-bound={} stored-as-edit={}", stats.0, stats.1, stats.2);
    }
}

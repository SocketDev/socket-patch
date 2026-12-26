
// ── scratch: batch against ordered edits, and the rewrite before #2804 ──
#[cfg(test)]
mod scratch_lock_edits {
    use super::*;

    fn old_rewrite_entry(
        text: &str,
        group: &str,
        artifact: &str,
        from_v: &str,
        to_v: &str,
    ) -> Option<String> {
        let from = format!("{group}:{artifact}:{from_v}");
        let to = format!("{group}:{artifact}:{to_v}");
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let coord_of = |line: &str| entry_parts(split_eol(line).0).0.trim().to_string();
        if !lines.iter().any(|l| coord_of(l) == from) {
            return None;
        }
        let existing = lines.iter().position(|l| coord_of(l) == to);
        let mut out = String::with_capacity(text.len() + to_v.len());
        match existing {
            None => {
                for line in &lines {
                    let (body, eol) = split_eol(line);
                    let (coords, tail) = entry_parts(body);
                    if coords.trim() == from {
                        let lead = &coords[..coords.len() - coords.trim_start().len()];
                        out.push_str(lead);
                        out.push_str(&to);
                        out.push_str(tail);
                        out.push_str(eol);
                    } else {
                        out.push_str(line);
                    }
                }
            }
            Some(keep) => {
                // Merge the configurations of every `from` line into `to`.
                let mut confs: Vec<String> = Vec::new();
                let mut any_tail = false;
                for line in &lines {
                    let (body, _) = split_eol(line);
                    let (coords, tail) = entry_parts(body);
                    let c = coords.trim();
                    if c == from || c == to {
                        if let Some(rest) = tail.strip_prefix('=') {
                            any_tail = true;
                            for conf in split_confs(rest) {
                                if !confs.contains(&conf) {
                                    confs.push(conf);
                                }
                            }
                        }
                    }
                }
                confs.sort();
                for (i, line) in lines.iter().enumerate() {
                    let (body, eol) = split_eol(line);
                    let c = entry_parts(body).0.trim().to_string();
                    if c == from {
                        continue;
                    }
                    if i == keep {
                        out.push_str(&to);
                        if any_tail {
                            out.push('=');
                            out.push_str(&confs.join(","));
                        }
                        out.push_str(eol);
                    } else {
                        out.push_str(line);
                    }
                }
                // Dropping the last line must not drop the file's final newline.
                let last_eol = lines.last().map_or("", |l| split_eol(l).1);
                if !last_eol.is_empty() && !out.is_empty() && !out.ends_with('\n') {
                    out.push_str(last_eol);
                }
            }
        }
        Some(out)
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn pick(&mut self, items: &[&'static str]) -> &'static str {
            items[(self.next() % items.len() as u64) as usize]
        }
    }

    fn text(rng: &mut Rng) -> String {
        let arts = ["a", "b"];
        let vers = ["1", "2", "3"];
        let tails = ["", "=x", "=y,x", "=x", " = z", "="];
        let leads = ["", "", "", "  "];
        let eols = ["\n", "\n", "\r\n"];
        let mut out = String::new();
        if rng.next() % 6 == 0 {
            out.push('\u{feff}');
        }
        let n = rng.next() % 7;
        for i in 0..n {
            if i > 0 && rng.next() % 25 == 0 {
                out.push('\u{feff}');
            }
            match rng.next() % 10 {
                0 => out.push_str("# c"),
                1 => {}
                2 => out.push_str("empty="),
                _ => {
                    out.push_str(rng.pick(&leads));
                    out.push_str(&format!("g:{}:{}", rng.pick(&arts), rng.pick(&vers)));
                    out.push_str(rng.pick(&tails));
                }
            }
            if i + 1 < n || rng.next() % 3 != 0 {
                out.push_str(rng.pick(&eols));
            }
        }
        out
    }

    #[test]
    fn scratch_batch_matches_ordered_edits() {
        let arts = ["a", "b"];
        let vers = ["1", "2", "3"];
        let mut rng = Rng(0x9e3779b97f4a7c15);
        let cases: u64 = std::env::var("FUZZ_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2_000_000);
        let (mut differ, mut old_differ, mut old_other, mut changed) = (0u64, 0u64, 0u64, 0u64);
        for _ in 0..cases {
            let text = text(&mut rng);
            let n = 1 + rng.next() % 5;
            let mut batch = LockEdits::default();
            let mut expected: Option<String> = None;
            let mut old: Option<String> = None;
            for _ in 0..n {
                let (art, from, to) = (rng.pick(&arts), rng.pick(&vers), rng.pick(&vers));
                batch.add("g", art, from, to);
                let current = expected.as_deref().unwrap_or(&text);
                if let Some(next) = rewrite_entry(current, "g", art, from, to) {
                    expected = Some(next);
                }
                let current = old.as_deref().unwrap_or(&text);
                if let Some(next) = old_rewrite_entry(current, "g", art, from, to) {
                    old = Some(next);
                }
            }
            let got = batch.apply(&text);
            if got.is_some() {
                changed += 1;
            }
            if got != expected {
                differ += 1;
                if differ <= 12 {
                    println!("ROW batch {text:?} edits {:?}: batch {got:?} ordered {expected:?}", batch.changes);
                }
            }
            // The rewrite before the merge, where the merge says it changed nothing:
            // no byte order mark, no edit to the same version.
            let plain = !text.contains('\u{feff}') && batch.changes.iter().all(|(f, t)| f != t);
            if plain && old != expected {
                old_differ += 1;
                // The one change the merge names: a merge that drops an unterminated last
                // line no longer leaves the line before it terminated.
                let only_final_eol = match (&old, &expected) {
                    (Some(o), Some(e)) => {
                        o.strip_suffix("\r\n").or_else(|| o.strip_suffix('\n')) == Some(e.as_str())
                    }
                    _ => false,
                };
                if !only_final_eol {
                    old_other += 1;
                    if old_other <= 12 {
                        println!("ROW old-other {text:?} edits {:?}: before {old:?} now {expected:?}", batch.changes);
                    }
                } else if old_differ <= 3 {
                    println!("ROW old {text:?} edits {:?}: before {old:?} now {expected:?}", batch.changes);
                }
            }
        }
        println!("ROW total {cases} cases, {changed} with a change, batch differs in {differ}, the old rewrite differs in {old_differ}, of them {old_other} by more than the final line ending");
        assert_eq!(differ, 0);
    }
}

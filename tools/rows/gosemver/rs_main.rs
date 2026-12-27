include!("cmp.rs");
use std::io::{BufRead, Write};
fn main() {
    let stdin = std::io::stdin();
    let vs: Vec<String> = stdin.lock().lines().map(|l| l.unwrap()).collect();
    let out = std::io::stdout();
    let mut out = std::io::BufWriter::new(out.lock());
    for a in &vs {
        for b in &vs {
            let c = match go_semver_cmp(a, b) {
                std::cmp::Ordering::Less => -1,
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            };
            writeln!(out, "{a}\t{b}\t{c}").unwrap();
        }
    }
}

#![allow(dead_code)]
#[path = "<repo>/crates/socket-patch-core/src/api/date.rs"]
mod date;
mod vex {
    #[path = "<repo>/crates/socket-patch-core/src/vex/time.rs"]
    pub mod time;
}
use std::io::{BufRead, Write};
fn main() {
    let stdin = std::io::stdin();
    let out = std::io::stdout();
    let mut out = std::io::BufWriter::new(out.lock());
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let (kind, rest) = line.split_once('\t').unwrap();
        match kind {
            "P" => match date::parse_timestamp_secs(rest) {
                Some(s) => writeln!(out, "{s}").unwrap(),
                None => writeln!(out, "None").unwrap(),
            },
            "F" => {
                let secs: u64 = rest.parse().unwrap();
                let (y, m, d, h, mi, s) = vex::time::unix_to_ymdhms(secs);
                writeln!(out, "{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z").unwrap();
            }
            _ => unreachable!(),
        }
    }
}

// Append to crates/socket-patch-core/src/formats/gem/platform.rs (not for
// commit), then:
//   GEM_PLATFORM_ROWS=<pairs> GEM_PLATFORM_OUT=<out> cargo test -p socket-patch-core --lib -- platform_rows
// <pairs> holds one `build locked` pair per line (every pair of names.txt).
// Compare <out> with `ruby plat.rb <pairs>`; `unread` is a name the port
// declines to read.
#[cfg(test)]
mod platform_rows {
    use super::GemPlatform;

    #[test]
    fn print_platform_rows() {
        let Ok(path) = std::env::var("GEM_PLATFORM_ROWS") else {
            return;
        };
        let mut out = String::new();
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let mut it = line.split_whitespace();
            let (Some(build), Some(locked)) = (it.next(), it.next()) else {
                continue;
            };
            let answer = match (GemPlatform::parse(build), GemPlatform::parse(locked)) {
                (Some(b), Some(l)) => b.serves(&l).to_string(),
                _ => "unread".to_string(),
            };
            out.push_str(&format!("{build} {locked} {answer}\n"));
        }
        std::fs::write(std::env::var("GEM_PLATFORM_OUT").unwrap(), out).unwrap();
    }
}

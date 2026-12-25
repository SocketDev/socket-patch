//! base64 0.22.1 against 0.23.1 in one program: the four engines production
//! names, decode and encode, over generated edge inputs.
use new::Engine as _;
use old::Engine as _;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn main() {
    let mut rng = Rng(0x9e3779b97f4a7c15);
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    // Valid encodings of every length 0..=200, then mutations of each.
    for len in 0..=200usize {
        for _ in 0..40 {
            let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            for text in [
                old::engine::general_purpose::STANDARD.encode(&bytes),
                old::engine::general_purpose::STANDARD_NO_PAD.encode(&bytes),
                old::engine::general_purpose::URL_SAFE.encode(&bytes),
                old::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes),
            ] {
                let t = text.into_bytes();
                inputs.push(t.clone());
                if t.is_empty() {
                    continue;
                }
                // one mutated byte
                let mut m = t.clone();
                let at = (rng.next() as usize) % m.len();
                m[at] = b"=-_+/ \n\r\tA\x00\xff.,:Zz09*"[(rng.next() as usize) % 20];
                inputs.push(m);
                // a changed last symbol (trailing bits)
                let mut m = t.clone();
                if let Some(i) = m.iter().rposition(|b| *b != b'=') {
                    m[i] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_"[(rng.next() as usize) % 64];
                }
                inputs.push(m);
                // padding added, dropped, doubled
                let mut m = t.clone();
                m.push(b'=');
                inputs.push(m);
                let mut m = t.clone();
                m.pop();
                inputs.push(m);
                let mut m = t.clone();
                m.extend_from_slice(b"==");
                inputs.push(m);
                // whitespace and a line break
                let mut m = t.clone();
                m.insert(at, b'\n');
                inputs.push(m);
                let mut m = t.clone();
                m.push(b'\n');
                inputs.push(m);
            }
        }
    }
    let (mut rows, mut differ) = (0u64, 0u64);
    macro_rules! each {
        ($name:ident) => {{
            for input in &inputs {
                rows += 1;
                let a = old::engine::general_purpose::$name.decode(input).map_err(|e| e.to_string());
                let b = new::engine::general_purpose::$name.decode(input).map_err(|e| e.to_string());
                if a.is_ok() != b.is_ok() || (a.is_ok() && a != b) {
                    differ += 1;
                    if differ <= 10 {
                        println!("DIFF decode {} {:?}: old {:?} new {:?}", stringify!($name), String::from_utf8_lossy(input), a, b);
                    }
                }
            }
            for len in 0..=300usize {
                let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                rows += 1;
                if old::engine::general_purpose::$name.encode(&bytes) != new::engine::general_purpose::$name.encode(&bytes) {
                    differ += 1;
                    println!("DIFF encode {} len {len}", stringify!($name));
                }
            }
        }};
    }
    each!(STANDARD);
    each!(STANDARD_NO_PAD);
    each!(URL_SAFE);
    each!(URL_SAFE_NO_PAD);
    println!("ROWS {rows} inputs {} differ {differ}", inputs.len());
}

//! Scratch: the driver of the appended `zzfuzz_auto` modules. Not for `main`.
use std::cell::RefCell;
use std::collections::HashSet;
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, Once, OnceLock};

thread_local! { static LAST: RefCell<Option<String>> = const { RefCell::new(None) }; }
static HOOK: Once = Once::new();
static SEEN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn corpus() -> &'static Vec<String> {
    static C: OnceLock<Vec<String>> = OnceLock::new();
    C.get_or_init(|| {
        let path = std::env::var("ZZCORPUS").expect("ZZCORPUS");
        let text = std::fs::read_to_string(path).expect("corpus");
        serde_json::from_str(&text).expect("corpus json")
    })
}

fn say(line: String) {
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(line.as_bytes());
    let _ = err.write_all(b"\n");
}

pub(crate) struct Run { file: &'static str }

impl Run {
    pub(crate) fn new(file: &'static str) -> Self {
        HOOK.call_once(|| {
            std::panic::set_hook(Box::new(|info| {
                let loc = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
                let msg = info.payload().downcast_ref::<&str>().map(|s| s.to_string())
                    .or_else(|| info.payload().downcast_ref::<String>().cloned()).unwrap_or_default();
                LAST.with(|l| *l.borrow_mut() = Some(format!("{loc}\t{}", msg.replace('\n', " "))));
            }));
        });
        Run { file }
    }
    fn report(&self, name: &str, line: u32, input: &str) {
        let what = LAST.with(|l| l.borrow_mut().take()).unwrap_or_default();
        let key = format!("{}:{}:{}", self.file, name, what.split('\t').next().unwrap_or(""));
        if SEEN.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner()).insert(key) {
            let shown: String = input.chars().take(160).collect();
            say(format!("ZZPANIC\t{}:{}\t{}\t{}\t{:?}", self.file, line, name, what, shown));
        }
    }
    fn only(&self, name: &str) -> bool {
        match std::env::var("ZZONLY") { Ok(v) => v.split(',').any(|w| w == name || self.file.ends_with(w)), Err(_) => true }
    }
    pub(crate) fn text(&mut self, name: &str, line: u32, f: &dyn Fn(&str)) {
        if !self.only(name) { return; }
        say(format!("ZZBEGIN\t{}:{}\t{}", self.file, line, name));
        for s in corpus() {
            if catch_unwind(AssertUnwindSafe(|| f(s))).is_err() { self.report(name, line, s); }
        }
    }
    pub(crate) fn pair(&mut self, name: &str, line: u32, f: &dyn Fn(&str, &str)) {
        if !self.only(name) { return; }
        say(format!("ZZBEGIN\t{}:{}\t{}", self.file, line, name));
        for s in corpus() {
            if s.len() > 400 { continue; }
            for (a, b) in [(s.as_str(), s.as_str()), (s.as_str(), "a"), ("a", s.as_str()), (s.as_str(), "é"), ("é", s.as_str()), (s.as_str(), "")] {
                if catch_unwind(AssertUnwindSafe(|| f(a, b))).is_err() { self.report(name, line, &format!("{a}\u{1}{b}")); }
            }
        }
    }
    pub(crate) fn bytes(&mut self, name: &str, line: u32, f: &dyn Fn(&[u8])) {
        if !self.only(name) { return; }
        say(format!("ZZBEGIN\t{}:{}\t{}", self.file, line, name));
        for s in corpus() {
            let b = s.as_bytes();
            if catch_unwind(AssertUnwindSafe(|| f(b))).is_err() { self.report(name, line, s); }
            if b.len() > 3 && b.len() < 400 {
                for cut in [1, b.len() / 2, b.len() - 1] {
                    if catch_unwind(AssertUnwindSafe(|| f(&b[..cut]))).is_err() { self.report(name, line, &format!("{s} cut at {cut}")); }
                }
            }
        }
    }
}

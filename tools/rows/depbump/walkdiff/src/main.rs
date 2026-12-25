//! walkdir 2.5.1 against 3.1.1 in one program: every option set over every
//! tree under <dir>/<shape>/root (or the path in <dir>/<shape>/ROOT).
//! usage: walkdiff <dir> [--all]
use std::path::Path;

#[derive(Debug, PartialEq, Eq, Clone, PartialOrd, Ord)]
enum Row {
    Entry { path: String, depth: usize, kind: &'static str, link: bool, meta: String },
    Error { path: Option<String>, depth: usize, kind: Option<String>, is_loop: bool },
}

#[derive(Debug, Clone, Copy)]
struct Opts {
    max_open: Option<usize>,
    follow_links: Option<bool>,
    follow_root_links: Option<bool>,
    sort: bool,
    max_depth: Option<usize>,
    contents_first: bool,
}

fn lossy(p: &Path) -> String {
    format!("{:?}", p.as_os_str())
}

macro_rules! walk {
    ($krate:ident, $root:expr, $o:expr) => {{
        let o: Opts = $o;
        let mut w = $krate::WalkDir::new($root);
        if let Some(n) = o.max_open { w = w.max_open(n); }
        if let Some(b) = o.follow_links { w = w.follow_links(b); }
        if let Some(b) = o.follow_root_links { w = w.follow_root_links(b); }
        if o.sort { w = w.sort_by_file_name(); }
        if let Some(d) = o.max_depth { w = w.max_depth(d); }
        if o.contents_first { w = w.contents_first(true); }
        let mut rows = Vec::new();
        for e in w.into_iter().take(200_000) {
            match e {
                Ok(e) => {
                    let ft = e.file_type();
                    let kind = if ft.is_dir() { "dir" } else if ft.is_file() { "file" } else if ft.is_symlink() { "symlink" } else { "other" };
                    let meta = match e.metadata() {
                        Ok(m) => format!("{}{}{}:{}", if m.is_dir() {"d"} else {""}, if m.is_file() {"f"} else {""}, if m.file_type().is_symlink() {"l"} else {""}, if m.is_file() { m.len() } else { 0 }),
                        Err(err) => format!("ERR {:?}", err.io_error().map(|e| e.kind())),
                    };
                    rows.push(Row::Entry { path: lossy(e.path()), depth: e.depth(), kind, link: e.path_is_symlink(), meta });
                }
                Err(err) => rows.push(Row::Error {
                    path: err.path().map(lossy),
                    depth: err.depth(),
                    kind: err.io_error().map(|e| format!("{:?}", e.kind())),
                    is_loop: err.loop_ancestor().is_some(),
                }),
            }
        }
        rows
    }};
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = Path::new(&args[1]);
    let all = args.iter().any(|a| a == "--all");
    let mut shapes: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    shapes.sort();
    let mut grid = Vec::new();
    for max_open in [None, Some(10), Some(1), Some(2)] {
        for follow_links in [None, Some(false), Some(true)] {
            for follow_root_links in [None, Some(false)] {
                for sort in [false, true] {
                    for max_depth in [None, Some(2)] {
                        for contents_first in [false, true] {
                            grid.push(Opts { max_open, follow_links, follow_root_links, sort, max_depth, contents_first });
                        }
                    }
                }
            }
        }
    }
    if args.iter().any(|a| a == "--prod") {
        let d = Opts { max_open: Some(10), follow_links: None, follow_root_links: None, sort: false, max_depth: None, contents_first: false };
        grid = vec![
            d,
            Opts { follow_links: Some(false), ..d },
            Opts { sort: true, ..d },
            Opts { follow_links: Some(false), sort: true, ..d },
            Opts { follow_links: Some(false), sort: true, max_depth: Some(4), ..d },
            Opts { follow_root_links: Some(false), ..d },
            Opts { max_open: None, follow_links: Some(false), ..d },
        ];
    }
    let strip = format!("{}/", dir.display());
    let (mut runs, mut same, mut order_only, mut differ) = (0, 0, 0, 0);
    for shape in &shapes {
        let root = match std::fs::read_to_string(shape.join("ROOT")) {
            Ok(text) => {
                let t = text.trim_end_matches('\n');
                if Path::new(t).is_absolute() { Path::new(t).to_path_buf() } else { shape.join(t) }
            }
            Err(_) => shape.join("root"),
        };
        if let Ok(cwd) = std::fs::read_to_string(shape.join("CWD")) {
            std::env::set_current_dir(shape.join(cwd.trim())).unwrap();
        } else {
            std::env::set_current_dir(dir).unwrap();
        }
        let root = match std::fs::read_to_string(shape.join("RELROOT")) {
            Ok(text) => Path::new(text.trim_end_matches('\n')).to_path_buf(),
            Err(_) => root,
        };
        let mut printed = 0;
        for o in &grid {
            runs += 1;
            let old = walk!(walkdir2, &root, *o);
            let new = walk!(walkdir3, &root, *o);
            if old == new {
                same += 1;
                if all && printed == 0 {
                    println!("SAME\t{}\t{} rows", shape.file_name().unwrap().to_string_lossy(), old.len());
                    printed = 1;
                }
                continue;
            }
            let (mut a, mut b) = (old.clone(), new.clone());
            a.sort();
            b.sort();
            let name = shape.file_name().unwrap().to_string_lossy().into_owned();
            if a == b {
                order_only += 1;
                if printed < 2 {
                    println!("ORDER\t{name}\t{o:?}");
                    printed += 1;
                }
                continue;
            }
            differ += 1;
            if std::env::var("WALKDIFF_LIST").is_ok() { println!("L\t{name}\t{}\t{}", o.follow_links == Some(true), o.contents_first); }
            if printed < 6 {
                printed += 1;
                println!("DIFF\t{name}\t{o:?}\told {} rows, new {} rows", old.len(), new.len());
                let only_old: Vec<_> = a.iter().filter(|r| !b.contains(r)).take(6).collect();
                let only_new: Vec<_> = b.iter().filter(|r| !a.contains(r)).take(6).collect();
                for r in only_old { println!("\t  old only: {}", format!("{r:?}").replace(&strip, "")); }
                for r in only_new { println!("\t  new only: {}", format!("{r:?}").replace(&strip, "")); }
            }
        }
    }
    println!("RUNS {runs} same {same} order-only {order_only} differ {differ}");
}

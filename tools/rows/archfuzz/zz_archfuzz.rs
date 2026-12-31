//! archfuzz: cut and garbled archives through every reader that takes archive bytes.
//!
//! A scratch test, not for the repository. Copy it to
//! `crates/socket-patch-core/src/zz_archfuzz.rs`, add `#[cfg(test)] mod zz_archfuzz;` to the
//! end of `lib.rs`, build the core unit tests and run `zz_archfuzz --nocapture
//! --test-threads=1` (see the README beside this file).
//!
//! Seeds: archives the test builds (an npm tarball with a pax long name, an sdist, a wheel, a
//! nupkg, a multi-release jar, a Go module zip, a gem), the signed jars under
//! `tests/data/resigned-provider/`, and the smallest `.crate` files of `ZZ_CRATES` (a cargo
//! registry cache directory), when set.
//!
//! Mutants of a seed of n bytes: a cut at every sampled offset; at every sampled offset a bit
//! flipped, the top bit flipped, a zero and 0xff; at every sampled offset 2-, 4- and 8-byte
//! edge values (0, 1, the maxima, the sign bits, n and its neighbours); the seed doubled,
//! followed by noise, preceded by noise, and empty. "Sampled" is every offset of a seed up to
//! 6 KiB, and for a longer one its first 700 bytes, its last 1,500 and 500 spread between.
//!
//! Each mutant goes through each entry point under `catch_unwind`. A panic hook keeps each
//! site with its first mutant; a call over SLOW_MS is kept too. The last lines are one
//! `ZZ SITE` per site, one `ZZ SLOW` per slow call and `ZZ DONE`.
//! `ZZ_ONLY=<substring of a seed name>`; `ZZ_TRACE=1` prints every mutant before its calls
//! (to name the one a run died on). `ZZ_CONTROL=1` first prints which entry points accept each
//! seed as written, then runs the mutants through one planted reader that panics on fewer
//! than 300 bytes. `accepted` in the last line counts the calls a reader took a mutant.

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;
use std::time::Instant;

use crate::manifest::schema::PatchFileInfo;

const SLOW_MS: u128 = 1500;

static SITES: Mutex<BTreeMap<String, (usize, String)>> = Mutex::new(BTreeMap::new());
static CURRENT: Mutex<String> = Mutex::new(String::new());

fn zip_of(members: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes, deflate) in members {
        let method = if *deflate {
            zip::CompressionMethod::Deflated
        } else {
            zip::CompressionMethod::Stored
        };
        let opts = zip::write::SimpleFileOptions::default().compression_method(method);
        if name.ends_with('/') {
            out.add_directory(*name, opts).unwrap();
        } else {
            out.start_file(*name, opts).unwrap();
            out.write_all(bytes).unwrap();
        }
    }
    out.finish().unwrap().into_inner()
}

fn tar_of(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (name, bytes) in members {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, name, *bytes).unwrap();
    }
    tar.into_inner().unwrap()
}

fn gz(bytes: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(bytes).unwrap();
    enc.finish().unwrap()
}

fn seeds() -> Vec<(String, Vec<u8>)> {
    let long = format!("package/{}/deep/file.js", "d".repeat(140));
    let js = b"module.exports = function pad(s, n) { return String(s).padStart(n); };\n".repeat(6);
    let mut out: Vec<(String, Vec<u8>)> = vec![
        (
            "npm.tgz".into(),
            gz(&tar_of(&[
                ("package/package.json", br#"{"name":"left-pad","version":"1.3.0"}"#),
                ("package/index.js", &js),
                (&long, b"long\n"),
                ("package/lib/a.js", b"a\n"),
            ])),
        ),
        (
            "sdist.tar.gz".into(),
            gz(&tar_of(&[
                ("pkg-1.0/PKG-INFO", b"Metadata-Version: 2.1\nName: pkg\nVersion: 1.0\n"),
                ("pkg-1.0/pkg/__init__.py", b"x = 1\n"),
                ("pkg-1.0/setup.py", b"from setuptools import setup\nsetup()\n"),
            ])),
        ),
        (
            "pkg-1.0-py3-none-any.whl".into(),
            zip_of(&[
                ("pkg/__init__.py", b"x = 1\n", true),
                ("pkg/mod.py", &js, true),
                ("pkg-1.0.dist-info/METADATA", b"Metadata-Version: 2.1\nName: pkg\nVersion: 1.0\n", false),
                ("pkg-1.0.dist-info/WHEEL", b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n", false),
                ("pkg-1.0.dist-info/RECORD", b"pkg/__init__.py,,\npkg/mod.py,,\n", true),
            ]),
        ),
        (
            "pkg.1.0.0.nupkg".into(),
            zip_of(&[
                ("_rels/.rels", b"<Relationships/>", true),
                ("pkg.nuspec", b"<package><metadata><id>Pkg</id><version>1.0.0</version></metadata></package>", true),
                ("lib/net8.0/Pkg.dll", &js, true),
                ("[Content_Types].xml", b"<Types/>", true),
                (".signature.p7s", b"not a signature", false),
            ]),
        ),
        (
            "mr.jar".into(),
            zip_of(&[
                ("META-INF/", b"", false),
                ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMulti-Release: true\r\n\r\n", true),
                ("com/x/A.class", &js, true),
                ("META-INF/versions/9/com/x/A.class", b"nine", false),
                ("com/x/B.class", b"b", false),
            ]),
        ),
        (
            "mod@v1.0.0.zip".into(),
            zip_of(&[
                ("example.com/mod@v1.0.0/go.mod", b"module example.com/mod\n\ngo 1.21\n", true),
                ("example.com/mod@v1.0.0/a.go", b"package mod\n", true),
            ]),
        ),
        (
            "pkg-1.0.gem".into(),
            tar_of(&[
                ("metadata.gz", &gz(b"--- !ruby/object:Gem::Specification\nname: pkg\n")),
                ("data.tar.gz", &gz(&tar_of(&[("lib/pkg.rb", b"module Pkg; end\n"), ("pkg.gemspec", b"# spec\n")]))),
                ("checksums.yaml.gz", &gz(b"---\nSHA256:\n  metadata.gz: 00\n")),
            ]),
        ),
    ];
    let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/resigned-provider");
    for dir in [data.clone(), data.join("service")] {
        let mut names: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.path()).collect();
        names.sort();
        for path in names.into_iter().filter(|p| p.extension().is_some_and(|e| e == "jar")) {
            out.push((
                format!("signed/{}", path.file_name().unwrap().to_string_lossy()),
                std::fs::read(&path).unwrap(),
            ));
        }
    }
    if let Ok(dir) = std::env::var("ZZ_CRATES") {
        let mut crates: Vec<(u64, std::path::PathBuf)> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "crate"))
            .filter_map(|e| Some((e.metadata().ok()?.len(), e.path())))
            .collect();
        crates.sort();
        for (_, path) in crates.into_iter().take(4) {
            out.push((
                format!("crate/{}", path.file_name().unwrap().to_string_lossy()),
                std::fs::read(&path).unwrap(),
            ));
        }
    }
    if let Ok(only) = std::env::var("ZZ_ONLY") {
        out.retain(|(name, _)| name.contains(&only));
    }
    out
}

fn offsets(n: usize) -> Vec<usize> {
    if n <= 6 * 1024 {
        return (0..n).collect();
    }
    let mut at: Vec<usize> = (0..700).collect();
    at.extend((0..500).map(|i| 700 + i * (n - 2200) / 500));
    at.extend(n - 1500..n);
    at.sort();
    at.dedup();
    at
}

fn mutants(seed: &[u8], mut each: impl FnMut(String, Vec<u8>)) {
    let n = seed.len();
    each("empty".into(), Vec::new());
    each("doubled".into(), [seed, seed].concat());
    each("noise after".into(), [seed, &b"\x00\xffPK\x05\x06junk".repeat(64)[..]].concat());
    each("noise before".into(), [&b"junk\x1f\x8bPK\x03\x04".repeat(64)[..], seed].concat());
    for at in offsets(n) {
        each(format!("cut at {at}"), seed[..at].to_vec());
        for (what, f) in [
            ("xor 1", (|b: u8| b ^ 1) as fn(u8) -> u8),
            ("xor 0x80", |b| b ^ 0x80),
            ("zero", |_| 0),
            ("0xff", |_| 0xff),
        ] {
            if f(seed[at]) == seed[at] {
                continue;
            }
            let mut m = seed.to_vec();
            m[at] = f(seed[at]);
            each(format!("{what} at {at}"), m);
        }
        let n64 = n as u64;
        let edges: [(usize, u64); 15] = [
            (2, 0),
            (2, 0xffff),
            (2, 0x8000),
            (4, 0),
            (4, 1),
            (4, 0xffff_ffff),
            (4, 0x7fff_ffff),
            (4, 0x8000_0000),
            (4, n64),
            (4, n64.wrapping_sub(1)),
            (4, n64 + 1),
            (8, u64::MAX),
            (8, 1 << 63),
            (8, n64),
            (8, 0),
        ];
        for (width, value) in edges {
            if at + width > n {
                continue;
            }
            let mut m = seed.to_vec();
            m[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
            if m == seed {
                continue;
            }
            each(format!("le{} {value:#x} at {at}", width * 8), m);
        }
    }
}

type Entry = (&'static str, Box<dyn Fn(&[u8]) -> bool>);

fn entries() -> Vec<Entry> {
    use crate::patch::{jar_members, multi_release, package};
    use crate::vendor::{pypi_distribution, registry_fetch, verify};
    let info = |b: &str, a: &str| PatchFileInfo {
        before_hash: b.repeat(64),
        after_hash: a.repeat(64),
        mode: None,
    };
    let files: HashMap<String, PatchFileInfo> = [
        ("com/x/A.class".to_string(), info("a", "b")),
        ("META-INF/versions/9/com/x/A.class".to_string(), info("c", "d")),
    ]
    .into();
    let into_dir = |f: fn(&[u8], &std::path::Path) -> Result<(), String>| {
        move |b: &[u8]| {
            let dir = tempfile::tempdir().unwrap();
            f(b, dir.path()).is_ok()
        }
    };
    vec![
        ("tar.map", Box::new(|b| package::read_archive_bytes_to_map(b).is_ok())),
        ("tar.strict", Box::new(|b| package::read_archive_bytes_to_map_strict(b).is_ok())),
        ("tar.sdist", Box::new(|b| package::read_sdist_tar_bytes_to_map_strict(b).is_ok())),
        ("tar.member", Box::new(|b| package::read_archive_member(b, "package.json").is_ok())),
        ("tar.member_any_root", Box::new(|b| package::read_archive_member_any_root(b, "package.json").is_ok())),
        ("tar.limit", Box::new(|b| package::limit_exceeded(b).is_none())),
        ("jar.digests", Box::new(|b| jar_members::Digests::of_bytes(b).is_ok())),
        (
            "jar.pass",
            Box::new(|b| {
                let Ok(mut jar) = jar_members::Jar::of_bytes(b) else {
                    return false;
                };
                let _ = jar.member_names().count();
                let _ = jar.has_signature_file();
                let digests = jar.content_digests().is_ok();
                let manifest = jar.member_bytes("META-INF/MANIFEST.MF").is_ok();
                drop(jar.member_git_sha256("com/x/A.class"));
                digests && manifest
            }),
        ),
        ("jar.multi_release", Box::new(move |b| multi_release::check_bytes(b, &files).is_none())),
        ("nupkg.content_hash", Box::new(|b| crate::formats::nuget::package::package_content_hash(b).is_ok())),
        ("zip.map", Box::new(|b| verify::read_zip_bytes_to_map(b).is_ok())),
        ("zip.limit", Box::new(|b| !verify::archive_limit_exceeded(b, "x.whl").is_empty())),
        ("pypi.members.whl", Box::new(|b| pypi_distribution::read_members(b, "pkg-1.0-py3-none-any.whl").is_ok())),
        ("pypi.members.sdist", Box::new(|b| pypi_distribution::read_members(b, "pkg-1.0.tar.gz").is_ok())),
        ("fetch.go_h1", Box::new(|b| registry_fetch::go_h1_of_zip(b).is_ok())),
        ("fetch.extract_zip", Box::new(|b| {
            let dir = tempfile::tempdir().unwrap();
            registry_fetch::extract_zip(b, dir.path(), true).is_ok()
        })),
        ("fetch.extract_tgz", Box::new(into_dir(registry_fetch::extract_tgz))),
        ("fetch.extract_tgz_strict", Box::new(into_dir(registry_fetch::extract_tgz_strict))),
        ("fetch.extract_gem", Box::new(into_dir(registry_fetch::extract_gem_data))),
        ("fetch.extract_gem_strict", Box::new(into_dir(registry_fetch::extract_gem_data_strict))),
    ]
}

#[test]
fn zz_archfuzz() {
    std::panic::set_hook(Box::new(|info| {
        let site = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "?".into());
        let text = info
            .payload()
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| info.payload().downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default();
        let current = CURRENT.lock().unwrap().clone();
        let mut sites = SITES.lock().unwrap();
        let entry = sites
            .entry(site)
            .or_insert_with(|| (0, format!("{current} | {}", text.chars().take(160).collect::<String>())));
        entry.0 += 1;
    }));
    let trace = std::env::var_os("ZZ_TRACE").is_some();
    let mut entries = entries();
    if std::env::var_os("ZZ_CONTROL").is_some() {
        // The readers each seed passes as written, then a planted panic: a
        // run that reports none must be able to report one.
        for (name, seed) in seeds() {
            let ok: Vec<&str> = entries
                .iter()
                .filter(|(_, call)| catch_unwind(AssertUnwindSafe(|| call(&seed))).unwrap_or(false))
                .map(|(label, _)| *label)
                .collect();
            println!("ZZ CONTROL {name}: accepted by {}", ok.join(", "));
        }
        entries = vec![("planted", Box::new(|b: &[u8]| b[..300].len() == 300))];
    }
    let (mut calls, mut panics, mut slow) = (0u64, 0u64, Vec::new());
    let mut accepted = 0u64;
    let mut count = 0u64;
    for (name, seed) in seeds() {
        // The seed itself first: every reader must take what it was written for.
        let started = Instant::now();
        let (mut seed_mutants, mut seed_panics) = (0u64, 0u64);
        mutants(&seed, |what, bytes| {
            seed_mutants += 1;
            count += 1;
            // The extractors make a directory a call: every fourth mutant.
            let with_disk = count % 4 == 0;
            for (label, call) in &entries {
                if label.starts_with("fetch.extract") && !with_disk {
                    continue;
                }
                let tag = format!("{name}: {what} -> {label}");
                if trace {
                    println!("ZZ TRACE {tag}");
                }
                *CURRENT.lock().unwrap() = tag.clone();
                let at = Instant::now();
                let outcome = catch_unwind(AssertUnwindSafe(|| call(&bytes)));
                accepted += u64::from(matches!(outcome, Ok(true)));
                let failed = outcome.is_err();
                calls += 1;
                if failed {
                    panics += 1;
                    seed_panics += 1;
                }
                let took = at.elapsed().as_millis();
                if took > SLOW_MS {
                    slow.push(format!("{took} ms {tag}"));
                }
            }
        });
        println!(
            "ZZ SEED {name} ({} bytes): {seed_mutants} mutants, {seed_panics} panics, {} s",
            seed.len(),
            started.elapsed().as_secs()
        );
    }
    let _ = std::panic::take_hook();
    for (site, (hits, first)) in SITES.lock().unwrap().iter() {
        println!("ZZ SITE {site} x{hits}: {first}");
    }
    for line in &slow {
        println!("ZZ SLOW {line}");
    }
    println!("ZZ DONE calls={calls} accepted={accepted} panics={panics} slow={}", slow.len());
}

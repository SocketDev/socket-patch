// Scratch tests (never committed): append to crates/socket-patch-core/src/vendor/verify.rs, then
//   cargo test -p socket-patch-core --lib --no-run
//   CORPUS_DIR=<dir with whl/ nupkg/ gozip/ jar/> <test binary> scratch_corpus_of_real_archives --nocapture
//   SCRATCH_URLS=https://pypi.org/simple/six/,... <test binary> scratch_https_through_the_environment --nocapture
// The first prints one ROW per archive a production reader refuses (CORPUS_ALL=1: every archive).
// The second sends a GET to each URL through utils::http::client_builder, with whatever proxy and
// trust the environment sets.

#[cfg(test)]
mod scratch_corpus {
    use std::io::Cursor;

    #[test]
    fn scratch_corpus_of_real_archives() {
        let Ok(dir) = std::env::var("CORPUS_DIR") else {
            return;
        };
        let mut total = 0usize;
        let mut rows = Vec::new();
        for kind in ["whl", "nupkg", "gozip", "jar", "other"] {
            let Ok(entries) = std::fs::read_dir(format!("{dir}/{kind}")) else {
                continue;
            };
            let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            paths.sort();
            let mut count = 0usize;
            for path in paths {
                let Ok(bytes) = std::fs::read(&path) else {
                    continue;
                };
                total += 1;
                count += 1;
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                let plain = zip::ZipArchive::new(Cursor::new(&bytes[..]))
                    .map(|a| a.len())
                    .map_err(|e| e.to_string());
                let jar = crate::patch::jar_members::Digests::of_bytes(&bytes)
                    .map(|d| d.len())
                    .map_err(|e| e.to_string());
                let pkg = crate::utils::zip_entry::package_archive(Cursor::new(&bytes[..]))
                    .map(|a| a.len())
                    .map_err(|e| e.to_string());
                let loose = super::read_zip_bytes_to_map(&bytes).map(|m| m.len());
                let strict = super::read_zip_bytes_to_map_strict(&bytes).map(|m| m.len());
                let bad = if kind == "jar" {
                    plain.is_err() || jar.is_err()
                } else {
                    plain.is_err() || pkg.is_err() || loose.is_err() || strict.is_err()
                };
                if bad || std::env::var("CORPUS_ALL").is_ok() {
                    rows.push(format!(
                        "{kind}\t{name}\t{}\tplain={plain:?}\tjar={jar:?}\tpackage={pkg:?}\tloose={loose:?}\tstrict={strict:?}",
                        bytes.len()
                    ));
                }
            }
            println!("KIND {kind} {count}");
        }
        println!("ARCHIVES {total}");
        for r in &rows {
            println!("ROW\t{r}");
        }
    }
}

#[cfg(test)]
mod scratch_https {
    #[tokio::test]
    async fn scratch_https_through_the_environment() {
        let Ok(urls) = std::env::var("SCRATCH_URLS") else {
            return;
        };
        for url in urls.split(',') {
            let client = crate::utils::http::client_builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap();
            match client.get(url).send().await {
                Ok(r) => {
                    let status = r.status();
                    let len = r.bytes().await.map(|b| b.len());
                    println!("URL {url} -> {status} {len:?}");
                }
                Err(e) => {
                    let mut text = format!("{e}");
                    let mut src = std::error::Error::source(&e);
                    while let Some(s) = src {
                        text.push_str(&format!(" <- {s}"));
                        src = s.source();
                    }
                    println!("URL {url} -> ERR {text}");
                }
            }
        }
    }
}

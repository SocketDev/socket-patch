//! SCRATCH (never committed): every golden redirect fixture with a
//! credential put into each `https://` URL of its input files, through the
//! in-memory hosted engine and the disk `scan --mode hosted --json`. What
//! a run reports outside the files it rewrites must not hold the token.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;
use socket_patch_cli::hosted_memory::run_in_memory;
use tokio_util::sync::CancellationToken;
use wiremock::MockServer;

#[path = "hosted_memory_common/mod.rs"]
mod common;

use common::*;

const TOKEN: &str = "S3CRETTOKEN0123456789";

fn fixture_dirs() -> Vec<PathBuf> {
    fn walk(at: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(at) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.join("overrides.json").is_file() && path.join("input").is_dir() {
                    out.push(path);
                } else {
                    walk(&path, out);
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(&fixtures_root().join("redirect"), &mut out);
    out.sort();
    out
}

/// `https://host` -> `https://bot:TOKEN@host`, for URLs with no userinfo.
/// `SWEEP_HOSTS=private` leaves the public registries' hosts alone.
fn inject(bytes: &[u8]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return bytes.to_vec();
    };
    let private_only = std::env::var("SWEEP_HOSTS").as_deref() == Ok("private");
    const PUBLIC: &[&str] = &[
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        "pypi.org",
        "files.pythonhosted.org",
        "rubygems.org",
        "index.rubygems.org",
        "github.com",
        "crates.io",
        "static.crates.io",
        "index.crates.io",
        "proxy.golang.org",
        "repo.packagist.org",
        "packagist.org",
        "api.github.com",
        "codeload.github.com",
        "repo1.maven.org",
        "repo.maven.apache.org",
        "api.nuget.org",
    ];
    let mut out = String::with_capacity(text.len() + 64);
    let mut rest = text;
    while let Some(at) = rest.find("https://") {
        let (head, tail) = rest.split_at(at + "https://".len());
        out.push_str(head);
        let authority_end = tail
            .find(|c: char| c == '/' || c == '"' || c == '\'' || c.is_whitespace() || c == '#' || c == '?')
            .unwrap_or(tail.len());
        let authority = &tail[..authority_end];
        let host = authority.split(':').next().unwrap_or("");
        let skip = authority.contains('@')
            || authority.is_empty()
            || (private_only && PUBLIC.contains(&host));
        if !skip {
            out.push_str("bot:");
            out.push_str(TOKEN);
            out.push('@');
        }
        rest = tail;
    }
    out.push_str(rest);
    out.into_bytes()
}

fn leaks(value: &Value, at: &str, out: &mut Vec<(String, String)>) {
    match value {
        Value::String(text) if text.contains(TOKEN) => {
            let i = text.find(TOKEN).unwrap();
            let from = text[..i]
                .char_indices()
                .rev()
                .nth(110)
                .map_or(0, |(i, _)| i);
            let to = (i + TOKEN.len() + 60).min(text.len());
            let to = (to..=text.len())
                .find(|&j| text.is_char_boundary(j))
                .unwrap_or(text.len());
            out.push((at.to_string(), text[from..to].replace('\n', "\\n")));
        }
        Value::Array(items) => {
            for item in items {
                leaks(item, &format!("{at}[]"), out);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                // A key is output too.
                if key.contains(TOKEN) {
                    out.push((format!("{at}.<key>"), key.clone()));
                }
                leaks(item, &format!("{at}.{key}"), out);
            }
        }
        _ => {}
    }
}

async fn one(dir: PathBuf) -> Vec<String> {
    let mut out = Vec::new();
    let server = MockServer::start().await;
    let patches = patches_from_overrides(&dir.join("overrides.json"), Some(&server.uri()));
    mount_api(&server, &patches).await;
    let files: BTreeMap<String, Vec<u8>> = fixture_files(&dir.join("input"))
        .into_iter()
        .map(|(rel, bytes)| (rel, inject(&bytes)))
        .collect();
    let injected = files
        .values()
        .filter(|b| String::from_utf8_lossy(b).contains(TOKEN))
        .count();
    if injected == 0 {
        return vec!["  (no https URL in the input)".to_string()];
    }

    // The engine, handed every file.
    let input = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build_input(&files, &[], options(false))));
    match input {
        Err(_) => out.push("  engine: input refused".to_string()),
        Ok(input) => match run_in_memory(input, client(&server), CancellationToken::new()).await {
            Err(error) => {
                let text = format!("{error:?}");
                if text.contains(TOKEN) {
                    out.push(format!("  ENGINE REJECTION holds the token: {text}"));
                }
            }
            Ok(output) => {
                let mut json = serde_json::to_value(&output).unwrap();
                json.as_object_mut().unwrap().remove("changedFiles");
                json.as_object_mut().unwrap().remove("changedBinaryFiles");
                let text = json.to_string();
                let errors = output.projects.iter().filter(|p| p.error.is_some()).count();
                out.push(format!(
                    "  ctl engine: redacted={} bot={} errors={} warnings={} changed={}",
                    text.matches("<redacted>").count(),
                    text.matches("bot:").count(),
                    errors,
                    output.warnings.len(),
                    output.changed_files.len()
                ));
                let mut found = Vec::new();
                leaks(&json, "engine", &mut found);
                for (at, text) in found {
                    out.push(format!("  LEAK {at}: …{text}…"));
                }
            }
        },
    }

    // The disk scan of the same files.
    if std::env::var("SWEEP_DISK").as_deref() != Ok("0") {
        let disk = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_disk(&server, &files, false)));
        match disk {
            Err(_) => out.push("  disk: not JSON".to_string()),
            Ok(disk) => {
                let text = format!("{}{}", disk.envelope, disk.stderr);
                out.push(format!(
                    "  ctl disk: redacted={} bot={} status={}",
                    text.matches("<redacted>").count(),
                    text.matches("bot:").count(),
                    disk.envelope["status"]
                ));
                let mut found = Vec::new();
                leaks(&disk.envelope, "disk", &mut found);
                for (at, text) in found {
                    out.push(format!("  LEAK {at}: …{text}…"));
                }
                for line in disk.stderr.lines().filter(|l| l.contains(TOKEN)) {
                    let line: String = line.chars().take(400).collect();
                    out.push(format!("  LEAK disk.stderr: {line}"));
                }
            }
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sweep() {
    let only = std::env::var("SWEEP_ONLY").ok();
    let (mut leaking, mut total) = (0, 0);
    for dir in fixture_dirs() {
        let name = dir
            .strip_prefix(fixtures_root().join("redirect"))
            .unwrap()
            .to_string_lossy()
            .to_string();
        if let Some(only) = &only {
            if !name.contains(only.as_str()) {
                continue;
            }
        }
        total += 1;
        let lines = match tokio::spawn(one(dir.clone())).await {
            Ok(lines) => lines,
            Err(e) => vec![format!("  PANIC: {e}")],
        };
        if lines.iter().any(|l| l.contains("LEAK") || l.contains("REJECTION") || l.contains("PANIC")) {
            leaking += 1;
            println!("LEAK {name}");
        } else {
            println!("ok   {name}");
        }
        for line in lines {
            println!("{line}");
        }
    }
    println!("==== {leaking} of {total} fixtures leak");
}

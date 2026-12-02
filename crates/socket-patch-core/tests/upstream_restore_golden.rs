//! The v5 hosted unwind, pinned against the shared redirect goldens: each
//! case's `expected/` tree (what `scan --mode hosted` writes) restored to
//! the upstream registry entry must give back the `input/` bytes — with the
//! upstream values served by a mock registry that knows only what `input/`
//! pins, exactly as the public registry would answer.
//!
//! A case is exercised when its rewrite is invertible without a ledger (the
//! list below names the ones whose original spelling is not derivable, and
//! why); every other case must round-trip byte for byte.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serial_test::serial;
use socket_patch_core::patch::redirect::upstream::{
    restore_upstream, HostedPin, PinStatus, RestoreOptions,
};
use socket_patch_core::patch::redirect::{
    rewrite_registry_redirect_with_pipenv_version, DepOverride,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/redirect")
}

fn walk(dir: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if !dir.is_dir() {
        return out;
    }
    for entry in walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file() {
            let rel = entry
                .path()
                .strip_prefix(dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, fs::read_to_string(entry.path()).unwrap());
        }
    }
    out
}

/// Tokens of `pattern` that `input` holds and `expected` does not: the
/// upstream values the hosted rewrite replaced.
fn vanished(
    input: &BTreeMap<String, String>,
    expected: &BTreeMap<String, String>,
    re: &str,
) -> Vec<String> {
    let re = regex::Regex::new(re).unwrap();
    let all = |files: &BTreeMap<String, String>| -> BTreeSet<String> {
        files
            .values()
            .flat_map(|t| {
                re.captures_iter(t)
                    .map(|c| c[1].to_string())
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let after = all(expected);
    let mut out: Vec<String> = all(input)
        .into_iter()
        .filter(|t| !after.contains(t))
        .collect();
    out.sort();
    out
}

struct Case {
    dir: PathBuf,
    input: BTreeMap<String, String>,
    expected: BTreeMap<String, String>,
    overrides: Vec<serde_json::Value>,
}

fn load(flavor: &str) -> Vec<Case> {
    let root = fixtures().join(flavor);
    let mut dirs: Vec<PathBuf> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.join("input").is_dir() && p.join("expected").is_dir())
        .collect();
    dirs.sort();
    dirs.into_iter()
        .map(|dir| {
            let input = walk(&dir.join("input"));
            // `expected/` holds only the files the rewrite changed.
            let mut expected = input.clone();
            expected.extend(walk(&dir.join("expected")));
            let overrides =
                serde_json::from_str(&fs::read_to_string(dir.join("overrides.json")).unwrap())
                    .unwrap();
            Case {
                dir,
                input,
                expected,
                overrides,
            }
        })
        // A rewrite happened, from a pristine tree (re-redirect cases start
        // hosted: there is no upstream `input/` to come back to).
        .filter(|c| {
            c.input != c.expected && !c.input.values().any(|t| t.contains("patch.socket.dev"))
        })
        .collect()
}

async fn run_case(case: &Case) -> (BTreeMap<String, String>, Vec<(String, PinStatus)>) {
    run_case_with(case, None, &RestoreOptions::default()).await
}

/// [`run_case`] with explicit pins (instead of discovery's) and options.
async fn run_case_with(
    case: &Case,
    pins: Option<Vec<HostedPin>>,
    opts: &RestoreOptions,
) -> (BTreeMap<String, String>, Vec<(String, PinStatus)>) {
    let tmp = tempfile::tempdir().unwrap();
    for (rel, text) in &case.expected {
        let p = tmp.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    let pins = match pins {
        Some(p) => p,
        None => {
            let discovery = socket_patch_core::vex::discover_patched_refs(tmp.path()).await;
            HostedPin::all(&discovery)
        }
    };
    let outcome = restore_upstream(tmp.path(), &pins, opts).await;
    assert!(outcome.flush_error.is_none(), "{:?}", outcome.flush_error);
    let statuses = outcome
        .pins
        .iter()
        .map(|p| (p.purl.clone(), p.status.clone()))
        .collect();
    (walk(tmp.path()), statuses)
}

fn assert_round_trip(
    case: &Case,
    after: &BTreeMap<String, String>,
    statuses: &[(String, PinStatus)],
) {
    assert!(
        !statuses.is_empty(),
        "{}: discovery found no hosted pin",
        case.dir.display()
    );
    for (purl, status) in statuses {
        assert_eq!(
            *status,
            PinStatus::Restored,
            "{}: {purl}",
            case.dir.display()
        );
    }
    for (rel, want) in &case.input {
        assert_eq!(
            after.get(rel),
            Some(want),
            "{}: {rel} did not round-trip",
            case.dir.display()
        );
    }
    let extra: Vec<&String> = after
        .keys()
        .filter(|k| !case.input.contains_key(*k))
        .collect();
    assert!(
        extra.is_empty(),
        "{}: left behind {extra:?}",
        case.dir.display()
    );
}

/// The core unit tests' env guard, compiled into this test binary too.
#[allow(dead_code)]
#[path = "../src/test_env.rs"]
mod test_env;
use test_env::EnvGuard;

/// Serve an npm version document for every single-override npm case.
async fn npm_mock(case: &Case) -> MockServer {
    let server = MockServer::start().await;
    let integrity = vanished(&case.input, &case.expected, r"(sha512-[A-Za-z0-9+/=]+)");
    let shasum = vanished(&case.input, &case.expected, r"#([0-9a-f]{40})\b");
    let tarballs = vanished(
        &case.input,
        &case.expected,
        r##"(https://registry\.[a-z]+\.(?:org|com)/[^"#\s]+\.tgz)"##,
    );
    for o in &case.overrides {
        let name = match o["namespace"].as_str() {
            Some(ns) if !ns.is_empty() => format!("{ns}/{}", o["name"].as_str().unwrap()),
            _ => o["name"].as_str().unwrap().to_string(),
        };
        let version = o["version"].as_str().unwrap();
        let leaf = name.rsplit('/').next().unwrap();
        let tarball = tarballs
            .iter()
            .find(|t| t.ends_with(&format!("/{leaf}-{version}.tgz")))
            .cloned()
            .unwrap_or_else(|| format!("https://registry.npmjs.org/{name}/-/{leaf}-{version}.tgz"));
        let mut dist = serde_json::json!({ "tarball": tarball });
        if let [only] = integrity.as_slice() {
            dist["integrity"] = only.clone().into();
        }
        if let [only] = shasum.as_slice() {
            dist["shasum"] = only.clone().into();
        }
        Mock::given(method("GET"))
            .and(path(format!("/{}/{version}", name.replace('/', "%2f"))))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "name": name, "version": version, "dist": dist }),
            ))
            .mount(&server)
            .await;
    }
    server
}

async fn npm_flavor(flavor: &str, not_invertible: &[&str]) {
    let mut ran = 0;
    for case in load(flavor) {
        let name = case.dir.file_name().unwrap().to_string_lossy().into_owned();
        if not_invertible.contains(&name.as_str()) {
            continue;
        }
        let server = npm_mock(&case).await;
        let _env = EnvGuard::set("SOCKET_NPM_REGISTRY", server.uri());
        let (after, statuses) = run_case(&case).await;
        assert_round_trip(&case, &after, &statuses);
        ran += 1;
    }
    assert!(ran > 0, "{flavor}: no case ran");
}

#[tokio::test]
#[serial]
async fn package_lock_goldens_round_trip() {
    npm_flavor("npm/package-lock-v3", &[]).await;
}

/// #324: the hosted unwind of a CRLF, tab-indented or BOM-prefixed
/// package-lock.json gives back the lock's original bytes (npm keeps those
/// layouts on its own rewrites and installs from a BOM lock).
#[tokio::test]
#[serial]
async fn package_lock_layouts_round_trip() {
    let basic = load("npm/package-lock-v3")
        .into_iter()
        .find(|c| c.dir.ends_with("basic"))
        .expect("npm/package-lock-v3/basic golden");
    let lf = basic.input["package-lock.json"].clone();
    let shapes = [
        ("crlf", lf.replace('\n', "\r\n")),
        ("tabs", lf.replace("  ", "\t")),
        ("bom", format!("\u{feff}{lf}")),
        (
            "bom+crlf+tabs",
            format!("\u{feff}{}", lf.replace("  ", "\t").replace('\n', "\r\n")),
        ),
    ];
    for (shape, pristine) in shapes {
        let case = synthetic(
            &format!("npm-lock-{shape}"),
            &[("package-lock.json", &pristine)],
            serde_json::Value::Array(basic.overrides.clone()),
        );
        let server = npm_mock(&case).await;
        let _env = EnvGuard::set("SOCKET_NPM_REGISTRY", server.uri());
        let (after, statuses) = run_case(&case).await;
        assert_round_trip(&case, &after, &statuses);
    }
}

#[tokio::test]
#[serial]
async fn yarn_classic_goldens_round_trip() {
    npm_flavor("npm/yarn-classic", &[]).await;
}

#[tokio::test]
#[serial]
async fn pnpm_goldens_round_trip() {
    // nested-rush-lock: a nested (Rush) lock is outside root-only discovery.
    npm_flavor("npm/pnpm", &["nested-rush-lock"]).await;
}

#[tokio::test]
#[serial]
async fn bun_goldens_round_trip() {
    // custom-registry: the entry's registry slot is not recorded; the
    // restore writes the default registry (""). scoped-package: its artifact
    // leaf names another package, so discovery (rightly) claims no pin.
    npm_flavor("npm/bun", &["custom-registry", "scoped-package"]).await;
}

/// `(name, version, checksum)` of every checksummed entry of a Cargo.lock.
fn cargo_checksums(lock: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for block in lock.split("[[package]]").skip(1) {
        let field = |k: &str| {
            block.lines().find_map(|l| {
                l.strip_prefix(&format!("{k} = \""))
                    .and_then(|r| r.strip_suffix('"'))
                    .map(str::to_string)
            })
        };
        if let (Some(n), Some(v), Some(c)) = (field("name"), field("version"), field("checksum")) {
            out.push((n, v, c));
        }
    }
    out
}

#[tokio::test]
#[serial]
async fn cargo_goldens_round_trip() {
    let mut ran = 0;
    for case in load("cargo/cargo") {
        let server = MockServer::start().await;
        let Some(lock) = case.input.get("Cargo.lock") else {
            continue;
        };
        let mut by_crate: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (n, v, c) in cargo_checksums(lock) {
            by_crate
                .entry(n.clone())
                .or_default()
                .push(serde_json::json!({ "name": n, "vers": v, "cksum": c }).to_string());
        }
        for (name, rows) in by_crate {
            let lower = name.to_ascii_lowercase();
            let index_path = match lower.len() {
                1 => format!("/1/{lower}"),
                2 => format!("/2/{lower}"),
                3 => format!("/3/{}/{lower}", &lower[..1]),
                _ => format!("/{}/{}/{lower}", &lower[..2], &lower[2..4]),
            };
            Mock::given(method("GET"))
                .and(path(index_path))
                .respond_with(ResponseTemplate::new(200).set_body_string(rows.join("\n")))
                .mount(&server)
                .await;
        }
        let _env = EnvGuard::set("SOCKET_CRATES_INDEX", server.uri());
        let (after, statuses) = run_case(&case).await;
        assert_round_trip(&case, &after, &statuses);
        ran += 1;
    }
    assert!(ran > 0);
}

#[tokio::test]
#[serial]
async fn golang_goldens_round_trip() {
    let mut ran = 0;
    for case in load("golang/gomod") {
        let server = MockServer::start().await;
        let sum = case.input.get("go.sum").cloned().unwrap_or_default();
        let mut by_module: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for line in sum.lines() {
            let mut parts = line.split_whitespace();
            let (Some(m), Some(v)) = (parts.next(), parts.next()) else {
                continue;
            };
            let v = v.trim_end_matches("/go.mod");
            by_module
                .entry(format!("{m}@{v}"))
                .or_default()
                .push(line.to_string());
        }
        for (id, lines) in by_module {
            Mock::given(method("GET"))
                .and(path(format!("/lookup/{id}")))
                .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                    "12345\n{}\n\ngo.sum database tree\n",
                    lines.join("\n")
                )))
                .mount(&server)
                .await;
        }
        let _env = EnvGuard::set("SOCKET_GOSUMDB_URL", server.uri());
        let (after, statuses) = run_case(&case).await;
        assert_round_trip(&case, &after, &statuses);
        ran += 1;
    }
    assert!(ran > 0);
}

// ── rubygems ────────────────────────────────────────────────────────────────

/// A case built by running the hosted rewriter over `input`, for the edge
/// shapes the shared goldens do not cover.
fn synthetic(label: &str, input: &[(&str, &str)], overrides: serde_json::Value) -> Case {
    let input: BTreeMap<String, String> = input
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let deps: Vec<socket_patch_core::patch::redirect::DepOverride> =
        serde_json::from_value(overrides.clone()).unwrap();
    let rewrite = socket_patch_core::patch::redirect::rewrite_registry_redirect(&input, &deps);
    assert!(
        !rewrite.files.is_empty(),
        "{label}: the rewrite changed nothing: {:?}",
        rewrite.warnings
    );
    let mut expected = input.clone();
    expected.extend(rewrite.files);
    Case {
        dir: PathBuf::from(format!("synthetic/{label}")),
        input,
        expected,
        overrides: overrides.as_array().unwrap().clone(),
    }
}

impl Case {
    fn clone_with(&self, label: &str) -> Case {
        Case {
            dir: self.dir.with_file_name(label),
            input: self.input.clone(),
            expected: self.expected.clone(),
            overrides: self.overrides.clone(),
        }
    }

    /// Apply `edit` to the named file of both trees.
    fn edit_both(&mut self, rel: &str, edit: impl Fn(&str) -> String) {
        for files in [&mut self.input, &mut self.expected] {
            let next = edit(&files[rel]);
            files.insert(rel.to_string(), next);
        }
    }
}

/// Assert the (single) pin was refused naming `want` and the checkout
/// remedy for `lock`, with nothing written.
fn assert_refused(
    case: &Case,
    after: &BTreeMap<String, String>,
    statuses: &[(String, PinStatus)],
    lock: &str,
    want: &str,
) {
    match &statuses[0].1 {
        PinStatus::Refused(why) => {
            assert!(why.contains(want), "{}: {why}", case.dir.display());
            assert!(why.contains(&format!("checkout -- {lock}")), "{why}");
        }
        other => panic!("{}: expected a refusal, got {other:?}", case.dir.display()),
    }
    assert_eq!(
        after,
        &case.expected,
        "{}: a refused pin must change nothing",
        case.dir.display()
    );
}

fn offline() -> RestoreOptions {
    RestoreOptions {
        offline: true,
        ..RestoreOptions::default()
    }
}

const GEM_UUID: &str = "77777777-7777-7777-7777-777777777777";
const GEM_INDEX: &str = "https://patch.socket.dev/patch-registry/gem/11111111-1111-1111-1111-111111111111/77777777-7777-7777-7777-777777777777/";

fn gem_override(name: &str, version: &str) -> serde_json::Value {
    serde_json::json!([{
        "ecosystem": "gem",
        "name": name,
        "version": version,
        "token": "11111111-1111-1111-1111-111111111111",
        "patchUuid": GEM_UUID,
        "artifactUrl": format!("{GEM_INDEX}gems/{name}-{version}.gem"),
        "registryOverride": {
            "kind": "rubygems-compact-index",
            "indexUrl": GEM_INDEX,
            "identifiers": {"name": name, "version": version, "gemChecksumSha256": "de".repeat(32)}
        },
        "integrity": {"sha256": "de".repeat(32)}
    }])
}

/// Serve a compact-index `info/<name>` for every sha256-pinned gem of the
/// input locks.
async fn gem_mock(case: &Case) -> MockServer {
    let server = MockServer::start().await;
    let re = regex::Regex::new(r"(?m)^  ([A-Za-z0-9._-]+) \(([^)]+)\) sha256=([0-9a-f]{64})\r?$")
        .unwrap();
    let mut by_gem: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rel in ["Gemfile.lock", "gems.locked"] {
        let Some(text) = case.input.get(rel) else {
            continue;
        };
        for c in re.captures_iter(text) {
            by_gem
                .entry(c[1].to_string())
                .or_default()
                .push(format!("{} dep:>= 0|checksum:{},ruby:>= 2.7", &c[2], &c[3]));
        }
    }
    for (name, lines) in by_gem {
        Mock::given(method("GET"))
            .and(path(format!("/info/{name}")))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(format!("---\n{}\n", lines.join("\n"))),
            )
            .mount(&server)
            .await;
    }
    server
}

async fn gem_run(case: &Case) -> (BTreeMap<String, String>, Vec<(String, PinStatus)>) {
    let server = gem_mock(case).await;
    let _env = EnvGuard::set("SOCKET_RUBYGEMS_URL", server.uri());
    run_case(case).await
}

#[tokio::test]
#[serial]
async fn gem_goldens_round_trip() {
    let mut ran = 0;
    for case in load("gem/bundler") {
        let (after, statuses) = gem_run(&case).await;
        assert_round_trip(&case, &after, &statuses);
        ran += 1;
    }
    assert!(ran > 0);
}

const GEM_LOCK: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    puma (6.0.0)\n      nio4r (~> 2.0)\n    rails (7.0.0)\n      rack (>= 2)\n    zeitwerk (2.6.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  puma\n  rails (= 7.0.0)\n\nCHECKSUMS\n  puma (6.0.0) sha256=1111111111111111111111111111111111111111111111111111111111111111\n  rails (7.0.0) sha256=2222222222222222222222222222222222222222222222222222222222222222\n  zeitwerk (2.6.0) sha256=3333333333333333333333333333333333333333333333333333333333333333\n\nBUNDLED WITH\n   2.6.2\n";

/// [`GEM_LOCK`] with `zeitwerk` a dependency of puma only (transitive).
fn transitive_lock() -> String {
    GEM_LOCK.replace(
        "      nio4r (~> 2.0)\n",
        "      nio4r (~> 2.0)\n      zeitwerk (~> 2.6)\n",
    )
}

#[tokio::test]
#[serial]
async fn gem_edge_shapes_round_trip() {
    let gemfile = "source \"https://rubygems.org\"\n\ngem \"puma\"\n\ngroup :test do\n  gem \"rails\", \"7.0.0\", require: false\nend\n";
    let crlf_gemfile =
        "source \"https://rubygems.org\"\r\n\r\ngem \"rails\", \"7.0.0\"\r\ngem \"puma\"\r\n";
    let two_sources_gemfile = "source \"https://rubygems.org\"\n\ngem \"rails\", \"7.0.0\"\nsource \"https://gems.example.com\" do\n  gem \"private-gem\"\nend\n";
    let two_sources_lock = "GEM\n  remote: https://gems.example.com/\n  specs:\n    private-gem (1.0.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  private-gem!\n  rails (= 7.0.0)\n\nCHECKSUMS\n  private-gem (1.0.0) sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n  rails (7.0.0) sha256=2222222222222222222222222222222222222222222222222222222222222222\n\nBUNDLED WITH\n   2.6.2\n";
    // Provably transitive: the rewriter appended after a trailing blank
    // line, which its in-place rewrite would have swallowed.
    let transitive_gemfile = "source \"https://rubygems.org\"\n\ngem \"puma\"\n\n";
    let transitive = transitive_lock().replace("  rails (= 7.0.0)\n", "");
    let cases = [
        synthetic(
            "group-with-options",
            &[("Gemfile", gemfile), ("Gemfile.lock", GEM_LOCK)],
            gem_override("rails", "7.0.0"),
        ),
        synthetic(
            "gems-rb",
            &[("gems.rb", gemfile), ("gems.locked", GEM_LOCK)],
            gem_override("rails", "7.0.0"),
        ),
        synthetic(
            "crlf",
            &[
                ("Gemfile", crlf_gemfile),
                ("Gemfile.lock", &GEM_LOCK.replace('\n', "\r\n")),
            ],
            gem_override("rails", "7.0.0"),
        ),
        synthetic(
            "multiple-gem-sections",
            &[
                ("Gemfile", two_sources_gemfile),
                ("Gemfile.lock", two_sources_lock),
            ],
            gem_override("rails", "7.0.0"),
        ),
        synthetic(
            "transitive-appended",
            &[
                ("Gemfile", transitive_gemfile),
                ("Gemfile.lock", &transitive),
            ],
            gem_override("zeitwerk", "2.6.0"),
        ),
    ];
    for case in &cases {
        let (after, statuses) = gem_run(case).await;
        assert_round_trip(case, &after, &statuses);
    }
}

/// The patches of one fix of a gem: [`gem_override`] (the ruby gem's patch,
/// the fix's source, whose registry [`GEM_INDEX`] serves every gem of the
/// fix) and the patch of each platform gem in `platforms`, built from it,
/// with a uuid, a registry and a sha256 of its own.
fn gem_fix_overrides(name: &str, version: &str, platforms: &[&str]) -> serde_json::Value {
    let mut overrides = gem_override(name, version);
    let list = overrides.as_array_mut().unwrap();
    for (n, platform) in platforms.iter().enumerate() {
        let uuid = format!("{}{n:02}", &GEM_UUID[..GEM_UUID.len() - 2]);
        let index = GEM_INDEX.replace(GEM_UUID, &uuid);
        list.push(serde_json::json!({
            "ecosystem": "gem",
            "name": name,
            "version": version,
            "token": "11111111-1111-1111-1111-111111111111",
            "patchUuid": uuid,
            "artifactUrl": format!("{index}gems/{name}-{version}-{platform}.gem"),
            "registryOverride": {
                "kind": "rubygems-compact-index",
                "indexUrl": index,
                "identifiers": {
                    "name": name, "version": version,
                    "gemChecksumSha256": "ab".repeat(32),
                    "gemPlatform": platform,
                    "gemRebuiltFromUuid": GEM_UUID
                }
            },
            "integrity": {"sha256": "ab".repeat(32)}
        }));
    }
    overrides
}

/// A bundler 4 lock that resolves nokogiri as precompiled platform builds:
/// one entry per platform, and no ruby-platform `nokogiri (1.18.10)`.
const GEM_PLATFORM_LOCK: &str = "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.18.10-arm64-darwin)\n      racc (~> 1.4)\n    nokogiri (1.18.10-x86_64-linux-gnu)\n      racc (~> 1.4)\n    nokogiri-happymapper (0.10.0)\n    puma (6.0.0)\n      nio4r (~> 2.0)\n    racc (1.8.1)\n\nPLATFORMS\n  arm64-darwin\n  x86_64-linux-gnu\n\nDEPENDENCIES\n  nokogiri (= 1.18.10)\n  puma\n\nCHECKSUMS\n  nokogiri (1.18.10-arm64-darwin) sha256=4444444444444444444444444444444444444444444444444444444444444444\n  nokogiri (1.18.10-x86_64-linux-gnu) sha256=5555555555555555555555555555555555555555555555555555555555555555\n  nokogiri-happymapper (0.10.0) sha256=6666666666666666666666666666666666666666666666666666666666666666\n  puma (6.0.0) sha256=1111111111111111111111111111111111111111111111111111111111111111\n  racc (1.8.1) sha256=3333333333333333333333333333333333333333333333333333333333333333\n\nBUNDLED WITH\n  4.0.15\n";

/// A gem locked as precompiled platform builds, redirected to the patches
/// of one fix (each build to its own) and restored: every platform entry is back in the upstream
/// section where Bundler sorts it, the `DEPENDENCIES` pin (or added entry)
/// is gone, and each `CHECKSUMS` entry is back on its own build's upstream
/// sha256 — the pre-scan pair, byte for byte.
#[tokio::test]
#[serial]
async fn gem_platform_builds_round_trip() {
    let platforms = ["arm64-darwin", "x86_64-linux-gnu"];
    let gemfile =
        "source \"https://rubygems.org\"\n\ngem \"nokogiri\", \"1.18.10\"\ngem \"puma\"\n";
    let (checksums_at, bundled_at) = (
        GEM_PLATFORM_LOCK.find("CHECKSUMS\n").unwrap(),
        GEM_PLATFORM_LOCK.find("BUNDLED WITH").unwrap(),
    );
    let no_checksums = format!(
        "{}{}",
        &GEM_PLATFORM_LOCK[..checksums_at],
        &GEM_PLATFORM_LOCK[bundled_at..]
    );
    // The ruby-platform entry beside the platform builds.
    let with_ruby = GEM_PLATFORM_LOCK
        .replace(
            "  specs:\n",
            "  specs:\n    nokogiri (1.18.10)\n      mini_portile2 (~> 2.8.2)\n      racc (~> 1.4)\n",
        )
        .replace("PLATFORMS\n", "PLATFORMS\n  ruby\n")
        .replace(
            "CHECKSUMS\n",
            "CHECKSUMS\n  nokogiri (1.18.10) sha256=7777777777777777777777777777777777777777777777777777777777777777\n",
        );
    // Not declared: puma depends on it, and the rewriter adds the line.
    let transitive_gemfile = "source \"https://rubygems.org\"\n\ngem \"puma\"\n";
    let transitive = GEM_PLATFORM_LOCK
        .replace(
            "      nio4r (~> 2.0)\n",
            "      nio4r (~> 2.0)\n      nokogiri (>= 1.18)\n",
        )
        .replace("  nokogiri (= 1.18.10)\n", "");
    let overrides = || gem_fix_overrides("nokogiri", "1.18.10", &platforms);
    // The fix without its source patch: the builds go to the registry of
    // the first locked build's own patch, and come back the same way.
    let without_source = || {
        let mut members = overrides();
        members.as_array_mut().unwrap().remove(0);
        members
    };
    let cases = [
        synthetic(
            "platform-builds",
            &[("Gemfile", gemfile), ("Gemfile.lock", GEM_PLATFORM_LOCK)],
            overrides(),
        ),
        synthetic(
            "platform-builds-no-source",
            &[("Gemfile", gemfile), ("Gemfile.lock", GEM_PLATFORM_LOCK)],
            without_source(),
        ),
        synthetic(
            "platform-builds-no-checksums",
            &[("Gemfile", gemfile), ("Gemfile.lock", &no_checksums)],
            overrides(),
        ),
        synthetic(
            "platform-builds-beside-ruby",
            &[("Gemfile", gemfile), ("Gemfile.lock", &with_ruby)],
            overrides(),
        ),
        synthetic(
            "platform-builds-crlf",
            &[
                ("Gemfile", &gemfile.replace('\n', "\r\n")),
                ("Gemfile.lock", &GEM_PLATFORM_LOCK.replace('\n', "\r\n")),
            ],
            overrides(),
        ),
        synthetic(
            "platform-builds-transitive",
            &[
                ("Gemfile", transitive_gemfile),
                ("Gemfile.lock", &transitive),
            ],
            overrides(),
        ),
    ];
    for case in &cases {
        let hosted = &case.expected[if case.expected.contains_key("gems.locked") {
            "gems.locked"
        } else {
            "Gemfile.lock"
        }];
        // The registry of the fix's source patch, or of the first build's
        // own patch where the fix comes without its source.
        let index = match case.dir.display().to_string().contains("no-source") {
            true => GEM_INDEX.replace(GEM_UUID, &format!("{}00", &GEM_UUID[..GEM_UUID.len() - 2])),
            false => GEM_INDEX.to_string(),
        };
        assert!(
            hosted.contains(&format!(
                "  remote: {index}\n  specs:\n    nokogiri (1.18.10"
            )) || hosted.contains(&format!(
                "  remote: {index}\r\n  specs:\r\n    nokogiri (1.18.10"
            )),
            "{}: the rewrite moved the builds:\n{hosted}",
            case.dir.display()
        );
        let server = gem_mock(case).await;
        let _env = EnvGuard::set("SOCKET_RUBYGEMS_URL", server.uri());
        let (after, statuses) = run_case(case).await;
        assert_round_trip(case, &after, &statuses);
        // One `info/nokogiri` document lists every build: it is read once
        // however many `CHECKSUMS` entries are re-pinned from it.
        let asked = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == "/info/nokogiri")
            .count();
        let pinned = case.input.values().any(|text| text.contains("CHECKSUMS"));
        assert_eq!(asked, usize::from(pinned), "{}", case.dir.display());
    }
}

/// A pin socket-patch 5.0 / 5.1 wrote as a `source … do` block, on a lock
/// that names the gem as platform builds and cannot be converged (here
/// `DEPENDENCIES` sits before the `GEM` section): the MIXED state the
/// rewriter keeps. The platform entries still resolve from rubygems.org, so
/// a patched gem's sha256 on them would fail every `bundle install` on a
/// checksum mismatch. The rewrite writes none, and the unwind hands the
/// lock back byte for byte. A lock that does carry patched sha256s on such
/// entries is put back on the upstream ones all the same: the restore
/// re-pins a platform entry however the lock wires the gem.
#[tokio::test]
#[serial]
async fn gem_platform_builds_on_a_mixed_lock_keep_their_upstream_checksums() {
    const DEPENDENCIES: &str = "DEPENDENCIES\n  nokogiri (= 1.18.10)\n  puma\n\n";
    assert!(GEM_PLATFORM_LOCK.contains(DEPENDENCIES));
    let lock = format!(
        "{DEPENDENCIES}{}",
        GEM_PLATFORM_LOCK.replace(DEPENDENCIES, "")
    );
    let gemfile =
        "source \"https://rubygems.org\"\n\ngem \"nokogiri\", \"= 1.18.10\"\ngem \"puma\"\n";
    let block_gemfile = format!(
        "source \"https://rubygems.org\"\nsource \"{GEM_INDEX}\" do\n  gem \"nokogiri\", \"1.18.10\"\nend\ngem \"puma\"\n"
    );
    let overrides = gem_fix_overrides("nokogiri", "1.18.10", &["arm64-darwin", "x86_64-linux-gnu"]);
    let pair = |lock: &str| {
        BTreeMap::from([
            ("Gemfile".to_string(), block_gemfile.clone()),
            ("Gemfile.lock".to_string(), lock.to_string()),
        ])
    };

    // The rewrite: the block is kept, and the lock is not touched.
    let deps: Vec<DepOverride> = serde_json::from_value(overrides.clone()).unwrap();
    let rewrite =
        socket_patch_core::patch::redirect::rewrite_registry_redirect(&pair(&lock), &deps);
    assert!(
        rewrite.files.is_empty() && rewrite.edits.is_empty(),
        "a mixed platform lock is left as it is: files={:?} edits={:?}",
        rewrite.files.keys(),
        rewrite.edits
    );

    // The unwind, over the pair the rewrite left and over one whose
    // platform entries hold patched sha256s: the pre-scan lock both times.
    let patched = "ab".repeat(32);
    let pinned_to_patches = lock
        .replace(&"4".repeat(64), &patched)
        .replace(&"5".repeat(64), &patched);
    assert_ne!(pinned_to_patches, lock);
    let pin = HostedPin {
        purl: "pkg:gem/nokogiri@1.18.10".into(),
        uuid: GEM_UUID.into(),
        files: vec!["Gemfile".into()],
    };
    for (label, hosted_lock) in [
        ("as-rewritten", &lock),
        ("patched-pins", &pinned_to_patches),
    ] {
        let case = Case {
            dir: PathBuf::from(format!("synthetic/mixed-platform-builds-{label}")),
            input: BTreeMap::from([
                ("Gemfile".to_string(), gemfile.to_string()),
                ("Gemfile.lock".to_string(), lock.clone()),
            ]),
            expected: pair(hosted_lock),
            overrides: overrides.as_array().unwrap().clone(),
        };
        let server = gem_mock(&case).await;
        let _env = EnvGuard::set("SOCKET_RUBYGEMS_URL", server.uri());
        let (after, statuses) =
            run_case_with(&case, Some(vec![pin.clone()]), &RestoreOptions::default()).await;
        assert_round_trip(&case, &after, &statuses);
    }
}

#[tokio::test]
#[serial]
async fn gem_pre_checksums_states() {
    let gemfile = "source \"https://rubygems.org\"\n\ngem \"rails\", \"~> 7.0\"\ngem \"puma\"\n";
    let checksums = GEM_LOCK
        .split("\nCHECKSUMS\n")
        .nth(1)
        .unwrap()
        .split("\n\n")
        .next()
        .unwrap();
    let lock = GEM_LOCK
        .replace("  rails (= 7.0.0)\n", "  rails (~> 7.0)\n")
        .replace(&format!("\nCHECKSUMS\n{checksums}\n"), "")
        .replace("2.6.2", "2.5.22");
    assert!(!lock.contains("CHECKSUMS"));

    // The rewriter converges a bundler 2.2–2.5 lock itself (a Socket GEM
    // section, the `!` on the user's own requirement, no CHECKSUMS), and
    // the pair unwinds offline, byte for byte: `~> 7.0` is still `~> 7.0`.
    let converged_by_rewriter = synthetic(
        "pre-checksums",
        &[("Gemfile", gemfile), ("Gemfile.lock", &lock)],
        gem_override("rails", "7.0.0"),
    );
    assert!(converged_by_rewriter.expected["Gemfile.lock"].contains("  rails (~> 7.0)!\n"));
    let (after, statuses) = run_case_with(&converged_by_rewriter, None, &offline()).await;
    assert_round_trip(&converged_by_rewriter, &after, &statuses);

    // So does a bundler ≤ 2.1 lock, whose one GEM section lists the patch
    // registry as a second remote.
    let merged_by_rewriter = synthetic(
        "merged",
        &[
            ("Gemfile", gemfile),
            ("Gemfile.lock", &lock.replace("2.5.22", "2.1.4")),
        ],
        gem_override("rails", "7.0.0"),
    );
    assert!(
        merged_by_rewriter.expected["Gemfile.lock"].contains(&format!(
            "GEM\n  remote: https://rubygems.org/\n  remote: {GEM_INDEX}\n  specs:\n"
        ))
    );
    let (after, statuses) = run_case_with(&merged_by_rewriter, None, &offline()).await;
    assert_round_trip(&merged_by_rewriter, &after, &statuses);

    // The pairs socket-patch 5.0 / 5.1 left: a `source … do` block in the
    // declaration's place, which holds the exact version only.
    let block_gemfile = format!(
        "source \"https://rubygems.org\"\nsource \"{GEM_INDEX}\" do\n  gem \"rails\", \"7.0.0\"\nend\ngem \"puma\"\n"
    );
    let mut mixed = Case {
        dir: PathBuf::from("synthetic/mixed-block"),
        input: BTreeMap::from([
            ("Gemfile".to_string(), gemfile.to_string()),
            ("Gemfile.lock".to_string(), lock.clone()),
        ]),
        expected: BTreeMap::from([
            ("Gemfile".to_string(), block_gemfile),
            ("Gemfile.lock".to_string(), lock.clone()),
        ]),
        overrides: gem_override("rails", "7.0.0").as_array().unwrap().clone(),
    };
    // Mixed: those releases edited only the Gemfile on such a lock, so
    // discovery finds no pin; hand the restore one. The untouched lock keeps
    // the original constraint, which comes back with the declaration.
    let pin = HostedPin {
        purl: "pkg:gem/rails@7.0.0".into(),
        uuid: GEM_UUID.into(),
        files: vec!["Gemfile".into()],
    };
    let (after, statuses) = run_case_with(&mixed, Some(vec![pin]), &offline()).await;
    assert_round_trip(&mixed, &after, &statuses);

    // Bundler 2.2–2.5 then converged the pair itself (a Socket GEM section,
    // a `!` pin, no CHECKSUMS): restorable offline. Not derivable: `~> 7.0`
    // comes back as the exact pin the lock records.
    let restored_lock = lock.replace("  rails (~> 7.0)\n", "  rails (= 7.0.0)\n");
    let restored_gemfile = gemfile.replace("\"~> 7.0\"", "\"7.0.0\"");
    let converged = lock
        .replace("    rails (7.0.0)\n      rack (>= 2)\n", "")
        .replace(
            "GEM\n  remote: https://rubygems.org/",
            &format!(
                "GEM\n  remote: {GEM_INDEX}\n  specs:\n    rails (7.0.0)\n      rack (>= 2)\n\n\
                 GEM\n  remote: https://rubygems.org/"
            ),
        )
        .replace("  rails (~> 7.0)\n", "  rails (= 7.0.0)!\n");
    mixed.expected.insert("Gemfile.lock".into(), converged);
    let (after, statuses) = run_case_with(&mixed, None, &offline()).await;
    assert_eq!(
        statuses,
        vec![("pkg:gem/rails@7.0.0".to_string(), PinStatus::Restored)]
    );
    assert_eq!(after["Gemfile.lock"], restored_lock);
    assert_eq!(after["Gemfile"], restored_gemfile);

    // Bundler ≤ 2.1 merged section: only the Socket remote line goes.
    let merged = lock
        .replace(
            "GEM\n  remote: https://rubygems.org/\n",
            &format!("GEM\n  remote: https://rubygems.org/\n  remote: {GEM_INDEX}\n"),
        )
        .replace("  rails (~> 7.0)\n", "  rails (= 7.0.0)!\n");
    mixed.expected.insert("Gemfile.lock".into(), merged);
    let (after, statuses) = run_case_with(&mixed, None, &offline()).await;
    assert_eq!(
        statuses,
        vec![("pkg:gem/rails@7.0.0".to_string(), PinStatus::Restored)]
    );
    assert_eq!(after["Gemfile.lock"], restored_lock);
    assert_eq!(after["Gemfile"], restored_gemfile);
}

#[tokio::test]
#[serial]
async fn gem_transitive_append_round_trips_unless_unprovable() {
    // #457: on a Gemfile ending in a declaration line, the rewriter's own
    // line for a transitive gem is undone byte for byte: no new `gem`
    // line, no `(= version)` DEPENDENCIES pin freezing the version.
    let gemfile = "source \"https://rubygems.org\"\n\ngem \"puma\"\n";
    let lock = transitive_lock().replace("  rails (= 7.0.0)\n", "");
    let case = synthetic(
        "transitive-appended",
        &[("Gemfile", gemfile), ("Gemfile.lock", &lock)],
        gem_override("zeitwerk", "2.6.0"),
    );
    let (after, statuses) = gem_run(&case).await;
    assert_round_trip(&case, &after, &statuses);

    // A block socket-patch 5.0 appended with no blank line before it (what
    // releases before #457 wrote) is indistinguishable from a direct
    // last-line declaration, so it is kept as a direct exact pin.
    let mut case = case.clone_with("transitive-ambiguous");
    let legacy =
        format!("{gemfile}source \"{GEM_INDEX}\" do\n  gem \"zeitwerk\", \"2.6.0\"\nend\n");
    case.expected.insert("Gemfile".into(), legacy);
    let (after, statuses) = gem_run(&case).await;
    assert_eq!(statuses[0].1, PinStatus::Restored);
    assert_eq!(
        after["Gemfile"],
        format!("{gemfile}gem \"zeitwerk\", \"2.6.0\"\n")
    );
    assert_eq!(
        after["Gemfile.lock"],
        lock.replace("  puma\n", "  puma\n  zeitwerk (= 2.6.0)\n")
    );
}

/// #2230: a project whose `source` names a private gem mirror locks its
/// gems under that remote. `SOCKET_RUBYGEMS_URL` set to the same server is
/// the registry's stand-in for the restore too, so the `CHECKSUMS` entry
/// is re-pinned from that server's compact index and the pair is the
/// pre-scan pair byte for byte. The lock names the server without the
/// credentials the setting may carry.
#[tokio::test]
#[serial]
async fn gem_mirror_named_by_socket_rubygems_url_round_trips() {
    let gemfile = "source \"https://rubygems.org\"\n\ngem \"rails\", \"7.0.0\"\ngem \"puma\"\n";
    let case = synthetic(
        "mirror-upstream",
        &[("Gemfile", gemfile), ("Gemfile.lock", GEM_LOCK)],
        gem_override("rails", "7.0.0"),
    );
    let server = gem_mock(&case).await;
    let mirror = server.uri();
    let mut case = case;
    case.edit_both("Gemfile", |t| t.replace("https://rubygems.org", &mirror));
    case.edit_both("Gemfile.lock", |t| {
        t.replace("https://rubygems.org/", &format!("{mirror}/"))
    });
    for base in [
        mirror.clone(),
        format!("{mirror}/"),
        mirror.replace("http://", "http://user:token@"),
    ] {
        let _env = EnvGuard::set("SOCKET_RUBYGEMS_URL", &base);
        let (after, statuses) = run_case(&case).await;
        assert_round_trip(&case, &after, &statuses);
    }
}

#[tokio::test]
#[serial]
async fn gem_refusals_leave_everything_hosted() {
    let gemfile = "source \"https://rubygems.org\"\n\ngem \"rails\", \"7.0.0\"\ngem \"puma\"\n";
    let case = synthetic(
        "refusals",
        &[("Gemfile", gemfile), ("Gemfile.lock", GEM_LOCK)],
        gem_override("rails", "7.0.0"),
    );
    // Offline: the CHECKSUMS sha256 needs the registry.
    let (after, statuses) = run_case_with(&case, None, &offline()).await;
    assert_refused(&case, &after, &statuses, "Gemfile Gemfile.lock", "offline");
    // The registry does not know the gem.
    {
        let server = MockServer::start().await;
        let _env = EnvGuard::set("SOCKET_RUBYGEMS_URL", server.uri());
        let (after, statuses) = run_case(&case).await;
        assert_refused(&case, &after, &statuses, "Gemfile Gemfile.lock", "404");
    }
    // The upstream section is another registry's.
    let mut foreign = case.clone_with("foreign-upstream");
    foreign.edit_both("Gemfile.lock", |t| {
        t.replace(
            "remote: https://rubygems.org/",
            "remote: https://gems.example.com/",
        )
    });
    let (after, statuses) = gem_run(&foreign).await;
    assert_refused(
        &foreign,
        &after,
        &statuses,
        "Gemfile Gemfile.lock",
        "not rubygems.org",
    );
    // The refusal names the setting that reads such a server (#2230).
    match &statuses[0].1 {
        PinStatus::Refused(why) => assert!(
            why.contains("SOCKET_RUBYGEMS_URL=https://gems.example.com"),
            "{why}"
        ),
        other => panic!("expected a refusal, got {other:?}"),
    }
    // A server reached over plain http is one the setting refuses: the
    // refusal does not name it as the way out.
    let mut plain = foreign.clone_with("foreign-upstream-http");
    plain.edit_both("Gemfile.lock", |t| {
        t.replace("https://gems.example.com/", "http://gems.example.com/")
    });
    let (after, statuses) = gem_run(&plain).await;
    assert_refused(
        &plain,
        &after,
        &statuses,
        "Gemfile Gemfile.lock",
        "http://gems.example.com is not rubygems.org",
    );
    match &statuses[0].1 {
        PinStatus::Refused(why) => assert!(!why.contains("SOCKET_RUBYGEMS_URL"), "{why}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    // Two upstream sections, neither singled out.
    let mut ambiguous = case.clone_with("ambiguous-upstream");
    ambiguous.edit_both("Gemfile.lock", |t| {
        t.replace(
            "PLATFORMS",
            "GEM\n  remote: https://gems.example.com/\n  specs:\n    other (1.0.0)\n\nPLATFORMS",
        )
    });
    ambiguous.edit_both("Gemfile", |t| {
        t.replace("source \"https://rubygems.org\"\n", "")
    });
    ambiguous.edit_both("Gemfile.lock", |t| {
        t.replace(
            "remote: https://rubygems.org/",
            "remote: https://mirror.example.com/",
        )
    });
    let (after, statuses) = gem_run(&ambiguous).await;
    assert_refused(
        &ambiguous,
        &after,
        &statuses,
        "Gemfile Gemfile.lock",
        "upstream GEM sections",
    );
    // The Gemfile wiring was hand-edited into a shape nothing reads: the
    // source moved into a constant.
    let mut edited = case.clone_with("edited-option");
    let option = format!("source: \"{GEM_INDEX}\"");
    assert!(edited.expected["Gemfile"].contains(&option));
    edited.expected.insert(
        "Gemfile".into(),
        format!(
            "SOCKET = \"{GEM_INDEX}\"\n{}",
            edited.expected["Gemfile"].replace(&option, "source: SOCKET")
        ),
    );
    let (after, statuses) = gem_run(&edited).await;
    assert_refused(
        &edited,
        &after,
        &statuses,
        "Gemfile Gemfile.lock",
        "shape other than the `source:` option or the source block",
    );
    // A block of socket-patch 5.0 / 5.1 whose declaration was hand-edited.
    let mut edited = case.clone_with("edited-block");
    edited.expected.insert(
        "Gemfile".into(),
        format!(
            "source \"https://rubygems.org\"\n\nsource \"{GEM_INDEX}\" do\n  gem \"rails\", \"~> 7.0\"\nend\ngem \"puma\"\n"
        ),
    );
    let (after, statuses) = gem_run(&edited).await;
    assert_refused(
        &edited,
        &after,
        &statuses,
        "Gemfile Gemfile.lock",
        "shape other than the `source:` option or the source block",
    );
}

// ── composer ────────────────────────────────────────────────────────────────

/// Serve packagist `p2` metadata for every entry of the input lock, in
/// composer/2.0 minified form behind a decoy version (so the expansion —
/// inherited keys, `__unset` — is exercised). `tweak` edits each served
/// version's diff.
async fn composer_mock(case: &Case, tweak: impl Fn(&mut serde_json::Value)) -> MockServer {
    let server = MockServer::start().await;
    let lock: serde_json::Value = serde_json::from_str(&case.input["composer.lock"]).unwrap();
    let mut by_file: BTreeMap<String, (String, Vec<serde_json::Value>)> = BTreeMap::new();
    for section in ["packages", "packages-dev"] {
        for entry in lock[section].as_array().cloned().unwrap_or_default() {
            let name = entry["name"].as_str().unwrap().to_ascii_lowercase();
            let version = entry["version"].as_str().unwrap();
            let dev = version.starts_with("dev-") || version.ends_with("-dev");
            let file = format!("{name}{}", if dev { "~dev" } else { "" });
            let mut diff = serde_json::json!({
                "version": version,
                "dist": entry["dist"],
                "source": entry.get("source").cloned().unwrap_or_else(|| "__unset".into()),
            });
            tweak(&mut diff);
            let (_, versions) = by_file.entry(file).or_insert_with(|| {
                (
                    name.clone(),
                    vec![serde_json::json!({
                        "name": name,
                        "version": "99.0.0",
                        "type": "library",
                        "source": {"type": "git", "url": "https://decoy.example/x.git", "reference": "decoy"},
                        "dist": {"type": "zip", "url": "https://decoy.example/x.zip", "reference": "decoy", "shasum": "decoy"}
                    })],
                )
            });
            versions.push(diff);
        }
    }
    for (file, (name, versions)) in by_file {
        Mock::given(method("GET"))
            .and(path(format!("/p2/{file}.json")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "packages": { name: versions },
                "minified": "composer/2.0"
            })))
            .mount(&server)
            .await;
    }
    server
}

async fn composer_run(
    case: &Case,
    tweak: impl Fn(&mut serde_json::Value),
) -> (BTreeMap<String, String>, Vec<(String, PinStatus)>) {
    let server = composer_mock(case, tweak).await;
    let _env = EnvGuard::set("SOCKET_PACKAGIST_URL", server.uri());
    run_case(case).await
}

#[tokio::test]
#[serial]
async fn composer_goldens_round_trip() {
    // Restore registry fields byte for byte. A hosted rewrite removes local
    // mirror settings and the source block's original position, neither of
    // which Packagist can reconstruct without a ledger. Those cases record
    // the canonical upstream result in `restored/`.
    let mut ran = 0;
    for mut case in load("composer/composer-lock") {
        let (after, statuses) = composer_run(&case, |_| {}).await;
        case.input.extend(walk(&case.dir.join("restored")));
        assert_round_trip(&case, &after, &statuses);
        ran += 1;
    }
    assert!(ran >= 5, "{ran}");
}

fn composer_override(name: &str, version: &str) -> serde_json::Value {
    let (ns, leaf) = name.split_once('/').unwrap();
    serde_json::json!([{
        "ecosystem": "composer",
        "name": leaf,
        "namespace": ns,
        "version": version,
        "token": "11111111-1111-1111-1111-111111111111",
        "patchUuid": "44444444-4444-4444-4444-444444444444",
        "artifactUrl": format!(
            "https://patch.socket.dev/patch/composer/{name}/{version}/11111111-1111-1111-1111-111111111111/44444444-4444-4444-4444-444444444444/{leaf}.zip"
        ),
        "integrity": {"sha1": "abcdef0123456789abcdef0123456789abcdef01"}
    }])
}

const COMPOSER_LOCK: &str = r#"{
    "_readme": [
        "This file locks the dependencies of your project to a known state"
    ],
    "content-hash": "abc123",
    "packages": [
        {
            "name": "psr/log",
            "version": "1.1.4",
            "source": {
                "type": "git",
                "url": "https://github.com/php-fig/log.git",
                "reference": "d49695b909c3b7628b6289db5479a1c204601f11"
            },
            "dist": {
                "type": "zip",
                "url": "https://api.github.com/repos/php-fig/log/zipball/d49695b909c3b7628b6289db5479a1c204601f11",
                "reference": "d49695b909c3b7628b6289db5479a1c204601f11",
                "shasum": ""
            },
            "type": "library",
            "notification-url": "https://packagist.org/downloads/"
        }
    ],
    "packages-dev": [
        {
            "name": "acme/tool",
            "version": "dev-main",
            "source": {
                "type": "git",
                "url": "https://github.com/acme/tool.git",
                "reference": "0123456789abcdef0123456789abcdef01234567"
            },
            "dist": {
                "type": "zip",
                "url": "https://api.github.com/repos/acme/tool/zipball/0123456789abcdef0123456789abcdef01234567",
                "reference": "0123456789abcdef0123456789abcdef01234567",
                "shasum": ""
            },
            "type": "library",
            "notification-url": "https://packagist.org/downloads/"
        }
    ]
}
"#;

#[tokio::test]
#[serial]
async fn composer_edge_shapes_round_trip() {
    // Older composer escaped every slash; the rewriter matches names as
    // written, so only the URL values are escaped here.
    let escaped = regex::Regex::new(r#""(url|notification-url)": "([^"]*)""#)
        .unwrap()
        .replace_all(COMPOSER_LOCK, |c: &regex::Captures| {
            format!("\"{}\": \"{}\"", &c[1], c[2].replace('/', "\\/"))
        })
        .into_owned();
    let crlf = COMPOSER_LOCK.replace('\n', "\r\n");
    let cases = [
        synthetic(
            "dev-version-packages-dev",
            &[("composer.lock", COMPOSER_LOCK)],
            composer_override("acme/tool", "dev-main"),
        ),
        synthetic(
            "prod-entry",
            &[("composer.lock", COMPOSER_LOCK)],
            composer_override("psr/log", "1.1.4"),
        ),
        synthetic(
            "escaped-slashes",
            &[("composer.lock", &escaped)],
            composer_override("acme/tool", "dev-main"),
        ),
        synthetic(
            "crlf",
            &[("composer.lock", &crlf)],
            composer_override("psr/log", "1.1.4"),
        ),
    ];
    for case in &cases {
        let (after, statuses) = composer_run(case, |_| {}).await;
        assert_round_trip(case, &after, &statuses);
    }
}

/// #815: a mixed-ending lock (LF majority, CRLF `_readme` lines) gets
/// its restored dist block in the majority style, so the unwind is byte
/// exact. The old "any `\r\n` → CRLF" rule spelled the block in CRLF.
#[tokio::test]
#[serial]
async fn composer_mixed_line_endings_restore_in_the_majority_style() {
    let mixed = COMPOSER_LOCK.replacen("\n", "\r\n", 3);
    assert!(mixed.matches("\r\n").count() < mixed.matches('\n').count() / 2);
    let case = synthetic(
        "mixed-lf-majority",
        &[("composer.lock", &mixed)],
        composer_override("psr/log", "1.1.4"),
    );
    let (after, statuses) = composer_run(&case, |_| {}).await;
    assert_round_trip(&case, &after, &statuses);
}

/// #815: the hosted gem lock converge inserts its DEPENDENCIES pin in the
/// lock's majority style; one stray CRLF line no longer turns it CRLF.
#[test]
fn gem_lock_pin_on_a_mixed_lock_takes_the_majority_terminator() {
    let lf_majority = transitive_lock()
        .replace("  rails (= 7.0.0)\n", "")
        .replace("BUNDLED WITH\n", "BUNDLED WITH\r\n");
    let crlf_majority = lf_majority.replace('\n', "\r\n").replace("\r\r\n", "\n");
    for (lock, eol) in [(lf_majority, "\n"), (crlf_majority, "\r\n")] {
        let input = BTreeMap::from([
            (
                "Gemfile".to_string(),
                "source \"https://rubygems.org\"\n\ngem \"puma\"\n\n".to_string(),
            ),
            ("Gemfile.lock".to_string(), lock.clone()),
        ]);
        let deps: Vec<socket_patch_core::patch::redirect::DepOverride> =
            serde_json::from_value(gem_override("zeitwerk", "2.6.0")).unwrap();
        let rewrite = socket_patch_core::patch::redirect::rewrite_registry_redirect(&input, &deps);
        let out = &rewrite.files["Gemfile.lock"];
        assert!(
            out.contains(&format!("\n  zeitwerk (= 2.6.0)!{eol}")),
            "{lock:?} -> {out:?}"
        );
    }
}

#[tokio::test]
#[serial]
async fn composer_refusals_leave_everything_hosted() {
    let case = synthetic(
        "refusals",
        &[("composer.lock", COMPOSER_LOCK)],
        composer_override("psr/log", "1.1.4"),
    );
    // Packagist now serves another commit for the version.
    let (after, statuses) =
        composer_run(&case, |d| d["dist"]["reference"] = "feedface".into()).await;
    assert_refused(
        &case,
        &after,
        &statuses,
        "composer.lock",
        "packagist now serves",
    );
    // Packagist does not list the version.
    let (after, statuses) = composer_run(&case, |d| d["version"] = "0.0.1".into()).await;
    assert_refused(
        &case,
        &after,
        &statuses,
        "composer.lock",
        "does not list version 1.1.4",
    );
    // Offline.
    let (after, statuses) = run_case_with(&case, None, &offline()).await;
    assert_refused(&case, &after, &statuses, "composer.lock", "offline");
    // Locked from another repository.
    let mut foreign = case.clone_with("foreign");
    foreign.edit_both("composer.lock", |t| {
        t.replacen(
            "https://packagist.org/downloads/",
            "https://repo.example.com/downloads/",
            1,
        )
    });
    let (after, statuses) = composer_run(&foreign, |_| {}).await;
    assert_refused(
        &foreign,
        &after,
        &statuses,
        "composer.lock",
        "not packagist",
    );
    // No notification-url, and composer.json names custom repositories.
    let mut custom = case.clone_with("custom-repos");
    custom.edit_both("composer.lock", |t| {
        t.replacen(
            ",\n            \"notification-url\": \"https://packagist.org/downloads/\"",
            "",
            1,
        )
    });
    for files in [&mut custom.input, &mut custom.expected] {
        files.insert(
            "composer.json".into(),
            r#"{"repositories": [{"type": "composer", "url": "https://repo.example.com"}]}"#.into(),
        );
    }
    let (after, statuses) = composer_run(&custom, |_| {}).await;
    assert_refused(
        &custom,
        &after,
        &statuses,
        "composer.lock",
        "custom repositories",
    );
}

// ── PyPI ─────────────────────────────────────────────────────────────────────
//
// The shared goldens hold one requirements and one uv case; the other
// formats round-trip their native fixtures (`tests/fixtures/poetry`,
// `pdm-native`, `pipenv`) and synthetic locks through the REAL hosted
// rewriter, with a mock PyPI JSON API serving the release files the input
// pins.

const PYPI_UUID: &str = "33333333-3333-3333-3333-333333333333";
const URLLIB3_WHEEL: &str = "urllib3-1.26.18-py2.py3-none-any.whl";
const URLLIB3_WHEEL_SHA: &str = "34b97092d7e0a3a8cf7cd10e386f401b3737364026c45e622aa02903dffe0f07";
const URLLIB3_SDIST: &str = "urllib3-1.26.18.tar.gz";
const URLLIB3_SDIST_SHA: &str = "f8ecc1bba5667413457c529ab955bf8c67b45db799d159066261719e328580a0";

fn pypi_dep(name: &str, version: &str, leaf: &str, uuid: &str) -> DepOverride {
    serde_json::from_value(serde_json::json!({
        "ecosystem": "pypi", "name": name, "version": version,
        "token": "11111111-1111-1111-1111-111111111111",
        "patchUuid": uuid,
        "artifactUrl": format!(
            "https://patch.socket.dev/patch/pypi/{name}/{version}/11111111-1111-1111-1111-111111111111/{uuid}/{leaf}"
        ),
        "integrity": { "sha256": "d".repeat(64) }
    }))
    .unwrap()
}

fn urllib3_dep() -> DepOverride {
    pypi_dep("urllib3", "1.26.18", URLLIB3_WHEEL, PYPI_UUID)
}

/// The mock PyPI URL of a release file.
/// PyPI's blake2b-bucketed file URLs, with real urllib3 1.26.18's buckets: the
/// sdist sorts before the wheel by URL, the reverse of filename order.
fn pypi_file_url(filename: &str) -> String {
    let bucket = if filename.ends_with(".tar.gz") {
        "0c/39"
    } else {
        "b0/53"
    };
    format!("https://files.pythonhosted.org/packages/{bucket}/{filename}")
}

/// One PyPI JSON API release: name, version, `(filename, sha256, size,
/// upload_time_iso_8601)` per file.
type Release<'a> = (&'a str, &'a str, Vec<(&'a str, &'a str, u64, &'a str)>);

fn urllib3_release() -> Release<'static> {
    (
        "urllib3",
        "1.26.18",
        vec![
            (
                URLLIB3_WHEEL,
                URLLIB3_WHEEL_SHA,
                143835,
                "2023-10-17T17:46:21.184066Z",
            ),
            (
                URLLIB3_SDIST,
                URLLIB3_SDIST_SHA,
                305687,
                "2023-10-17T17:46:24.000000Z",
            ),
        ],
    )
}

/// Serve `GET /pypi/<name>/<version>/json` for every release, with
/// `SOCKET_PYPI_JSON_API` pointed at it for the guard's lifetime.
async fn pypi_mock(releases: &[Release<'_>]) -> (MockServer, EnvGuard) {
    let server = MockServer::start().await;
    for (name, version, files) in releases {
        let urls: Vec<serde_json::Value> = files
            .iter()
            .map(|(file, sha, size, uploaded)| {
                // A full URL is served as is; a bare filename at
                // `pypi_file_url`'s.
                let (filename, url) = match file.rsplit_once('/') {
                    Some((_, leaf)) => (leaf.to_string(), file.to_string()),
                    None => (file.to_string(), pypi_file_url(file)),
                };
                serde_json::json!({
                    "filename": filename,
                    "url": url,
                    "digests": { "sha256": sha },
                    "size": size,
                    "upload_time_iso_8601": uploaded,
                })
            })
            .collect();
        Mock::given(method("GET"))
            .and(path(format!("/pypi/{name}/{version}/json")))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "urls": urls })),
            )
            .mount(&server)
            .await;
    }
    // The host's user- and system-level uv settings stay out of the tests,
    // and so does an index its environment names.
    let env = EnvGuard::many(
        [
            (
                "SOCKET_PYPI_JSON_API",
                Some(format!("{}/pypi", server.uri())),
            ),
            ("UV_NO_CONFIG", Some("1".to_string())),
        ]
        .into_iter()
        .chain(UV_INDEX_ENV.map(|name| (name, None))),
    );
    (server, env)
}

/// The environment variables that give uv a package index.
const UV_INDEX_ENV: [&str; 6] = [
    "UV_INDEX",
    "UV_DEFAULT_INDEX",
    "UV_INDEX_URL",
    "UV_EXTRA_INDEX_URL",
    "UV_FIND_LINKS",
    "UV_NO_INDEX",
];

fn tree(files: &[(&str, String)]) -> BTreeMap<String, String> {
    files
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect()
}

/// `input` as the real hosted rewriter leaves it.
fn hosted(
    input: &BTreeMap<String, String>,
    deps: &[DepOverride],
    pipenv: Option<u32>,
) -> BTreeMap<String, String> {
    let result =
        rewrite_registry_redirect_with_pipenv_version(input, deps, &BTreeMap::new(), pipenv, false);
    let mut out = input.clone();
    out.extend(result.files);
    out
}

/// Discover and restore `files` in a scratch project.
async fn restore_tree(
    files: &BTreeMap<String, String>,
    opts: &RestoreOptions,
) -> (BTreeMap<String, String>, Vec<(String, PinStatus)>) {
    let (after, statuses, _) = restore_tree_warnings(files, opts).await;
    (after, statuses)
}

/// [`restore_tree`], with the restore's `(code, detail)` warnings.
async fn restore_tree_warnings(
    files: &BTreeMap<String, String>,
    opts: &RestoreOptions,
) -> (
    BTreeMap<String, String>,
    Vec<(String, PinStatus)>,
    Vec<(&'static str, String)>,
) {
    let tmp = tempfile::tempdir().unwrap();
    for (rel, text) in files {
        let p = tmp.path().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    let discovery = socket_patch_core::vex::discover_patched_refs(tmp.path()).await;
    let pins = HostedPin::all(&discovery);
    let outcome = restore_upstream(tmp.path(), &pins, opts).await;
    assert!(outcome.flush_error.is_none(), "{:?}", outcome.flush_error);
    let statuses = outcome
        .pins
        .iter()
        .map(|p| (p.purl.clone(), p.status.clone()))
        .collect();
    (walk(tmp.path()), statuses, outcome.warnings)
}

/// Hosted-rewrite `input`, restore it, and require the input bytes back.
async fn assert_pypi_round_trip(
    label: &str,
    input: &BTreeMap<String, String>,
    deps: &[DepOverride],
    pipenv: Option<u32>,
) {
    let rewritten = hosted(input, deps, pipenv);
    assert_ne!(
        &rewritten, input,
        "{label}: the hosted rewrite changed nothing"
    );
    let (after, statuses) = restore_tree(&rewritten, &RestoreOptions::default()).await;
    assert!(
        !statuses.is_empty(),
        "{label}: discovery found no hosted pin"
    );
    for (purl, status) in &statuses {
        assert_eq!(*status, PinStatus::Restored, "{label}: {purl}");
    }
    for (rel, want) in input {
        assert_eq!(
            after.get(rel),
            Some(want),
            "{label}: {rel} did not round-trip"
        );
    }
    let extra: Vec<&String> = after.keys().filter(|k| !input.contains_key(*k)).collect();
    assert!(extra.is_empty(), "{label}: left behind {extra:?}");
}

/// Hosted-rewrite `input` and restore it, expecting every pin refused:
/// the joined refusals, the hosted tree and the tree after the restore.
async fn pypi_refusal(
    input: &BTreeMap<String, String>,
    deps: &[DepOverride],
    opts: &RestoreOptions,
) -> (String, BTreeMap<String, String>, BTreeMap<String, String>) {
    pypi_refusal_after(input, deps, opts, |_| {}).await
}

/// [`pypi_refusal`] of a tree `edit` changes after the hosted rewrite,
/// before the restore: since #1603 the rewrite itself refuses a pylock
/// under a `--no-binary` filter naming the package, but a lock wired
/// before then, or filtered after, still comes back to the restore.
async fn pypi_refusal_after(
    input: &BTreeMap<String, String>,
    deps: &[DepOverride],
    opts: &RestoreOptions,
    edit: impl FnOnce(&mut BTreeMap<String, String>),
) -> (String, BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut rewritten = hosted(input, deps, None);
    assert_ne!(&rewritten, input, "the hosted rewrite changed nothing");
    edit(&mut rewritten);
    let (after, statuses) = restore_tree(&rewritten, opts).await;
    let refusals: Vec<String> = statuses
        .iter()
        .filter_map(|(_, s)| match s {
            PinStatus::Refused(why) => Some(why.clone()),
            PinStatus::Restored | PinStatus::Unwritten => None,
        })
        .collect();
    assert!(
        !refusals.is_empty() && refusals.len() == statuses.len(),
        "{statuses:?}"
    );
    (refusals.join("\n"), rewritten, after)
}

fn fixture(rel: &str) -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(rel),
    )
    .unwrap()
}

#[tokio::test]
#[serial]
async fn requirements_golden_restores_modulo_name_casing() {
    // NOT byte-invertible: the hosted line spells the name as the grant does
    // (`Requests`); the original spelling (`requests`) is not recorded.
    let mut ran = 0;
    for case in load("pypi/requirements") {
        let (after, statuses) = run_case(&case).await;
        assert!(!statuses.is_empty());
        for (purl, status) in &statuses {
            assert_eq!(
                *status,
                PinStatus::Restored,
                "{}: {purl}",
                case.dir.display()
            );
        }
        assert_eq!(
            after["requirements.txt"].to_ascii_lowercase(),
            case.input["requirements.txt"].to_ascii_lowercase()
        );
        ran += 1;
    }
    assert!(ran > 0);
}

#[tokio::test]
#[serial]
async fn uv_golden_without_a_registry_sibling_is_rebuilt_by_revision() {
    // The lock holds no other registry package to show which artifact
    // fields uv records, but its header does: a `[[package]]` lock with no
    // `revision` records `url`, `hash` and `size`. The golden's input omits
    // `size` (no uv writes that), so the entry comes back with it and is
    // otherwise the input's.
    let hash = "0".repeat(64);
    let (_server, _env) = pypi_mock(&[(
        "click",
        "8.1.7",
        vec![(
            "https://files.pythonhosted.org/packages/00/2e/click-8.1.7-py3-none-any.whl",
            hash.as_str(),
            97941,
            "2023-08-17T17:29:10Z",
        )],
    )])
    .await;
    let mut ran = 0;
    for case in load("pypi/uv") {
        let (after, statuses) = run_case(&case).await;
        assert!(!statuses.is_empty());
        for (purl, status) in &statuses {
            assert_eq!(
                *status,
                PinStatus::Restored,
                "{}: {purl}",
                case.dir.display()
            );
        }
        let entry = format!("hash = \"sha256:{hash}\"");
        assert_eq!(
            after["uv.lock"],
            case.input["uv.lock"].replace(&entry, &format!("{entry}, size = 97941")),
            "{}",
            case.dir.display()
        );
        ran += 1;
    }
    assert!(ran > 0);
}

#[tokio::test]
#[serial]
async fn poetry_every_lock_generation_round_trips() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let files = format!(
        "urllib3 = [\n    {{file = \"{URLLIB3_WHEEL}\", hash = \"sha256:{URLLIB3_WHEEL_SHA}\"}},\n    {{file = \"{URLLIB3_SDIST}\", hash = \"sha256:{URLLIB3_SDIST_SHA}\"}},\n]"
    );
    for version in [
        "1.0.10", "1.1.15", "1.2.2", "1.3.2", "1.4.2", "1.5.1", "1.6.1", "1.7.1", "1.8.5", "2.0.1",
        "2.1.4", "2.2.1", "2.3.4", "2.4.3",
    ] {
        // The 1.0/1.1 fixtures were locked without hashes (`urllib3 = []`);
        // a real lock lists every release file.
        let lock =
            fixture(&format!("poetry/{version}/poetry.lock")).replace("urllib3 = []", &files);
        for eol in ["\n", "\r\n"] {
            let input = tree(&[("poetry.lock", lock.replace('\n', eol))]);
            let label = format!("poetry {version} {eol:?}");
            assert_pypi_round_trip(&label, &input, &[urllib3_dep()], None).await;
        }
    }
}

/// The backtest's `direct` and `crlf` shapes (`scripts/backtest-poetry.py`):
/// every native lock exactly as its Poetry wrote it — the 1.0/1.1 ones with
/// the empty `urllib3 = []` today's PyPI leaves them — LF and CRLF, through
/// the real hosted rewriter and back.
#[tokio::test]
#[serial]
async fn poetry_native_lock_generations_round_trip_byte_exactly() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    for version in [
        "1.0.10", "1.1.15", "1.2.2", "1.3.2", "1.4.2", "1.5.1", "1.6.1", "1.7.1", "1.8.5", "2.0.1",
        "2.1.4", "2.2.1", "2.3.4", "2.4.3",
    ] {
        let lock = fixture(&format!("poetry/{version}/poetry.lock")).replace("\r\n", "\n");
        for eol in ["\n", "\r\n"] {
            let input = tree(&[("poetry.lock", lock.replace('\n', eol))]);
            let label = format!("poetry {version} native {eol:?}");
            assert_pypi_round_trip(&label, &input, &[urllib3_dep()], None).await;
        }
    }
}

#[tokio::test]
#[serial]
async fn poetry_multi_package_lock_restores_only_the_pin() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let lock = fixture("poetry/2.4.3/poetry.lock").replace(
        "\n[metadata]",
        "\n[[package]]\nname = \"idna\"\nversion = \"3.4\"\ndescription = \"x\"\noptional = false\npython-versions = \">=3.5\"\ngroups = [\"main\"]\nfiles = [\n    {file = \"idna-3.4-py3-none-any.whl\", hash = \"sha256:aaaa\"},\n]\n\n[metadata]",
    );
    let input = tree(&[("poetry.lock", lock)]);
    assert_pypi_round_trip("poetry siblings", &input, &[urllib3_dep()], None).await;
}

#[tokio::test]
#[serial]
async fn pdm_every_supported_format_round_trips() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let mut ran = 0;
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pdm-native");
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("lock") {
            continue;
        }
        let lock = fs::read_to_string(&path).unwrap();
        for eol in ["\n", "\r\n"] {
            let input = tree(&[("pdm.lock", lock.replace('\n', eol))]);
            // Formats the hosted rewriter refuses (PDM 1.15, 2.0–2.7) have
            // nothing to restore.
            if hosted(&input, &[urllib3_dep()], None) == input {
                continue;
            }
            let label = format!("{} {eol:?}", path.display());
            assert_pypi_round_trip(&label, &input, &[urllib3_dep()], None).await;
            ran += 1;
        }
    }
    assert!(ran >= 10, "{ran}");
}

#[tokio::test]
#[serial]
async fn pdm_static_urls_round_trip() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let lock = fixture("pdm-native/2.29.2.lock")
        .replace(
            "strategy = [\"inherit_metadata\"]",
            "strategy = [\"inherit_metadata\", \"static_urls\"]",
        )
        .replace(
            &format!("{{file = \"{URLLIB3_WHEEL}\""),
            &format!("{{url = \"{}\"", pypi_file_url(URLLIB3_WHEEL)),
        )
        .replace(
            &format!("{{file = \"{URLLIB3_SDIST}\""),
            &format!("{{url = \"{}\"", pypi_file_url(URLLIB3_SDIST)),
        );
    // PDM writes a static_urls entry's files in URL order (sdist first here).
    let wheel_line = format!(
        "    {{url = \"{}\", hash = \"sha256:{URLLIB3_WHEEL_SHA}\"}},\n",
        pypi_file_url(URLLIB3_WHEEL)
    );
    assert!(lock.contains(&wheel_line), "{lock}");
    let lock =
        lock.replacen(&wheel_line, "", 1)
            .replacen("\n]\n", &format!("\n{wheel_line}]\n"), 1);
    assert!(
        lock.find(URLLIB3_SDIST).unwrap() < lock.find(URLLIB3_WHEEL).unwrap(),
        "{lock}"
    );
    let input = tree(&[("pdm.lock", lock)]);
    assert_pypi_round_trip("pdm static_urls", &input, &[urllib3_dep()], None).await;
}

/// The 2.29.2 fixture as a `static_urls` lock whose files come from
/// `host` (PDM orders them by URL).
fn pdm_static_urls_lock(url_of: impl Fn(&str) -> String) -> String {
    let lock = fixture("pdm-native/2.29.2.lock").replace(
        "strategy = [\"inherit_metadata\"]",
        "strategy = [\"inherit_metadata\", \"static_urls\"]",
    );
    let mut files = [URLLIB3_WHEEL, URLLIB3_SDIST].map(|f| {
        let sha = if f == URLLIB3_WHEEL {
            URLLIB3_WHEEL_SHA
        } else {
            URLLIB3_SDIST_SHA
        };
        format!(
            "    {{url = \"{}\", hash = \"sha256:{sha}\"}},\n",
            url_of(f)
        )
    });
    files.sort();
    let start = lock.find("files = [\n").unwrap() + "files = [\n".len();
    let end = start + lock[start..].find("]\n").unwrap();
    format!("{}{}{}", &lock[..start], files.concat(), &lock[end..])
}

/// #413: a `static_urls` lock records where every file was downloaded
/// from. When the project installs from a private index or mirror, the
/// restore cannot know that index's URLs, and writing PyPI's would make
/// `pdm sync` bypass the mirror (or fail behind a firewall). Refuse, like
/// the uv and Pipenv restores refuse a non-PyPI registry, and leave the
/// hosted lock as it is.
#[tokio::test]
#[serial]
async fn pdm_static_urls_private_index_restore_is_refused() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    const MIRROR: &str = "http://127.0.0.1:18780";
    let mirror_url = |f: &str| format!("{MIRROR}/files/{f}");
    let lock = pdm_static_urls_lock(mirror_url);
    let pyproject = |sources: &str| {
        format!(
            "[project]\nname = \"proj\"\nversion = \"0.1.0\"\nrequires-python = \">=3.8\"\n\
             dependencies = [\"urllib3==1.26.18\"]\n\n[tool.pdm]\ndistribution = false\n{sources}"
        )
    };
    let replaced = pyproject(&format!(
        "\n[[tool.pdm.source]]\nname = \"pypi\"\nurl = \"{MIRROR}/simple\"\nverify_ssl = false\n"
    ));
    let extra = pyproject(&format!(
        "\n[[tool.pdm.source]]\nname = \"private\"\nurl = \"{MIRROR}/simple\"\n"
    ));
    let sibling = lock.replace(
        "\n[[package]]\nname = \"urllib3\"",
        &format!(
            "\n[[package]]\nname = \"idna\"\nversion = \"3.4\"\nsummary = \"x\"\n\
             groups = [\"default\"]\nfiles = [\n    {{url = \"{MIRROR}/files/idna-3.4-py3-none-any.whl\", \
             hash = \"sha256:{}\"}},\n]\n\n[[package]]\nname = \"urllib3\"",
            "a".repeat(64)
        ),
    );
    let cases = [
        // The issue's shape: `[[tool.pdm.source]] name = "pypi"` replaces PyPI.
        (
            "replaced pypi",
            tree(&[
                ("pdm.lock", lock.clone()),
                ("pyproject.toml", replaced.clone()),
            ]),
        ),
        // A supplementary index may have served the package.
        (
            "extra index",
            tree(&[("pdm.lock", lock.clone()), ("pyproject.toml", extra)]),
        ),
        // Project-level `pdm config pypi.url` (pdm.toml).
        (
            "pdm.toml pypi.url",
            tree(&[
                ("pdm.lock", lock.clone()),
                ("pdm.toml", format!("[pypi]\nurl = \"{MIRROR}/simple\"\n")),
            ]),
        ),
        // The legacy `.pdm.toml`, which PDM overlays on `pdm.toml`.
        (
            ".pdm.toml pypi.url",
            tree(&[
                ("pdm.lock", lock.clone()),
                (".pdm.toml", format!("[pypi]\nurl = \"{MIRROR}/simple\"\n")),
                (
                    "pdm.toml",
                    "[pypi]\nurl = \"https://pypi.org/simple\"\n".to_string(),
                ),
            ]),
        ),
        // No config in the project (a user-global `pdm config`), but the
        // lock's other packages show where PDM downloads from.
        ("sibling package urls", tree(&[("pdm.lock", sibling)])),
    ];
    for (label, input) in cases {
        let (why, rewritten, after) =
            pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
        assert!(
            why.contains("static_urls") && why.contains(MIRROR),
            "{label}: {why}"
        );
        assert!(why.contains("pdm.lock"), "{label}: {why}");
        assert_eq!(
            after, rewritten,
            "{label}: the hosted lock is left as it is"
        );
    }

    // Controls. A PyPI-hosted static_urls lock beside a source that names
    // PyPI itself still round-trips.
    let pypi_lock = pdm_static_urls_lock(pypi_file_url);
    let pypi_source =
        pyproject("\n[[tool.pdm.source]]\nname = \"pypi\"\nurl = \"https://pypi.org/simple\"\n");
    let input = tree(&[("pdm.lock", pypi_lock), ("pyproject.toml", pypi_source)]);
    assert_pypi_round_trip(
        "pdm static_urls, PyPI source",
        &input,
        &[urllib3_dep()],
        None,
    )
    .await;
    // A lock without static_urls records file names and hashes only, which
    // a mirror of PyPI serves unchanged.
    let input = tree(&[
        ("pdm.lock", fixture("pdm-native/2.29.2.lock")),
        ("pyproject.toml", replaced),
    ]);
    assert_pypi_round_trip("pdm mirror, file names", &input, &[urllib3_dep()], None).await;
}

#[tokio::test]
#[serial]
async fn pdm_narrowed_lock_with_platform_wheels_is_refused() {
    let wheel = "urllib3-1.26.18-cp311-cp311-manylinux_2_17_x86_64.whl";
    let mut release = urllib3_release();
    release
        .2
        .push((wheel, URLLIB3_WHEEL_SHA, 1, "2023-10-17T17:46:21Z"));
    let (_server, _env) = pypi_mock(&[release]).await;
    let input = tree(&[("pdm.lock", fixture("pdm-native/2.29.2.lock"))]);
    let (why, rewritten, after) =
        pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
    assert!(
        why.contains("not derivable") && why.contains("cross_platform"),
        "{why}"
    );
    assert!(why.contains("git checkout -- pdm.lock"), "{why}");
    assert_eq!(after, rewritten);
    // A cross-platform lock records every file, whatever its tags.
    let input = tree(&[("pdm.lock", fixture("pdm-native/2.11.2.lock"))]);
    let rewritten = hosted(&input, &[urllib3_dep()], None);
    let (after, statuses) = restore_tree(&rewritten, &RestoreOptions::default()).await;
    assert_eq!(statuses[0].1, PinStatus::Restored);
    assert!(after["pdm.lock"].contains(wheel));
}

/// serde_json's 2-space pretty output re-indented to Pipenv's 4 spaces.
fn reindent4(text: &str) -> String {
    text.lines()
        .map(|l| {
            let n = l.len() - l.trim_start().len();
            format!("{}{}", " ".repeat(n * 2), l.trim_start())
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
#[serial]
async fn pipfile_lock_fixture_and_every_category_round_trip() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let dir = "pipenv/2026.8.0";
    let input = tree(&[
        ("Pipfile.lock", fixture(&format!("{dir}/Pipfile.lock"))),
        ("Pipfile", fixture(&format!("{dir}/Pipfile"))),
    ]);
    assert_pypi_round_trip("pipenv fixture", &input, &[urllib3_dep()], None).await;

    // Several categories (a custom one too), extras, markers, a registry
    // sibling; LF and CRLF.
    let hashes = serde_json::json!([
        format!("sha256:{URLLIB3_WHEEL_SHA}"),
        format!("sha256:{URLLIB3_SDIST_SHA}")
    ]);
    let lock = serde_json::json!({
        "_meta": { "hash": { "sha256": "x" }, "pipfile-spec": 6, "requires": {},
                   "sources": [{ "name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true }] },
        "default": {
            "idna": { "hashes": ["sha256:aaaa"], "index": "pypi", "version": "==3.4" },
            "urllib3": { "extras": ["socks"], "hashes": hashes, "index": "pypi",
                         "markers": "python_version >= '3'", "version": "==1.26.18" }
        },
        "develop": { "urllib3": { "hashes": hashes, "index": "pypi", "version": "==1.26.18" } },
        "tests": { "urllib3": { "hashes": hashes, "index": "pypi", "version": "==1.26.18" } }
    });
    let text = reindent4(&serde_json::to_string_pretty(&lock).unwrap()) + "\n";
    for eol in ["\n", "\r\n"] {
        let input = tree(&[
            ("Pipfile.lock", text.replace('\n', eol)),
            ("Pipfile", "[packages]\nurllib3 = \"*\"\n".into()),
        ]);
        let label = format!("pipenv categories {eol:?}");
        assert_pypi_round_trip(&label, &input, &[urllib3_dep()], None).await;
    }
    // Pipenv 7.x–2017 writes `path` (and, before 2018, no `index`).
    let old = text
        .replace(",\n            \"index\": \"pypi\"", "")
        .replace("\"index\": \"pypi\",\n            ", "");
    assert!(!old.contains("\"index\""), "{old}");
    let input = tree(&[("Pipfile.lock", old), ("Pipfile", "[packages]\n".into())]);
    assert_pypi_round_trip("pipenv 2017", &input, &[urllib3_dep()], Some(11)).await;
}

/// Real `pipenv lock` output for the backtest's `extras` and
/// `marker-excluded` shapes (`scripts/backtest-pipenv.py`), under
/// `tests/fixtures/pipenv-shapes/<release>/<shape>/`. Whether Pipenv
/// records `index` differs by release for the SAME Pipfile — 2018.11.26
/// writes it on both, 2022.12.19 only on the `extras` entry (the
/// marker-excluded one is written without resolving, and its transitive
/// `pysocks` gets none), 2026.8.0 on neither (an inline-table Pipfile entry
/// gets only an explicit `index`) — so the hosted entry keeps Pipenv's
/// `index` and the restore carries it back instead of guessing it. LF and
/// CRLF (the backtest's `crlf` shape) both round-trip byte for byte.
#[tokio::test]
#[serial]
async fn pipfile_lock_real_pipenv_shapes_round_trip_their_index() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let cases = [
        ("2018.11.26", "extras", Some(2018), Some("pypi")),
        ("2018.11.26", "marker-excluded", Some(2018), Some("pypi")),
        ("2022.12.19", "extras", Some(2022), Some("pypi")),
        ("2022.12.19", "marker-excluded", Some(2022), None),
        ("2026.8.0", "extras", Some(2026), None),
        ("2026.8.0", "marker-excluded", Some(2026), None),
    ];
    for (release, shape, major, index) in cases {
        let dir = format!("pipenv-shapes/{release}/{shape}");
        let lock = fixture(&format!("{dir}/Pipfile.lock"));
        let pipfile = fixture(&format!("{dir}/Pipfile"));
        let pristine: serde_json::Value = serde_json::from_str(&lock).unwrap();
        assert_eq!(
            pristine["default"]["urllib3"]
                .get("index")
                .and_then(|v| v.as_str()),
            index,
            "{dir}: fixture drifted from what Pipenv writes"
        );
        for eol in ["\n", "\r\n"] {
            let input = tree(&[
                ("Pipfile.lock", lock.replace('\n', eol)),
                ("Pipfile", pipfile.replace('\n', eol)),
            ]);
            let label = format!("pipenv {release} {shape} {eol:?}");
            // The hosted entry keeps Pipenv's `index` (present or absent)
            // and every other registry-independent key.
            let hosted_lock = hosted(&input, &[urllib3_dep()], major)["Pipfile.lock"].clone();
            let entry: serde_json::Value = serde_json::from_str(&hosted_lock).unwrap();
            let entry = &entry["default"]["urllib3"];
            assert!(
                entry.get("file").is_some() && entry.get("version").is_none(),
                "{label}: {entry}"
            );
            for key in ["index", "markers", "extras"] {
                assert_eq!(
                    entry.get(key),
                    pristine["default"]["urllib3"].get(key),
                    "{label}: {key}"
                );
            }
            assert_pypi_round_trip(&label, &input, &[urllib3_dep()], major).await;
        }
    }
}

/// `pipenv lock` 2023+ over a hosted marker-excluded entry (the backtest's
/// `rollbackAfterRelockRetires` hybrid, measured on 2026.8.0) keeps our
/// `file` reference and writes `version` and the registry `hashes` back
/// around it — no `index`, as for the original entry. `rollback` must turn
/// it back into the pristine registry entry, not add an `index` Pipenv
/// never wrote.
#[tokio::test]
#[serial]
async fn pipfile_lock_marker_excluded_relock_hybrid_restores_the_original() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let dir = "pipenv-shapes/2026.8.0/marker-excluded";
    let lock = fixture(&format!("{dir}/Pipfile.lock"));
    let input = tree(&[
        ("Pipfile.lock", lock.clone()),
        ("Pipfile", fixture(&format!("{dir}/Pipfile"))),
    ]);
    let rewritten = hosted(&input, &[urllib3_dep()], Some(2026));
    let mut relocked: serde_json::Value = serde_json::from_str(&rewritten["Pipfile.lock"]).unwrap();
    let pristine: serde_json::Value = serde_json::from_str(&lock).unwrap();
    let entry = relocked["default"]["urllib3"].as_object_mut().unwrap();
    assert!(
        entry.contains_key("file") && !entry.contains_key("index"),
        "{entry:?}"
    );
    entry.insert(
        "hashes".into(),
        pristine["default"]["urllib3"]["hashes"].clone(),
    );
    entry.insert("version".into(), serde_json::json!("==1.26.18"));
    relocked.sort_all_objects();
    let hybrid = reindent4(&serde_json::to_string_pretty(&relocked).unwrap()) + "\n";
    let mut tree_in = rewritten.clone();
    tree_in.insert("Pipfile.lock".into(), hybrid);
    let (after, statuses) = restore_tree(&tree_in, &RestoreOptions::default()).await;
    assert!(!statuses.is_empty(), "the hybrid is still a hosted pin");
    for (purl, status) in &statuses {
        assert_eq!(*status, PinStatus::Restored, "{purl}");
    }
    assert_eq!(
        after["Pipfile.lock"], lock,
        "the hybrid restores the pristine bytes"
    );
}

#[tokio::test]
#[serial]
async fn pipfile_lock_refusals() {
    let dir = "pipenv/2026.8.0";
    let pipfile = fixture(&format!("{dir}/Pipfile"));
    let lock = fixture(&format!("{dir}/Pipfile.lock"));
    {
        let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
        // Offline: the hashes need PyPI.
        let input = tree(&[("Pipfile.lock", lock.clone()), ("Pipfile", pipfile.clone())]);
        let offline = RestoreOptions {
            offline: true,
            ..Default::default()
        };
        let (why, rewritten, after) = pypi_refusal(&input, &[urllib3_dep()], &offline).await;
        assert!(
            why.contains("offline") && why.contains("git checkout -- Pipfile.lock"),
            "{why}"
        );
        assert_eq!(after, rewritten);
        // A mirror as the only source.
        let mirror = lock.replace("https://pypi.org/simple", "https://mirror.example/simple");
        let input = tree(&[("Pipfile.lock", mirror), ("Pipfile", pipfile.clone())]);
        let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
        assert!(why.contains("is PyPI"), "{why}");
        // The Pipfile routes the package to another index.
        let routed = pipfile.replace(
            "urllib3 = \"==1.26.18\"",
            "urllib3 = { version = \"==1.26.18\", index = \"private\" }",
        );
        let input = tree(&[("Pipfile.lock", lock.clone()), ("Pipfile", routed)]);
        let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
        assert!(why.contains("not PyPI"), "{why}");
    }
    // PyPI does not know the release.
    let (_server, _env) = pypi_mock(&[]).await;
    let input = tree(&[("Pipfile.lock", lock), ("Pipfile", pipfile)]);
    let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
    assert!(why.contains("404"), "{why}");
}

#[tokio::test]
#[serial]
async fn requirements_round_trips_in_both_hash_modes() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    // pip-compile --generate-hashes: continuation lines, `# via` comments.
    let compiled = format!(
        "#\n# pip-compile --generate-hashes\n#\nidna==3.4 \\\n    --hash=sha256:aaaa \\\n    --hash=sha256:bbbb\n    # via foo\nurllib3[socks]==1.26.18 ; python_version >= \"3\" \\\n    --hash=sha256:{URLLIB3_WHEEL_SHA} \\\n    --hash=sha256:{URLLIB3_SDIST_SHA}\n    # via -r requirements.in\n"
    );
    // Single-line hashes, a BOM, indentation, an inline comment, an option.
    let single = format!(
        "\u{feff}idna==3.4 --hash=sha256:aaaa\n  urllib3==1.26.18 --no-binary :none: --hash=sha256:{URLLIB3_WHEEL_SHA} --hash=sha256:{URLLIB3_SDIST_SHA} # keep\n"
    );
    let plain =
        "-i https://pypi.org/simple\nflask==2.0.1\nurllib3[socks]==1.26.18 ; sys_platform == \"linux\" # pinned\n"
            .to_string();
    for (label, text) in [("compiled", compiled), ("single", single), ("plain", plain)] {
        for eol in ["\n", "\r\n"] {
            let input = tree(&[("requirements.txt", text.replace('\n', eol))]);
            let label = format!("requirements {label} {eol:?}");
            assert_pypi_round_trip(&label, &input, &[urllib3_dep()], None).await;
        }
    }
}

#[tokio::test]
#[serial]
async fn requirements_hash_mode_ambiguity_is_refused() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    // A file whose only requirement is the pin is not ambiguous (#410): the
    // hosted line records the mode, and nothing else can conflict with it.
    let input = tree(&[("requirements.txt", "urllib3==1.26.18\n".into())]);
    assert_pypi_round_trip("sole unhashed pin", &input, &[urllib3_dep()], None).await;
    let input = tree(&[(
        "requirements.txt",
        format!("urllib3==1.26.18 --hash=sha256:{URLLIB3_WHEEL_SHA} --hash=sha256:{URLLIB3_SDIST_SHA}\n"),
    )]);
    assert_pypi_round_trip("sole hashed pin", &input, &[urllib3_dep()], None).await;
    let input = tree(&[(
        "requirements.txt",
        "idna==3.4 --hash=sha256:aaaa\nsix==1.16.0\nurllib3==1.26.18\n".into(),
    )]);
    let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
    assert!(why.contains("mixes hashed and unhashed"), "{why}");
    // `--require-hashes` alone settles it.
    let input = tree(&[(
        "requirements.txt",
        format!("--require-hashes\nurllib3==1.26.18 --hash=sha256:{URLLIB3_WHEEL_SHA} --hash=sha256:{URLLIB3_SDIST_SHA}\n"),
    )]);
    assert_pypi_round_trip("require-hashes", &input, &[urllib3_dep()], None).await;
    // Offline needs no lookup without hashes…
    let offline = RestoreOptions {
        offline: true,
        ..Default::default()
    };
    let input = tree(&[(
        "requirements.txt",
        "flask==2.0.1\nurllib3==1.26.18\n".into(),
    )]);
    let rewritten = hosted(&input, &[urllib3_dep()], None);
    let (after, statuses) = restore_tree(&rewritten, &offline).await;
    assert_eq!(statuses[0].1, PinStatus::Restored);
    assert_eq!(after["requirements.txt"], input["requirements.txt"]);
    // …and is refused in hash mode.
    let input = tree(&[(
        "requirements.txt",
        format!(
            "idna==3.4 --hash=sha256:aaaa\nurllib3==1.26.18 --hash=sha256:{URLLIB3_WHEEL_SHA}\n"
        ),
    )]);
    let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &offline).await;
    assert!(why.contains("offline"), "{why}");
}

#[tokio::test]
#[serial]
async fn a_refused_pin_leaves_the_other_pins_restored() {
    // PyPI knows urllib3 only: idna's hashes cannot be re-derived.
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let idna = pypi_dep(
        "idna",
        "3.4",
        "idna-3.4-py3-none-any.whl",
        "44444444-4444-4444-4444-444444444444",
    );
    let input = tree(&[(
        "requirements.txt",
        format!(
            "six==1.16.0 --hash=sha256:aaaa\nidna==3.4 --hash=sha256:bbbb\nurllib3==1.26.18 --hash=sha256:{URLLIB3_WHEEL_SHA} --hash=sha256:{URLLIB3_SDIST_SHA}\n"
        ),
    )]);
    let rewritten = hosted(&input, &[urllib3_dep(), idna], None);
    let (after, statuses) = restore_tree(&rewritten, &RestoreOptions::default()).await;
    let status = |purl: &str| &statuses.iter().find(|(p, _)| p == purl).unwrap().1;
    assert_eq!(*status("pkg:pypi/urllib3@1.26.18"), PinStatus::Restored);
    assert!(matches!(status("pkg:pypi/idna@3.4"), PinStatus::Refused(why) if why.contains("404")));
    let lines: Vec<&str> = after["requirements.txt"].lines().collect();
    assert_eq!(lines[0], "six==1.16.0 --hash=sha256:aaaa");
    assert!(
        lines[1].starts_with("idna @ https://patch.socket.dev/"),
        "{lines:?}"
    );
    assert_eq!(lines[2], input["requirements.txt"].lines().nth(2).unwrap());
}

#[tokio::test]
#[serial]
async fn hatch_round_trips_with_the_direct_reference_permission() {
    let (_server, _env) = pypi_mock(&[]).await;
    let cases = [
        // The permission tables did not exist.
        "[project]\nname = \"x\"\ndependencies = [\"Urllib3[socks]==1.26.18 ; python_version >= '3'\", \"idna\"]\n\n[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n",
        // `[tool.hatch]` existed; extras and environments too.
        "[project]\nname = \"x\"\ndependencies = [\n    \"urllib3==1.26.18\",\n]\n\n[project.optional-dependencies]\nsocks = [\"urllib3[socks]==1.26.18\"]\n\n[tool.hatch.envs.default]\ndependencies = [\"urllib3==1.26.18\"]\n",
        // Environment-only: no permission is written.
        "[project]\nname = \"x\"\ndependencies = []\n\n[tool.hatch.envs.test]\nextra-dependencies = [\"urllib3==1.26.18\"] # pinned\n",
    ];
    for text in cases {
        for eol in ["\n", "\r\n"] {
            let input = tree(&[("pyproject.toml", text.replace('\n', eol))]);
            let label = format!("hatch {text:?} {eol:?}");
            assert_pypi_round_trip(&label, &input, &[urllib3_dep()], None).await;
        }
    }
    // hatch.toml environments and its `[metadata]` permission.
    let input = tree(&[
        ("pyproject.toml", "[project]\nname = \"x\"\ndependencies = [\"urllib3==1.26.18\"]\n".into()),
        ("hatch.toml", "[metadata]\nallow-direct-references = true\n\n[envs.default]\ndependencies = [\"urllib3==1.26.18\"]\n".into()),
    ]);
    let rewritten = hosted(&input, &[urllib3_dep()], None);
    assert!(rewritten["hatch.toml"].contains("allow-direct-references = true"));
    let (after, statuses) = restore_tree(&rewritten, &RestoreOptions::default()).await;
    assert_eq!(statuses[0].1, PinStatus::Restored, "{statuses:?}");
    assert_eq!(after["pyproject.toml"], input["pyproject.toml"]);
    // The permission governs nothing once no direct reference is left.
    assert!(!after["hatch.toml"].contains("allow-direct-references"));
    assert!(after["hatch.toml"].contains("dependencies = [\"urllib3==1.26.18\"]"));
}

// ── uv ───────────────────────────────────────────────────────────────────────

/// A uv.lock (revision 2 artifact shape) holding a registry `idna`, the
/// virtual root `proj` and `urllib3`; `root_deps` / `requires_dist` are the
/// root's `dependencies` and `requires-dist` entries.
fn uv_lock(root_deps: &str, requires_dist: &str, tail: &str) -> String {
    format!(
        "version = 1\nrevision = 2\nrequires-python = \">=3.8\"\n\n\
[[package]]\nname = \"idna\"\nversion = \"3.4\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n\
sdist = {{ url = \"https://files.pythonhosted.org/packages/aa/idna-3.4.tar.gz\", hash = \"sha256:{a}\", size = 183077, upload-time = \"2022-09-14T19:41:00.123Z\" }}\n\
wheels = [\n    {{ url = \"https://files.pythonhosted.org/packages/bb/idna-3.4-py3-none-any.whl\", hash = \"sha256:{b}\", size = 61538, upload-time = \"2022-09-14T19:40:59.1Z\" }},\n]\n\n\
[[package]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\ndependencies = [\n{root_deps}]\n\n\
[package.metadata]\nrequires-dist = [\n{requires_dist}]\n\n\
[[package]]\nname = \"urllib3\"\nversion = \"1.26.18\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n\
sdist = {{ url = \"{sdist_url}\", hash = \"sha256:{URLLIB3_SDIST_SHA}\", size = 305687, upload-time = \"2023-10-17T17:46:24Z\" }}\n\
wheels = [\n    {{ url = \"{wheel_url}\", hash = \"sha256:{URLLIB3_WHEEL_SHA}\", size = 143835, upload-time = \"2023-10-17T17:46:21.184Z\" }},\n]\n\n\
[package.optional-dependencies]\nsocks = [\n    {{ name = \"pysocks\" }},\n]\n{tail}",
        a = "a".repeat(64),
        b = "b".repeat(64),
        sdist_url = pypi_file_url(URLLIB3_SDIST),
        wheel_url = pypi_file_url(URLLIB3_WHEEL),
    )
}

#[tokio::test]
#[serial]
async fn uv_project_locks_round_trip() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    // A direct dependency (extras, a multi-clause specifier whose spelling
    // the idna entry shows), LF and CRLF.
    let lock = uv_lock(
        "    { name = \"idna\" },\n    { name = \"urllib3\", extra = [\"socks\"] },\n",
        "    { name = \"idna\", specifier = \">=3, <4\" },\n    { name = \"urllib3\", extras = [\"socks\"], specifier = \">=1.26, <2\" },\n",
        "",
    );
    let pyproject = "[project]\nname = \"proj\"\nversion = \"0.1.0\"\ndependencies = [\"idna>=3,<4\", \"urllib3[socks] >= 1.26, < 2\"]\n";
    for eol in ["\n", "\r\n"] {
        let input = tree(&[
            ("uv.lock", lock.replace('\n', eol)),
            ("pyproject.toml", pyproject.replace('\n', eol)),
        ]);
        assert_pypi_round_trip(
            &format!("uv direct {eol:?}"),
            &input,
            &[urllib3_dep()],
            None,
        )
        .await;
    }
    // A transitive dependency: the override the rewrite pins in the
    // pyproject and the lock's `[manifest]` both go again.
    let lock = uv_lock(
        "    { name = \"idna\" },\n",
        "    { name = \"idna\", specifier = \">=3\" },\n",
        "",
    );
    let pyproject = "[project]\nname = \"proj\"\nversion = \"0.1.0\"\ndependencies = [\"idna>=3\"]\n\n[tool.uv]\ndev-dependencies = []\n";
    let input = tree(&[("uv.lock", lock), ("pyproject.toml", pyproject.into())]);
    let rewritten = hosted(&input, &[urllib3_dep()], None);
    assert!(rewritten["pyproject.toml"].contains("override-dependencies"));
    assert!(rewritten["uv.lock"].contains("[manifest]"));
    assert_pypi_round_trip("uv transitive", &input, &[urllib3_dep()], None).await;
    // A lock-only checkout, with a dependent's source-qualified reference.
    let lock = uv_lock(
        "    { name = \"idna\" },\n    { name = \"urllib3\", source = { registry = \"https://pypi.org/simple\" } },\n",
        "    { name = \"idna\", specifier = \">=3\" },\n",
        "",
    );
    let input = tree(&[("uv.lock", lock)]);
    assert_pypi_round_trip("uv lock-only", &input, &[urllib3_dep()], None).await;
}

/// The uv.lock of a project whose one dependency is `urllib3`, as `uv lock`
/// writes it: `revision` is the lock's `revision` line (empty before uv
/// 0.6.0) and `time_key` the artifact timestamp key that revision records.
/// No other registry package shows the registry or the artifact fields.
fn uv_single_lock(revision: &str, time_key: Option<&str>) -> String {
    let time = |stamp: &str| match time_key {
        Some(key) => format!(", {key} = \"{stamp}\""),
        None => String::new(),
    };
    format!(
        "version = 1\n{revision}requires-python = \">=3.8\"\n\n\
[[package]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = {{ virtual = \".\" }}\ndependencies = [\n    {{ name = \"urllib3\" }},\n]\n\n\
[package.metadata]\nrequires-dist = [{{ name = \"urllib3\", specifier = \"==1.26.18\" }}]\n\n\
[[package]]\nname = \"urllib3\"\nversion = \"1.26.18\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n\
sdist = {{ url = \"{sdist_url}\", hash = \"sha256:{URLLIB3_SDIST_SHA}\", size = 305687{sdist_time} }}\n\
wheels = [\n    {{ url = \"{wheel_url}\", hash = \"sha256:{URLLIB3_WHEEL_SHA}\", size = 143835{wheel_time} }},\n]\n",
        sdist_url = pypi_file_url(URLLIB3_SDIST),
        wheel_url = pypi_file_url(URLLIB3_WHEEL),
        sdist_time = time("2023-10-17T17:46:24Z"),
        wheel_time = time("2023-10-17T17:46:21.184Z"),
    )
}

const SINGLE_PYPROJECT: &str =
    "[project]\nname = \"proj\"\nversion = \"0.1.0\"\ndependencies = [\"urllib3==1.26.18\"]\n";

/// The artifact fields `uv lock` records at each lock revision, as `(the
/// `revision` line, the timestamp key)`: checked against uv 0.2.35–0.5.31
/// (no revision), 0.6.0–0.6.14 (1), 0.7.0–0.8.0 (2) and 0.8.24–0.11.19 (3).
const UV_REVISIONS: [(&str, Option<&str>); 4] = [
    ("", None),
    ("revision = 1\n", None),
    ("revision = 2\n", Some("upload-time")),
    ("revision = 3\n", Some("upload-time")),
];

/// A project with one dependency: the hosted package is the lock's only
/// registry package, so nothing shows the registry or the artifact fields
/// uv records. The entry comes back in the shape uv writes at the lock's
/// `revision`, on PyPI's default index, byte for byte.
#[tokio::test]
#[serial]
async fn uv_lock_with_no_registry_sibling_round_trips_by_its_revision() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    for (revision, time_key) in UV_REVISIONS {
        for eol in ["\n", "\r\n"] {
            let input = tree(&[
                (
                    "uv.lock",
                    uv_single_lock(revision, time_key).replace('\n', eol),
                ),
                ("pyproject.toml", SINGLE_PYPROJECT.replace('\n', eol)),
            ]);
            assert_pypi_round_trip(
                &format!("uv single {revision:?} {eol:?}"),
                &input,
                &[urllib3_dep()],
                None,
            )
            .await;
        }
    }
    // A lock-only checkout, and a script whose one dependency it is.
    let input = tree(&[(
        "uv.lock",
        uv_single_lock("revision = 3\n", Some("upload-time")),
    )]);
    assert_pypi_round_trip("uv single lock-only", &input, &[urllib3_dep()], None).await;
    let script = "# /// script\n# dependencies = [\"urllib3==1.26.18\"]\n# ///\nprint('hi')\n";
    let lock = uv_single_lock("revision = 3\n", Some("upload-time")).replace(
        "[[package]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\ndependencies = [\n    { name = \"urllib3\" },\n]\n\n[package.metadata]\nrequires-dist = [{ name = \"urllib3\", specifier = \"==1.26.18\" }]\n\n",
        "[manifest]\nrequirements = [{ name = \"urllib3\", specifier = \"==1.26.18\" }]\n\n",
    );
    assert!(!lock.contains("proj"), "{lock}");
    let input = tree(&[("tool.py", script.into()), ("tool.py.lock", lock)]);
    assert_pypi_round_trip("uv single script", &input, &[urllib3_dep()], None).await;
}

/// Every registry package of the lock is hosted (two dependencies, both
/// patched): each is the other's only would-be sibling, and both come back.
#[tokio::test]
#[serial]
async fn uv_lock_whose_registry_packages_are_all_hosted_round_trips() {
    let idna = (
        "idna",
        "3.4",
        vec![
            (
                "https://files.pythonhosted.org/packages/aa/idna-3.4.tar.gz",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                183077,
                "2022-09-14T19:41:00.123000Z",
            ),
            (
                "https://files.pythonhosted.org/packages/bb/idna-3.4-py3-none-any.whl",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                61538,
                "2022-09-14T19:40:59.100000Z",
            ),
        ],
    );
    let (_server, _env) = pypi_mock(&[urllib3_release(), idna]).await;
    let lock = uv_lock(
        "    { name = \"idna\" },\n    { name = \"urllib3\" },\n",
        "    { name = \"idna\", specifier = \"==3.4\" },\n    { name = \"urllib3\", specifier = \"==1.26.18\" },\n",
        "",
    );
    let pyproject = "[project]\nname = \"proj\"\nversion = \"0.1.0\"\ndependencies = [\"idna==3.4\", \"urllib3==1.26.18\"]\n";
    let input = tree(&[("uv.lock", lock), ("pyproject.toml", pyproject.into())]);
    let deps = [
        urllib3_dep(),
        pypi_dep(
            "idna",
            "3.4",
            "idna-3.4-py3-none-any.whl",
            "55555555-5555-5555-5555-555555555555",
        ),
    ];
    let rewritten = hosted(&input, &deps, None);
    assert!(
        !rewritten["uv.lock"].contains("files.pythonhosted.org"),
        "{}",
        rewritten["uv.lock"]
    );
    assert_pypi_round_trip("uv all hosted", &input, &deps, None).await;
}

/// What the no-sibling restore reports, and where it still refuses: a
/// revision whose artifact fields are unknown here, and a package index
/// configured for uv (the registry is then not known to be PyPI's).
#[tokio::test]
#[serial]
async fn uv_lock_with_no_registry_sibling_says_it_was_rebuilt_or_refuses() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let project = |lock: String| {
        tree(&[
            ("uv.lock", lock),
            ("pyproject.toml", SINGLE_PYPROJECT.into()),
        ])
    };
    let default = RestoreOptions::default();

    // The run names the entry, the shape it was rebuilt in and the check.
    let input = project(uv_single_lock("revision = 3\n", Some("upload-time")));
    let rewritten = hosted(&input, &[urllib3_dep()], None);
    let (after, _, warnings) = restore_tree_warnings(&rewritten, &default).await;
    assert_eq!(after, input);
    assert!(
        matches!(warnings.as_slice(), [(code, detail)]
            if *code == "upstream_uv_entry_rebuilt"
                && detail.starts_with("uv.lock: ")
                && detail.contains("urllib3==1.26.18 was rebuilt from PyPI")
                && detail.contains("https://pypi.org/simple")
                && detail.contains("lock revision 3 (`url`, `hash`, `size`, `upload-time`)")
                && detail.contains("`uv lock --check`")),
        "{warnings:?}"
    );
    // A lock with a sibling copies its shape and has nothing to report.
    let lock = uv_lock(
        "    { name = \"idna\" },\n    { name = \"urllib3\" },\n",
        "    { name = \"idna\", specifier = \">=3\" },\n    { name = \"urllib3\", specifier = \"==1.26.18\" },\n",
        "",
    );
    let pyproject = "[project]\nname = \"proj\"\nversion = \"0.1.0\"\ndependencies = [\"idna>=3\", \"urllib3==1.26.18\"]\n";
    let with_sibling = tree(&[("uv.lock", lock), ("pyproject.toml", pyproject.into())]);
    let rewritten = hosted(&with_sibling, &[urllib3_dep()], None);
    let (after, _, warnings) = restore_tree_warnings(&rewritten, &default).await;
    assert_eq!(after, with_sibling);
    assert!(warnings.is_empty(), "{warnings:?}");

    // uv 0.6.15–0.6.17 spell the revision 2 timestamp `upload_time`. With
    // no sibling to show that, the entry takes the spelling every later uv
    // writes (each of them reads both), and the run says so.
    let old = project(uv_single_lock("revision = 2\n", Some("upload_time")));
    let rewritten = hosted(&old, &[urllib3_dep()], None);
    let (after, statuses, warnings) = restore_tree_warnings(&rewritten, &default).await;
    assert!(
        matches!(statuses.as_slice(), [(_, PinStatus::Restored)]),
        "{statuses:?}"
    );
    assert_eq!(
        after,
        project(uv_single_lock("revision = 2\n", Some("upload-time")))
    );
    assert!(
        matches!(warnings.as_slice(), [(_, detail)] if detail.contains("`upload_time`")),
        "{warnings:?}"
    );

    // A newer revision may record fields unknown here.
    let newer = project(uv_single_lock("revision = 4\n", Some("upload-time")));
    let (why, rewritten, after) = pypi_refusal(&newer, &[urllib3_dep()], &default).await;
    assert!(
        why.contains("`revision` (4)")
            && why.contains("(`git checkout -- pyproject.toml uv.lock`)"),
        "{why}"
    );
    assert_eq!(after, rewritten, "a refused pin must change nothing");

    // A configured index: the project's own, a settings file's, the
    // environment's.
    let mirror = "https://mirror.example/simple";
    let (why, _, _) = pypi_refusal_after(&input, &[urllib3_dep()], &default, |files| {
        let pyproject = format!(
            "{}\n[[tool.uv.index]]\nurl = \"{mirror}\"\ndefault = true\n",
            files["pyproject.toml"]
        );
        files.insert("pyproject.toml".into(), pyproject);
    })
    .await;
    assert!(
        why.contains("pyproject.toml sets uv `index`") && why.contains("not derivable"),
        "{why}"
    );
    let (why, _, _) = pypi_refusal_after(&input, &[urllib3_dep()], &default, |files| {
        files.insert("uv.toml".into(), format!("index-url = \"{mirror}\"\n"));
    })
    .await;
    assert!(why.contains("uv.toml sets uv `index-url`"), "{why}");
    let _index = EnvGuard::set("UV_DEFAULT_INDEX", mirror);
    let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &default).await;
    assert!(why.contains("`UV_DEFAULT_INDEX` is set"), "{why}");
}

/// A refused uv pin's remedy names every file the hosted rewrite edited:
/// the paired `pyproject.toml` (or script) carries the pin's
/// `[tool.uv.sources]` URL, and checking out the lock alone would leave it.
#[tokio::test]
#[serial]
async fn uv_refusal_remedy_names_the_paired_metadata() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let lock = uv_lock(
        "    { name = \"idna\" },\n    { name = \"urllib3\" },\n",
        "    { name = \"idna\", specifier = \">=3\" },\n    { name = \"urllib3\", specifier = \"==1.26.18\" },\n",
        "",
    );
    let pyproject = "[project]\nname = \"proj\"\nversion = \"0.1.0\"\ndependencies = [\"idna>=3\", \"urllib3==1.26.18\"]\n";
    let input = tree(&[
        ("uv.lock", lock.clone()),
        ("pyproject.toml", pyproject.into()),
    ]);
    let (why, rewritten, after) = pypi_refusal(&input, &[urllib3_dep()], &offline()).await;
    assert!(
        why.contains("(`git checkout -- pyproject.toml uv.lock`)"),
        "{why}"
    );
    assert_eq!(after, rewritten, "a refused pin must change nothing");
    // A lock-only checkout has no paired file to restore.
    let input = tree(&[("uv.lock", lock)]);
    let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &offline()).await;
    assert!(why.contains("(`git checkout -- uv.lock`)"), "{why}");
    // A script lock pairs with its script.
    let script =
        "# /// script\n# dependencies = [\"idna>=3\", \"urllib3==1.26.18\"]\n# ///\nprint('hi')\n";
    let lock = uv_lock("", "", "\n[manifest]\nrequirements = [\n    { name = \"idna\", specifier = \">=3\" },\n    { name = \"urllib3\", specifier = \"==1.26.18\" },\n]\n")
        .replace(
            "[[package]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\ndependencies = [\n]\n\n[package.metadata]\nrequires-dist = [\n]\n\n",
            "",
        );
    let input = tree(&[("tool.py", script.into()), ("tool.py.lock", lock)]);
    let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &offline()).await;
    assert!(
        why.contains("(`git checkout -- tool.py tool.py.lock`)"),
        "{why}"
    );
}

#[tokio::test]
#[serial]
async fn uv_script_lock_round_trips() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let script = "#!/usr/bin/env python3\n# /// script\n# dependencies = [\"idna>=3\", \"urllib3==1.26.18\"]\n# ///\nprint('hi')\n";
    let lock = uv_lock("", "", "\n[manifest]\nrequirements = [\n    { name = \"idna\", specifier = \">=3\" },\n    { name = \"urllib3\", specifier = \"==1.26.18\" },\n]\n")
        .replace(
            "[[package]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\ndependencies = [\n]\n\n[package.metadata]\nrequires-dist = [\n]\n\n",
            "",
        );
    assert!(!lock.contains("proj"), "{lock}");
    let input = tree(&[("tool.py", script.into()), ("tool.py.lock", lock)]);
    assert_pypi_round_trip("uv script", &input, &[urllib3_dep()], None).await;
}

/// uv 0.6.15–0.6.17 lock revision 2 spells the artifact timestamp
/// `upload_time` (#788): the unwind re-derives the entry in that spelling
/// instead of refusing the key, for project and script locks alike.
#[tokio::test]
#[serial]
async fn uv_underscore_upload_time_locks_round_trip() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let lock = uv_lock(
        "    { name = \"idna\" },\n    { name = \"urllib3\" },\n",
        "    { name = \"idna\", specifier = \">=3\" },\n    { name = \"urllib3\", specifier = \"==1.26.18\" },\n",
        "",
    )
    .replace("upload-time", "upload_time");
    assert!(!lock.contains("upload-time"), "{lock}");
    let pyproject = "[project]\nname = \"proj\"\nversion = \"0.1.0\"\ndependencies = [\"idna>=3\", \"urllib3==1.26.18\"]\n";
    for eol in ["\n", "\r\n"] {
        let input = tree(&[
            ("uv.lock", lock.replace('\n', eol)),
            ("pyproject.toml", pyproject.replace('\n', eol)),
        ]);
        assert_pypi_round_trip(
            &format!("uv 0.6.17 project {eol:?}"),
            &input,
            &[urllib3_dep()],
            None,
        )
        .await;
    }
    let script = "#!/usr/bin/env python3\n# /// script\n# dependencies = [\"idna>=3\", \"urllib3==1.26.18\"]\n# ///\nprint('hi')\n";
    let lock = uv_lock("", "", "\n[manifest]\nrequirements = [\n    { name = \"idna\", specifier = \">=3\" },\n    { name = \"urllib3\", specifier = \"==1.26.18\" },\n]\n")
        .replace(
            "[[package]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\ndependencies = [\n]\n\n[package.metadata]\nrequires-dist = [\n]\n\n",
            "",
        )
        .replace("upload-time", "upload_time");
    assert!(
        !lock.contains("proj") && !lock.contains("upload-time"),
        "{lock}"
    );
    let input = tree(&[("tool.py", script.into()), ("tool.py.lock", lock)]);
    assert_pypi_round_trip("uv 0.6.17 script", &input, &[urllib3_dep()], None).await;
}

// ── uv 0.2 `[[distribution]]` locks ──────────────────────────────────────────

const DATEUTIL_UUID: &str = "44444444-4444-4444-4444-444444444444";
const DATEUTIL_WHEEL: &str = "python_dateutil-2.9.0.post0-py2.py3-none-any.whl";

/// The real `uv lock` output in `tests/fixtures/upstream/uv-0.2/`: the
/// sub-table grammar (uv 0.1.45, 0.2.5), string sources with inline
/// artifacts (0.2.15 with source-qualified dependency tables, 0.2.16 with
/// bare ones) and inline sources (0.2.18, which writes an `sdist` before
/// inline `dependencies`, and 0.2.34, which writes it after them).
const UV_02_LOCKS: [&str; 6] = ["0.1.45", "0.2.5", "0.2.15", "0.2.16", "0.2.18", "0.2.34"];

/// A uv 0.2 fixture project: its `uv.lock` and `pyproject.toml`.
fn uv_02_project(version: &str) -> BTreeMap<String, String> {
    let file = |name: &str| fixture(&format!("upstream/uv-0.2/{version}/{name}"));
    tree(&[
        ("uv.lock", file("uv.lock")),
        ("pyproject.toml", file("pyproject.toml")),
    ])
}

fn dateutil_dep() -> DepOverride {
    pypi_dep(
        "python-dateutil",
        "2.9.0.post0",
        DATEUTIL_WHEEL,
        DATEUTIL_UUID,
    )
}

/// A mock PyPI serving the files the uv 0.2 fixtures pin for urllib3 and
/// python-dateutil, at their real URLs.
async fn uv_02_pypi() -> (MockServer, EnvGuard) {
    pypi_mock(&[
        (
            "urllib3",
            "1.26.18",
            vec![
                (
                    "https://files.pythonhosted.org/packages/b0/53/aa91e163dcfd1e5b82d8a890ecf13314e3e149c05270cc644581f77f17fd/urllib3-1.26.18-py2.py3-none-any.whl",
                    URLLIB3_WHEEL_SHA,
                    143835,
                    "2023-10-17T17:46:21.184066Z",
                ),
                (
                    "https://files.pythonhosted.org/packages/0c/39/64487bf07df2ed854cc06078c27c0d0abc59bd27b32232876e403c333a08/urllib3-1.26.18.tar.gz",
                    URLLIB3_SDIST_SHA,
                    305687,
                    "2023-10-17T17:46:24.000000Z",
                ),
            ],
        ),
        (
            "python-dateutil",
            "2.9.0.post0",
            vec![
                (
                    "https://files.pythonhosted.org/packages/66/c0/0c8b6ad9f17a802ee498c46e004a0eb49bc148f2fd230864601a86dcf6db/python-dateutil-2.9.0.post0.tar.gz",
                    "37dd54208da7e1cd875388217d5e00ebd4179249f90fb72437e91a35459a0ad3",
                    342432,
                    "2024-03-01T18:46:02.000000Z",
                ),
                (
                    "https://files.pythonhosted.org/packages/ec/57/56b9bcc3c9c6a792fcbaf139543cee77261f3651ca9da0c93f5c1221264b/python_dateutil-2.9.0.post0-py2.py3-none-any.whl",
                    "a8b2bc7bffae282281c8140a97d3aa9c14da0b136dfe83f850eea9a5f7470427",
                    229892,
                    "2024-03-01T18:46:03.000000Z",
                ),
            ],
        ),
    ])
    .await
}

/// The hosted rewrite's warnings for `input`.
fn hosted_warnings(
    input: &BTreeMap<String, String>,
    deps: &[DepOverride],
) -> Vec<(String, String)> {
    rewrite_registry_redirect_with_pipenv_version(input, deps, &BTreeMap::new(), None, false)
        .warnings
        .into_iter()
        .map(|w| (w.code, w.detail))
        .collect()
}

/// Whatever the hosted rewrite writes into a real uv 0.2 lock, in each of
/// its grammars, the unwind restores byte for byte: the source in the
/// entry's spelling, the artifacts in the entry's grammar (sub-tables in
/// uv's order, an `sdist` placed beside inline `dependencies` as the
/// lock's other registry packages show), dependents' references, and the
/// paired pyproject's `[tool.uv.sources]`.
#[tokio::test]
#[serial]
async fn uv_distribution_locks_round_trip() {
    let (_server, _env) = uv_02_pypi().await;
    for version in UV_02_LOCKS {
        let project = uv_02_project(version);
        for deps in [vec![urllib3_dep()], vec![urllib3_dep(), dateutil_dep()]] {
            let label = format!("uv {version} {} pins", deps.len());
            assert_eq!(hosted_warnings(&project, &deps), vec![], "{label}");
            let rewritten = hosted(&project, &deps, None);
            assert!(
                !rewritten["uv.lock"].contains("files.pythonhosted.org/packages/b0/53")
                    && rewritten["uv.lock"].contains("patch.socket.dev"),
                "{label}: the hosted rewrite did not wire urllib3:\n{}",
                rewritten["uv.lock"]
            );
            for eol in ["\n", "\r\n"] {
                let input = project
                    .iter()
                    .map(|(k, v)| (k.clone(), v.replace('\n', eol)))
                    .collect();
                assert_pypi_round_trip(&format!("{label} {eol:?}"), &input, &deps, None).await;
            }
            let lock_only = tree(&[("uv.lock", project["uv.lock"].clone())]);
            assert_pypi_round_trip(&format!("{label} lock-only"), &lock_only, &deps, None).await;
        }
    }
}

/// The entry `name` of a uv 0.2 lock, cut out with its sub-tables.
fn without_distribution(lock: &str, name: &str) -> String {
    let start = lock
        .find(&format!("[[distribution]]\nname = \"{name}\""))
        .unwrap();
    let end = lock[start + 1..]
        .find("\n[[distribution]]\n")
        .map_or(lock.len(), |i| start + 2 + i);
    format!("{}{}", &lock[..start], &lock[end..])
}

/// uv 0.2.18–0.2.22 write an entry's `sdist` before its inline
/// `dependencies`, 0.2.23–0.2.34 after them. When no other registry entry
/// carries both, the rewrite refuses an entry the unwind could not place
/// its `sdist` in, and the unwind refuses an entry an earlier release
/// wired that way; the rest of the lock is still handled.
#[tokio::test]
#[serial]
async fn uv_distribution_sdist_order_without_evidence_is_refused() {
    let (_server, _env) = uv_02_pypi().await;
    for version in ["0.2.18", "0.2.34"] {
        // isodate is the only other registry entry with both.
        let mut project = uv_02_project(version);
        let lock = without_distribution(&project["uv.lock"], "isodate");
        project.insert("uv.lock".into(), lock);
        let deps = [urllib3_dep(), dateutil_dep()];
        let warnings = hosted_warnings(&project, &deps);
        assert!(
            matches!(warnings.as_slice(), [(code, detail)]
                if code == "redirect_uv_lock_unsupported"
                    && detail.contains("python-dateutil==2.9.0.post0")
                    && detail.contains("0.2.23")),
            "uv {version}: {warnings:?}"
        );
        let rewritten = hosted(&project, &deps, None);
        assert!(rewritten["uv.lock"].contains("files.pythonhosted.org/packages/66/c0"));
        assert!(!rewritten["uv.lock"].contains("files.pythonhosted.org/packages/b0/53"));

        // A lock wired before the refusal existed.
        let full = uv_02_project(version);
        let mut wired = hosted(&full, &deps, None);
        let lock = without_distribution(&wired["uv.lock"], "isodate");
        wired.insert("uv.lock".into(), lock);
        let (after, statuses) = restore_tree(&wired, &RestoreOptions::default()).await;
        let status = |purl: &str| {
            statuses
                .iter()
                .find(|(p, _)| p.contains(purl))
                .map(|(_, s)| s.clone())
                .unwrap()
        };
        assert_eq!(status("urllib3"), PinStatus::Restored, "uv {version}");
        assert!(
            matches!(status("python-dateutil"), PinStatus::Refused(why) if why.contains("not derivable")),
            "uv {version}: {statuses:?}"
        );
        assert!(after["uv.lock"].contains("files.pythonhosted.org/packages/b0/53"));
        assert!(after["uv.lock"].contains(&format!("/{DATEUTIL_UUID}/")));
    }
}

/// Both directions read an entry's grammar off the entry itself before
/// any sibling: an entry with sub-table artifacts and a string source in a
/// lock whose first registry package is inline in both comes back as it
/// was, not in the first package's shape.
#[tokio::test]
#[serial]
async fn uv_distribution_entry_grammar_wins_over_the_first_sibling() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let lock = format!(
        "version = 1\n\n\
[[distribution]]\nname = \"idna\"\nversion = \"3.4\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\n\
wheels = [{{ url = \"https://files.pythonhosted.org/packages/bb/idna-3.4-py3-none-any.whl\", hash = \"sha256:{b}\" }}]\n\n\
[[distribution]]\nname = \"urllib3\"\nversion = \"1.26.18\"\nsource = \"registry+https://pypi.org/simple\"\n\n\
[distribution.sdist]\nurl = \"{sdist}\"\nhash = \"sha256:{URLLIB3_SDIST_SHA}\"\n\n\
[[distribution.wheel]]\nurl = \"{wheel}\"\nhash = \"sha256:{URLLIB3_WHEEL_SHA}\"\n",
        b = "b".repeat(64),
        sdist = pypi_file_url(URLLIB3_SDIST),
        wheel = pypi_file_url(URLLIB3_WHEEL),
    );
    let input = tree(&[("uv.lock", lock)]);
    let rewritten = hosted(&input, &[urllib3_dep()], None);
    assert!(
        rewritten["uv.lock"].contains("[[distribution.wheel]]")
            && rewritten["uv.lock"].contains("source = \"direct+"),
        "{}",
        rewritten["uv.lock"]
    );
    assert_pypi_round_trip("entry grammar", &input, &[urllib3_dep()], None).await;
}

/// uv 0.2.12–0.2.27 apply an `exclude-newer` cutoff from the project's or
/// the user's settings, or `UV_EXCLUDE_NEWER`, without recording it in the
/// lock, and 0.2.28–0.2.33 record it at the lock's top level: which release
/// files the lock kept is then not derivable. The rewrite refuses a lock
/// whose project sets one; the unwind refuses on any of them. uv ≤ 0.2.5
/// (the sub-table grammar) apply no cutoff, so those locks round-trip.
#[tokio::test]
#[serial]
async fn uv_distribution_exclude_newer_is_refused() {
    let (_server, _env) = uv_02_pypi().await;
    let cutoff = "\n[tool.uv]\nexclude-newer = \"2024-06-01T00:00:00Z\"\n";
    for version in ["0.2.15", "0.2.34"] {
        let mut project = uv_02_project(version);
        let pyproject = project["pyproject.toml"].clone() + cutoff;
        project.insert("pyproject.toml".into(), pyproject);
        let warnings = hosted_warnings(&project, &[urllib3_dep()]);
        assert!(
            matches!(warnings.as_slice(), [(code, detail)]
                if code == "redirect_uv_lock_unsupported" && detail.contains("exclude-newer")),
            "uv {version}: {warnings:?}"
        );
        assert_eq!(hosted(&project, &[urllib3_dep()], None), project);

        // The same cutoff from the settings file above the root (uv reads
        // it, and so does the unwind), or recorded in the lock itself.
        let plain = uv_02_project(version);
        let mut ancestor = plain.clone();
        ancestor.insert(
            socket_patch_core::patch::redirect::UV_ANCESTOR_CONFIG_KEY.into(),
            "../uv.toml\nexclude-newer = \"2024-06-01\"\n".into(),
        );
        let mut recorded = plain.clone();
        recorded.insert(
            "uv.lock".into(),
            plain["uv.lock"].replacen(
                "requires-python = \">=3.9\"\n",
                "requires-python = \">=3.9\"\nexclude-newer = \"2024-06-01 00:00:00 UTC\"\n",
                1,
            ),
        );
        for (label, input) in [("ancestor", &ancestor), ("recorded", &recorded)] {
            let warnings = hosted_warnings(input, &[urllib3_dep()]);
            assert!(
                warnings
                    .iter()
                    .any(|(code, detail)| code == "redirect_uv_lock_unsupported"
                        && detail.contains("exclude-newer")),
                "uv {version} {label}: {warnings:?}"
            );
            assert_eq!(&hosted(input, &[urllib3_dep()], None), input, "{label}");
        }

        // Pins wired before the setting appeared.
        let project = uv_02_project(version);
        let opts = RestoreOptions::default();
        let (why, _, after) = pypi_refusal_after(&project, &[urllib3_dep()], &opts, |files| {
            files.insert("uv.toml".into(), "exclude-newer = \"2024-06-01\"\n".into());
        })
        .await;
        assert!(why.contains("uv.toml sets uv `exclude-newer`"), "{why}");
        assert!(after["uv.lock"].contains(&format!("/{PYPI_UUID}/")));
        let (why, _, _) = pypi_refusal_after(&project, &[urllib3_dep()], &opts, |files| {
            let lock = files["uv.lock"].replacen(
                "requires-python = \">=3.9\"\n",
                "requires-python = \">=3.9\"\nexclude-newer = \"2024-06-01 00:00:00 UTC\"\n",
                1,
            );
            files.insert("uv.lock".into(), lock);
        })
        .await;
        assert!(why.contains("the lock's `exclude-newer` option"), "{why}");
        let _cutoff = EnvGuard::set("UV_EXCLUDE_NEWER", "2024-06-01T00:00:00Z");
        let (why, _, _) = pypi_refusal(&project, &[urllib3_dep()], &opts).await;
        assert!(why.contains("`UV_EXCLUDE_NEWER` is set"), "{why}");
    }
    let mut project = uv_02_project("0.2.5");
    let pyproject = project["pyproject.toml"].clone() + cutoff;
    project.insert("pyproject.toml".into(), pyproject);
    assert_pypi_round_trip("uv 0.2.5 exclude-newer", &project, &[urllib3_dep()], None).await;
}

/// A hosted entry whose source was respelled as a `[distribution.source]`
/// table (which uv never writes, but reads) is restored in that spelling.
#[tokio::test]
#[serial]
async fn uv_distribution_source_table_is_restored() {
    let (_server, _env) = uv_02_pypi().await;
    let project = tree(&[("uv.lock", uv_02_project("0.2.34")["uv.lock"].clone())]);
    let mut wired = hosted(&project, &[urllib3_dep()], None);
    let lock = &wired["uv.lock"];
    // urllib3 is the lock's last entry.
    let start = lock.rfind("source = { url = ").unwrap();
    let end = start + lock[start..].find('\n').unwrap() + 1;
    let url = lock[start..end].split('"').nth(1).unwrap().to_string();
    let lock = format!(
        "{}{}\n[distribution.source]\nurl = \"{url}\"\n",
        &lock[..start],
        &lock[end..]
    );
    wired.insert("uv.lock".into(), lock);
    let (after, statuses) = restore_tree(&wired, &RestoreOptions::default()).await;
    assert_eq!(statuses.len(), 1, "{statuses:?}");
    assert_eq!(statuses[0].1, PinStatus::Restored);
    let want = project["uv.lock"].replacen(
        "source = { registry = \"https://pypi.org/simple\" }\nsdist = { url = \"https://files.pythonhosted.org/packages/0c/39",
        "sdist = { url = \"https://files.pythonhosted.org/packages/0c/39",
        1,
    ) + "\n[distribution.source]\nregistry = \"https://pypi.org/simple\"\n";
    assert_eq!(after["uv.lock"], want);
}

#[tokio::test]
#[serial]
async fn pylock_round_trips() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let lock = format!(
        "lock-version = \"1.0\"\ncreated-by = \"uv\"\nrequires-python = \">=3.8\"\n\n\
[[packages]]\nname = \"idna\"\nversion = \"3.4\"\nindex = \"https://pypi.org/simple\"\n\
sdist = {{ url = \"https://files.pythonhosted.org/packages/aa/idna-3.4.tar.gz\", upload-time = 2022-09-14T19:41:00.123Z, size = 183077, hashes = {{ sha256 = \"{a}\" }} }}\n\
wheels = [{{ url = \"https://files.pythonhosted.org/packages/bb/idna-3.4-py3-none-any.whl\", upload-time = 2022-09-14T19:40:59.1Z, size = 61538, hashes = {{ sha256 = \"{b}\" }} }}]\n\n\
[[packages]]\nname = \"urllib3\"\nversion = \"1.26.18\"\nindex = \"https://pypi.org/simple\"\n\
sdist = {{ url = \"{sdist_url}\", upload-time = 2023-10-17T17:46:24Z, size = 305687, hashes = {{ sha256 = \"{URLLIB3_SDIST_SHA}\" }} }}\n\
wheels = [{{ url = \"{wheel_url}\", upload-time = 2023-10-17T17:46:21.184Z, size = 143835, hashes = {{ sha256 = \"{URLLIB3_WHEEL_SHA}\" }} }}]\n",
        a = "a".repeat(64),
        b = "b".repeat(64),
        sdist_url = pypi_file_url(URLLIB3_SDIST),
        wheel_url = pypi_file_url(URLLIB3_WHEEL),
    );
    let input = tree(&[("pylock.toml", lock)]);
    assert_pypi_round_trip("pylock", &input, &[urllib3_dep()], None).await;
}

/// A pylock as uv writes it: whole-second `upload-time`s (PyPI reports
/// microseconds), with (`uv export`) or without (`uv pip compile`) an
/// `index` on each registry package.
fn uv_pylock(index: bool) -> String {
    let index = if index {
        "index = \"https://pypi.org/simple\"\n"
    } else {
        ""
    };
    format!(
        "# This file was autogenerated by uv via the following command:\n\
#    uv pip compile --format pylock.toml req.in -o pylock.toml\n\
lock-version = \"1.0\"\ncreated-by = \"uv\"\nrequires-python = \">=3.8\"\n\n\
[[packages]]\nname = \"idna\"\nversion = \"3.7\"\n{index}\
sdist = {{ url = \"https://files.pythonhosted.org/packages/21/ed/idna-3.7.tar.gz\", upload-time = 2024-04-11T03:34:43Z, size = 189575, hashes = {{ sha256 = \"{a}\" }} }}\n\
wheels = [{{ url = \"https://files.pythonhosted.org/packages/e5/3e/idna-3.7-py3-none-any.whl\", upload-time = 2024-04-11T03:34:41Z, size = 66836, hashes = {{ sha256 = \"{b}\" }} }}]\n\n\
[[packages]]\nname = \"urllib3\"\nversion = \"1.26.18\"\n{index}\
sdist = {{ url = \"{sdist_url}\", upload-time = 2023-10-17T17:46:24Z, size = 305687, hashes = {{ sha256 = \"{URLLIB3_SDIST_SHA}\" }} }}\n\
wheels = [{{ url = \"{wheel_url}\", upload-time = 2023-10-17T17:46:21Z, size = 143835, hashes = {{ sha256 = \"{URLLIB3_WHEEL_SHA}\" }} }}]\n",
        a = "a".repeat(64),
        b = "b".repeat(64),
        sdist_url = pypi_file_url(URLLIB3_SDIST),
        wheel_url = pypi_file_url(URLLIB3_WHEEL),
    )
}

/// #407: `uv pip compile --format pylock.toml` records no `index`; its
/// PyPI-file siblings still show the registry, and the restore writes none.
#[tokio::test]
#[serial]
async fn pylock_without_index_round_trips() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let lock = uv_pylock(false);
    assert!(!lock.contains("index"));
    for eol in ["\n", "\r\n"] {
        let input = tree(&[("pylock.toml", lock.replace('\n', eol))]);
        assert_pypi_round_trip(
            &format!("pip compile {eol:?}"),
            &input,
            &[urllib3_dep()],
            None,
        )
        .await;
    }
    // A sibling whose files come from another host is not PyPI.
    let mirror = lock.replace(
        "https://files.pythonhosted.org/packages/21/ed/",
        "https://mirror.example.com/packages/21/ed/",
    );
    let input = tree(&[("pylock.toml", mirror)]);
    let (why, _, after) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
    assert!(
        after["pylock.toml"].contains("patch.socket.dev"),
        "the pin stays wired"
    );
    assert!(why.contains("not PyPI"), "{why}");
}

/// #408: uv writes pylock `upload-time` in whole seconds, so the restored
/// entry does too (uv.lock keeps milliseconds).
#[tokio::test]
#[serial]
async fn pylock_whole_second_upload_times_round_trip() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let input = tree(&[("pylock.toml", uv_pylock(true))]);
    assert_pypi_round_trip("uv export pylock", &input, &[urllib3_dep()], None).await;
}

/// #1613: since uv 0.9.16, `uv pip compile --format pylock.toml` applies
/// `--no-build` / `--only-binary` / `--no-binary` (and the `exclude-newer`
/// cutoffs) to the files it records, so a filter that reaches the patched
/// package makes the entry's files not re-derivable from PyPI. The command
/// line in uv's header and the uv settings `uv pip` reads beside the lock
/// show the filter; one that names another package, or that only changes
/// how sdists are built, restores byte for byte.
#[tokio::test]
#[serial]
async fn pip_compile_pylock_build_filters_refuse_the_filtered_entry() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let header = "#    uv pip compile --format pylock.toml req.in -o pylock.toml\n";
    let with_flags = |flags: &str| {
        uv_pylock(false).replace(
            header,
            &format!("#    uv pip compile --format pylock.toml req.in{flags} -o pylock.toml\n"),
        )
    };
    assert!(with_flags(" --no-build").contains("--no-build"));
    for flags in [
        " --no-build",
        " --only-binary urllib3",
        " --only-binary=:all:",
        " --no-binary urllib3",
        " --no-binary=idna,urllib3",
        " --no-binary Urllib3",
        " --exclude-newer 2024-01-01",
        " --exclude-newer-package urllib3=2023-10-17T17:46:22Z",
        // Exempting another package leaves the global cutoff on urllib3.
        " --exclude-newer 2024-01-01 --exclude-newer-package idna=false",
    ] {
        let (why, rewritten, after) = if flags.contains("--no-binary") {
            // The hosted rewrite refuses these (#1603): wire the lock, then
            // filter it.
            let input = tree(&[("pylock.toml", uv_pylock(false))]);
            let filter = |tree: &mut BTreeMap<String, String>| {
                let lock = tree.get_mut("pylock.toml").unwrap();
                *lock = lock.replace(
                    header,
                    &format!(
                        "#    uv pip compile --format pylock.toml req.in{flags} -o pylock.toml\n"
                    ),
                );
                assert!(lock.contains(flags), "{lock}");
            };
            pypi_refusal_after(&input, &[urllib3_dep()], &RestoreOptions::default(), filter).await
        } else {
            let input = tree(&[("pylock.toml", with_flags(flags))]);
            pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await
        };
        assert_eq!(
            after, rewritten,
            "{flags}: a refused pin leaves the lock hosted"
        );
        assert!(why.contains("pylock.toml"), "{flags}: {why}");
        let flag = flags.trim().split([' ', '=']).next().unwrap();
        assert!(why.contains(flag), "{flags}: {why}");
    }
    for flags in [
        " --no-binary idna",
        " --only-binary :none:",
        " --no-build-isolation",
        " --exclude-newer-package idna=2023-01-01T00:00:00Z",
        " --exclude-newer-package urllib3=false",
        " --exclude-newer false",
        " --exclude-newer=false",
        // A `false` per-package cutoff exempts urllib3 from the global one.
        " --exclude-newer 2024-01-01 --exclude-newer-package urllib3=false",
        " --exclude-newer=2024-01-01 --exclude-newer-package=urllib3=false",
    ] {
        let input = tree(&[("pylock.toml", with_flags(flags))]);
        assert_pypi_round_trip(flags, &input, &[urllib3_dep()], None).await;
    }

    // uv's settings files: a `uv.toml` (top level or `[pip]`), else a
    // pyproject's `[tool.uv]` / `[tool.uv.pip]`.
    let plain = uv_pylock(false);
    for (rel, settings) in [
        ("uv.toml", "[pip]\nno-build = true\n"),
        ("uv.toml", "only-binary = [\"urllib3\"]\n"),
        (
            "pyproject.toml",
            "[project]\nname = \"p\"\nversion = \"0\"\n\n[tool.uv]\nno-binary-package = [\"urllib3\"]\n",
        ),
        (
            "pyproject.toml",
            "[project]\nname = \"p\"\nversion = \"0\"\n\n[tool.uv.pip]\nexclude-newer = \"2024-01-01T00:00:00Z\"\n",
        ),
    ] {
        let (why, _, after) = if settings.contains("no-binary") {
            // The hosted rewrite refuses this (#1603): wire the lock, then
            // add the setting.
            let input = tree(&[("pylock.toml", plain.clone())]);
            let filter = |tree: &mut BTreeMap<String, String>| {
                tree.insert(rel.to_string(), settings.to_string());
            };
            pypi_refusal_after(&input, &[urllib3_dep()], &RestoreOptions::default(), filter).await
        } else {
            let input = tree(&[("pylock.toml", plain.clone()), (rel, settings.to_string())]);
            pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await
        };
        assert!(after["pylock.toml"].contains("patch.socket.dev"), "{rel}");
        assert!(why.contains(rel), "{rel}: {why}");
    }
    for (rel, settings) in [
        ("uv.toml", "no-build-isolation = true\n"),
        ("uv.toml", "[pip]\nno-binary = [\"idna\"]\n"),
        // `uv pip` reads `[pip]` over the top level.
        ("uv.toml", "no-build = true\n\n[pip]\nno-build = false\n"),
        // A `false` per-package cutoff exempts urllib3 from the global one.
        (
            "uv.toml",
            "exclude-newer = \"2024-01-01T00:00:00Z\"\n\n[exclude-newer-package]\nurllib3 = false\n",
        ),
        // uv passes over a pyproject that does not parse.
        ("pyproject.toml", "[project\n"),
        // A pyproject without `[tool.uv]` sets nothing.
        (
            "pyproject.toml",
            "[project]\nname = \"p\"\nversion = \"0\"\n",
        ),
    ] {
        let input = tree(&[("pylock.toml", plain.clone()), (rel, settings.to_string())]);
        assert_pypi_round_trip(rel, &input, &[urllib3_dep()], None).await;
    }
    let input = tree(&[
        ("pylock.toml", plain.clone()),
        ("uv.toml", "offline = false\n".to_string()),
        (
            "pyproject.toml",
            "[project]\nname = \"p\"\nversion = \"0\"\n\n[tool.uv]\nno-build = true\n".to_string(),
        ),
    ]);
    assert_pypi_round_trip("uv.toml over pyproject", &input, &[urllib3_dep()], None).await;
    // `--no-config` read no settings file; `--config-file` read one the
    // lock does not name.
    let no_build = ("uv.toml", "no-build = true\n".to_string());
    let input = tree(&[
        ("pylock.toml", with_flags(" --no-config")),
        no_build.clone(),
    ]);
    assert_pypi_round_trip("--no-config", &input, &[urllib3_dep()], None).await;
    // uv records global options before `pip` or before `compile`.
    for command in [
        "uv --native-tls pip compile --format pylock.toml req.in --no-build",
        "uv --offline pip --quiet compile --format pylock.toml req.in --no-build",
    ] {
        let lock = uv_pylock(false).replace(header, &format!("#    {command}\n"));
        let input = tree(&[("pylock.toml", lock)]);
        let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
        assert!(why.contains("--no-build"), "{command}: {why}");
    }
    let lock = uv_pylock(false).replace(header, "#    uv --no-config pip compile req.in\n");
    let input = tree(&[("pylock.toml", lock), no_build.clone()]);
    assert_pypi_round_trip("global --no-config", &input, &[urllib3_dep()], None).await;
    let input = tree(&[("pylock.toml", with_flags(" --config-file ci/uv.toml"))]);
    let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
    assert!(why.contains("--config-file"), "{why}");
    // uv's environment is not in the header: a cutoff or settings file
    // set in the restoring environment refuses.
    for (var, value, expect) in [
        (
            "UV_EXCLUDE_NEWER",
            "2023-01-01T00:00:00Z",
            "UV_EXCLUDE_NEWER",
        ),
        ("UV_CONFIG_FILE", "ci/uv.toml", "UV_CONFIG_FILE"),
    ] {
        let _env = EnvGuard::set(var, value);
        let input = tree(&[("pylock.toml", uv_pylock(false))]);
        let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
        assert!(why.contains(expect), "{why}");
    }
    // A `false` per-package cutoff on the command line exempts urllib3
    // from `UV_EXCLUDE_NEWER`.
    let _env = EnvGuard::set("UV_EXCLUDE_NEWER", "2023-01-01T00:00:00Z");
    let input = tree(&[(
        "pylock.toml",
        with_flags(" --exclude-newer-package urllib3=false"),
    )]);
    assert_pypi_round_trip("UV_EXCLUDE_NEWER exempt", &input, &[urllib3_dep()], None).await;
    drop(_env);
    // Empty is unset, and `false` turns the cutoff off.
    for value in ["", "false"] {
        let _env = EnvGuard::set("UV_EXCLUDE_NEWER", value);
        let input = tree(&[("pylock.toml", uv_pylock(false))]);
        assert_pypi_round_trip("UV_EXCLUDE_NEWER off", &input, &[urllib3_dep()], None).await;
    }
    // With no uv command line recorded (`--no-header`, or a header that
    // `UV_CUSTOM_COMPILE_COMMAND` replaced) the flags cannot be ruled out.
    let comment = "# This file was autogenerated by uv via the following command:\n";
    for lock in [
        uv_pylock(false).replace(comment, "").replace(header, ""),
        uv_pylock(false).replace(header, "#    make lock\n"),
        uv_pylock(false).replace(header, "#    uv run poe lock\n"),
    ] {
        let input = tree(&[("pylock.toml", lock)]);
        let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
        assert!(why.contains("does not record"), "{why}");
    }

    // `uv export --format pylock.toml` records every file whatever the
    // filters (it carries an `index`), so its restore is unaffected.
    let input = tree(&[
        (
            "pylock.toml",
            uv_pylock(true).replace(
                header,
                "#    uv export --format pylock.toml --no-build -o pylock.toml\n",
            ),
        ),
        ("uv.toml", "no-build = true\n".to_string()),
    ]);
    assert_pypi_round_trip("uv export", &input, &[urllib3_dep()], None).await;
}

/// A pylock as `pip lock` writes it (#804): PEP 751's array-of-tables
/// spelling (`[[packages.wheels]]` with a `[packages.wheels.hashes]`
/// sub-table), no `index`, and only the one artifact pip selected.
/// `urllib3` is the entry under test: `wheel` picks the artifact pip
/// recorded for it.
fn pip_pylock(wheel: bool) -> String {
    let urllib3 = if wheel {
        format!(
            "[[packages.wheels]]\nname = \"{URLLIB3_WHEEL}\"\nurl = \"{}\"\n\n\
[packages.wheels.hashes]\nsha256 = \"{URLLIB3_WHEEL_SHA}\"\n",
            pypi_file_url(URLLIB3_WHEEL)
        )
    } else {
        format!(
            "[packages.sdist]\nname = \"{URLLIB3_SDIST}\"\nurl = \"{}\"\n\n\
[packages.sdist.hashes]\nsha256 = \"{URLLIB3_SDIST_SHA}\"\n",
            pypi_file_url(URLLIB3_SDIST)
        )
    };
    format!(
        "lock-version = \"1.0\"\ncreated-by = \"pip\"\n\n\
[[packages]]\nname = \"idna\"\nversion = \"3.7\"\n\n\
[[packages.wheels]]\nname = \"idna-3.7-py3-none-any.whl\"\n\
url = \"https://files.pythonhosted.org/packages/e5/3e/idna-3.7-py3-none-any.whl\"\n\n\
[packages.wheels.hashes]\nsha256 = \"{a}\"\n\n\
[[packages]]\nname = \"urllib3\"\nversion = \"1.26.18\"\n\n{urllib3}",
        a = "a".repeat(64),
    )
}

/// #804: `pip lock`'s `[[packages.wheels]]` siblings show the registry,
/// and the restore writes back the one artifact pip recorded, in pip's
/// spelling, byte for byte.
#[tokio::test]
#[serial]
async fn pip_pylock_round_trips() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let lock = pip_pylock(true);
    for eol in ["\n", "\r\n"] {
        let input = tree(&[("pylock.toml", lock.replace('\n', eol))]);
        assert_pypi_round_trip(&format!("pip lock {eol:?}"), &input, &[urllib3_dep()], None).await;
    }
}

/// #804: a release with no wheel is recorded by pip as a
/// `[packages.sdist]` table, and restored as one.
#[tokio::test]
#[serial]
async fn pip_pylock_sdist_only_release_round_trips() {
    let (name, version, files) = urllib3_release();
    let sdist_only = files.into_iter().filter(|f| f.0 == URLLIB3_SDIST).collect();
    let (_server, _env) = pypi_mock(&[(name, version, sdist_only)]).await;
    let input = tree(&[("pylock.toml", pip_pylock(false))]);
    let dep = pypi_dep("urllib3", "1.26.18", URLLIB3_WHEEL, PYPI_UUID);
    assert_pypi_round_trip("pip lock sdist", &input, &[dep], None).await;
}

/// #804: which of several pure-Python wheels pip selected depends on the
/// interpreter that ran `pip lock`, so it is refused, with the pin left
/// wired, rather than guessed.
#[tokio::test]
#[serial]
async fn pip_pylock_with_several_wheels_is_refused() {
    let (name, version, mut files) = urllib3_release();
    files.push((
        "urllib3-1.26.18-1-py3-none-any.whl",
        URLLIB3_WHEEL_SHA,
        143835,
        "2023-10-17T17:46:22.000000Z",
    ));
    let (_server, _env) = pypi_mock(&[(name, version, files)]).await;
    let input = tree(&[("pylock.toml", pip_pylock(true))]);
    let (why, _, after) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
    assert!(
        after["pylock.toml"].contains("patch.socket.dev"),
        "the pin stays wired"
    );
    assert!(why.contains("pip"), "{why}");
    assert!(!why.contains("uv release"), "{why}");
}

/// Native uv 0.11.19 gives these two different declarations the same
/// `extra == 'x'` marker. Once hosted URLs replace their specifiers, their
/// provenance is ambiguous: refusing must retain both files byte for byte.
#[tokio::test]
#[serial]
async fn uv_explicit_extra_collision_refuses_without_writing() {
    let pyproject = include_str!("fixtures/upstream/uv-explicit-extra/pyproject.toml");
    let lock = include_str!("fixtures/upstream/uv-explicit-extra/uv.lock");
    let wheel = "six-1.16.0-py2.py3-none-any.whl";
    let dep = pypi_dep("six", "1.16.0", wheel, PYPI_UUID);
    let (_server, _env) = pypi_mock(&[(
        "six",
        "1.16.0",
        vec![
            (
                wheel,
                "8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254",
                11053,
                "2021-05-05T14:18:17.237Z",
            ),
            (
                "six-1.16.0.tar.gz",
                "1e61c37477a1626458e36f7b1d82aa5c9b094fa4802892072e49de9c60c4c926",
                34041,
                "2021-05-05T14:18:18.379Z",
            ),
        ],
    )])
    .await;
    for own_marker in ["extra == 'x'", "'x' == extra"] {
        let pyproject = pyproject.replace("extra == 'x'", own_marker);
        for eol in ["\n", "\r\n"] {
            let input = tree(&[
                ("uv.lock", lock.replace('\n', eol)),
                ("pyproject.toml", pyproject.replace('\n', eol)),
            ]);
            for dry_run in [false, true] {
                println!("uv extra-marker refusal: {own_marker:?}, eol={eol:?}, dry_run={dry_run}");
                let (why, rewritten, after) = pypi_refusal(
                    &input,
                    std::slice::from_ref(&dep),
                    &RestoreOptions {
                        dry_run,
                        ..Default::default()
                    },
                )
                .await;
                assert!(why.contains("different specifiers"), "{why}");
                assert!(
                    why.contains("git checkout -- pyproject.toml uv.lock"),
                    "{why}"
                );
                assert!(rewritten["uv.lock"].contains("patch.socket.dev"));
                assert!(rewritten["pyproject.toml"].contains("patch.socket.dev"));
                assert_eq!(
                    after, rewritten,
                    "refused unwind changed files ({eol:?}, dry_run={dry_run})"
                );
            }
        }
    }
}

#[tokio::test]
#[serial]
async fn uv_refusals() {
    let direct = uv_lock(
        "    { name = \"idna\" },\n    { name = \"urllib3\" },\n",
        "    { name = \"idna\", specifier = \">=3\" },\n    { name = \"urllib3\", specifier = \">=1.26, <2\" },\n",
        "",
    );
    let pyproject = "[project]\nname = \"proj\"\nversion = \"0.1.0\"\ndependencies = [\"idna>=3\", \"urllib3>=1.26,<2\"]\n";
    {
        let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
        // No other entry shows how this uv joins specifier clauses.
        let input = tree(&[
            ("uv.lock", direct.clone()),
            ("pyproject.toml", pyproject.into()),
        ]);
        let (why, rewritten, after) =
            pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
        assert!(why.contains("multi-clause"), "{why}");
        assert!(
            why.contains("git checkout -- pyproject.toml uv.lock"),
            "{why}"
        );
        assert_eq!(after, rewritten, "a refused pin leaves every file hosted");
        // Another registry than PyPI.
        let mirror = direct.replace("https://pypi.org/simple", "https://mirror.example/simple");
        let input = tree(&[("uv.lock", mirror)]);
        let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
        assert!(why.contains("not PyPI"), "{why}");
        // Several registries.
        let mixed = direct.replace(
            "[[package]]\nname = \"proj\"",
            "[[package]]\nname = \"six\"\nversion = \"1.16.0\"\nsource = { registry = \"https://mirror.example/simple\" }\n\n[[package]]\nname = \"proj\"",
        );
        let input = tree(&[("uv.lock", mixed)]);
        let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
        assert!(why.contains("several registries"), "{why}");
        // `exclude-newer` filters files by upload time.
        let newer = direct.replace(
            "requires-python = \">=3.8\"\n",
            "requires-python = \">=3.8\"\n\n[options]\nexclude-newer = \"2024-01-01T00:00:00Z\"\n",
        );
        // The hosted rewrite refuses to wire such a lock; one wired before
        // the cutoff was recorded comes back to the restore.
        let input = tree(&[("uv.lock", newer.clone())]);
        assert_eq!(hosted(&input, &[urllib3_dep()], None), input);
        let input = tree(&[("uv.lock", direct.clone())]);
        let (why, _, _) = pypi_refusal_after(
            &input,
            &[urllib3_dep()],
            &RestoreOptions::default(),
            |files| {
                let lock = files["uv.lock"].replacen(
                    "requires-python = \">=3.8\"\n",
                    "requires-python = \">=3.8\"\n\n[options]\nexclude-newer = \"2024-01-01T00:00:00Z\"\n",
                    1,
                );
                files.insert("uv.lock".into(), lock);
            },
        )
        .await;
        assert!(why.contains("exclude-newer"), "{why}");
        // Offline.
        let input = tree(&[("uv.lock", direct.clone())]);
        let offline = RestoreOptions {
            offline: true,
            ..Default::default()
        };
        let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &offline).await;
        assert!(why.contains("offline"), "{why}");
    }
    // A release with interpreter-specific wheels.
    let mut release = urllib3_release();
    release.2.push((
        "urllib3-1.26.18-cp311-cp311-win_amd64.whl",
        URLLIB3_WHEEL_SHA,
        1,
        "2023-10-17T17:46:21Z",
    ));
    let (_server, _env) = pypi_mock(&[release]).await;
    let input = tree(&[("uv.lock", direct)]);
    let (why, _, _) = pypi_refusal(&input, &[urllib3_dep()], &RestoreOptions::default()).await;
    assert!(why.contains("interpreter-specific wheels"), "{why}");
}

/// #1604: uv 0.12+ applies a per-package `exclude-newer-package` cutoff to
/// each file, and records it as `[options.exclude-newer-package]`. A cutoff
/// on the patched package makes its files not re-derivable, in project and
/// script locks alike; one on another package, or `false` (no cutoff),
/// restores byte for byte.
#[tokio::test]
#[serial]
async fn uv_exclude_newer_package_refuses_only_its_package() {
    let (_server, _env) = pypi_mock(&[urllib3_release()]).await;
    let with_options = |lock: String, options: &str| {
        lock.replacen(
            "requires-python = \">=3.8\"\n",
            &format!("requires-python = \">=3.8\"\n\n[options]\n\n{options}"),
            1,
        )
    };
    let direct = uv_lock(
        "    { name = \"idna\" },\n    { name = \"urllib3\" },\n",
        "    { name = \"idna\", specifier = \">=3\" },\n    { name = \"urllib3\", specifier = \"==1.26.18\" },\n",
        "",
    );
    let pyproject = "[project]\nname = \"proj\"\nversion = \"0.1.0\"\ndependencies = [\"idna>=3\", \"urllib3==1.26.18\"]\n";
    let script = "#!/usr/bin/env python3\n# /// script\n# dependencies = [\"idna>=3\", \"urllib3==1.26.18\"]\n# ///\nprint('hi')\n";
    let script_lock = uv_lock("", "", "\n[manifest]\nrequirements = [\n    { name = \"idna\", specifier = \">=3\" },\n    { name = \"urllib3\", specifier = \"==1.26.18\" },\n]\n")
        .replace(
            "[[package]]\nname = \"proj\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\ndependencies = [\n]\n\n[package.metadata]\nrequires-dist = [\n]\n\n",
            "",
        );
    let lanes = [
        ("uv.lock", direct, Some(("pyproject.toml", pyproject))),
        ("tool.py.lock", script_lock, Some(("tool.py", script))),
    ];
    for (rel, lock, meta) in &lanes {
        let input_with = |options: &str| {
            let mut files = vec![(*rel, with_options(lock.clone(), options))];
            files.extend(meta.map(|(m, text)| (m, text.to_string())));
            tree(&files)
        };
        for options in [
            "[options.exclude-newer-package]\nurllib3 = \"2023-10-17T17:46:22Z\"\n",
            "[options.exclude-newer-package]\nidna = false\nurllib3 = \"2023-10-17T17:46:22Z\"\n",
            "exclude-newer-span = \"P7D\"\n",
            // Exempting another package leaves the global cutoff on urllib3.
            "exclude-newer = \"2024-01-01T00:00:00Z\"\n\n[options.exclude-newer-package]\nidna = false\n",
        ] {
            // The hosted rewrite refuses to wire it; a pin wired before
            // the cutoff was recorded comes back to the restore.
            let input = input_with(options);
            assert_eq!(
                hosted(&input, &[urllib3_dep()], None),
                input,
                "{rel} {options}"
            );
            let (why, rewritten, after) = pypi_refusal_after(
                &input_with(""),
                &[urllib3_dep()],
                &RestoreOptions::default(),
                |files| {
                    let lock = files[*rel].replacen(
                        "[options]\n\n",
                        &format!("[options]\n\n{options}"),
                        1,
                    );
                    files.insert(rel.to_string(), lock);
                },
            )
            .await;
            assert_eq!(after, rewritten, "{rel} {options}: the lock stays hosted");
            assert!(why.contains("exclude-newer"), "{rel} {options}: {why}");
        }
        for options in [
            "[options.exclude-newer-package]\nidna = \"2022-01-01T00:00:00Z\"\n",
            "[options.exclude-newer-package]\nurllib3 = false\n",
            // A `false` cutoff exempts urllib3 from the global one.
            "exclude-newer = \"2024-01-01T00:00:00Z\"\n\n[options.exclude-newer-package]\nUrllib3 = false\n",
        ] {
            let input = input_with(options);
            assert_pypi_round_trip(&format!("{rel} {options}"), &input, &[urllib3_dep()], None)
                .await;
        }
    }
}

/// Serve each override's npm version document with the slot-[2] integrity
/// its `input/` vlt-lock.json node records.
async fn vlt_mock(case: &Case) -> MockServer {
    let server = MockServer::start().await;
    let lock: serde_json::Value = case
        .input
        .get("vlt-lock.json")
        .and_then(|t| serde_json::from_str(t).ok())
        .unwrap_or_default();
    let empty = serde_json::Map::new();
    let nodes = lock["nodes"].as_object().unwrap_or(&empty);
    for o in &case.overrides {
        let name = match o["namespace"].as_str() {
            Some(ns) if !ns.is_empty() => format!("{ns}/{}", o["name"].as_str().unwrap()),
            _ => o["name"].as_str().unwrap().to_string(),
        };
        let version = o["version"].as_str().unwrap();
        let integrity = nodes.iter().find_map(|(id, tuple)| {
            (tuple[1].as_str() == Some(name.as_str()) && id.contains(&format!("@{version}")))
                .then(|| tuple[2].as_str().map(str::to_string))
                .flatten()
        });
        let leaf = name.rsplit('/').next().unwrap();
        let mut dist = serde_json::json!({
            "tarball": format!("https://registry.npmjs.org/{name}/-/{leaf}-{version}.tgz"),
        });
        if let Some(integrity) = integrity {
            dist["integrity"] = integrity.into();
        }
        Mock::given(method("GET"))
            .and(path(format!("/{}/{version}", name.replace('/', "%2f"))))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "name": name, "version": version, "dist": dist }),
            ))
            .mount(&server)
            .await;
    }
    server
}

#[tokio::test]
#[serial]
async fn vlt_goldens_round_trip() {
    // sibling-package-lock-vlt-installed, sibling-refused-in-vlt: vlt-lock.json
    // refused a package whose package-lock.json entry the rewrite still
    // pinned; with vlt-lock.json upstream that pin is not live wiring, so
    // discovery (rightly) reports no pin to restore there.
    let not_invertible = [
        "sibling-package-lock-vlt-installed",
        "sibling-refused-in-vlt",
    ];
    let mut ran = 0;
    for case in load("npm/vlt") {
        let name = case.dir.file_name().unwrap().to_string_lossy().into_owned();
        if not_invertible.contains(&name.as_str()) {
            continue;
        }
        let server = vlt_mock(&case).await;
        let _env = EnvGuard::set("SOCKET_NPM_REGISTRY", server.uri());
        let (after, statuses) = run_case(&case).await;
        assert_round_trip(&case, &after, &statuses);
        ran += 1;
    }
    assert!(ran > 0);
}

#[tokio::test]
#[serial]
async fn maven_goldens_round_trip() {
    // mvn-config-merge, maven4-launcher-line-conflict: `.mvn/maven.config`
    // existed, so whether the appended resolver lines were the user's is
    // not derivable; they stay (warned).
    // no-suffix-fallback: a same-GAV repository is tied to no artifact, so
    // discovery reports no pin to restore.
    // self-closed-repositories / self-closed-depmgmt: the rewriter expanded
    // the user's `<x/>` to hold its entry; the restore removes the entry and
    // leaves the equivalent empty `<x></x>` (asserted in the upstream
    // maven unit tests).
    // repository-filter-conflict: like mvn-config-merge, `.mvn/maven.config`
    // existed (it configures Maven's prefix filter), so the trusted-checksums
    // lines stay.
    let not_invertible = [
        "mvn-config-merge",
        "maven4-launcher-line-conflict",
        "no-suffix-fallback",
        "repository-filter-conflict",
        "self-closed-repositories",
        "self-closed-depmgmt",
    ];
    let mut ran = 0;
    for case in load("maven/pom") {
        let name = case.dir.file_name().unwrap().to_string_lossy().into_owned();
        if not_invertible.contains(&name.as_str()) {
            continue;
        }
        let (after, statuses) = run_case(&case).await;
        assert_round_trip(&case, &after, &statuses);
        ran += 1;
    }
    assert!(ran > 0);
}

#[tokio::test]
#[serial]
async fn maven_config_merge_keeps_the_resolver_lines() {
    let case = load("maven/pom")
        .into_iter()
        .find(|c| c.dir.ends_with("mvn-config-merge"))
        .unwrap();
    let (after, statuses) = run_case(&case).await;
    assert!(
        matches!(statuses[..], [(_, PinStatus::Restored)]),
        "{statuses:?}"
    );
    for rel in ["pom.xml", ".mvn/checksums/checksums.sha256"] {
        assert_eq!(after.get(rel), case.input.get(rel), "{rel}");
    }
    // The trusted-checksums lines stay: whether they were the user's is not
    // recorded. The repository filter's two go, with its file: they name a
    // directory only hosted mode uses.
    let kept: String = case.expected[".mvn/maven.config"]
        .lines()
        .filter(|line| !line.contains("remoteRepositoryFilter"))
        .map(|line| format!("{line}\n"))
        .collect();
    assert_ne!(kept, case.expected[".mvn/maven.config"]);
    assert_eq!(after.get(".mvn/maven.config"), Some(&kept));
    assert!(
        !after
            .keys()
            .any(|rel| rel.starts_with(".mvn/socket-patch/")),
        "{:?}",
        after.keys()
    );
}

/// A deterministic repository-signed `.nupkg` for `id@version` and its
/// NuGet content hash (the signature excluded, so: the hash of the same
/// archive without the signature entry, #624).
fn signed_nupkg(id: &str, version: &str) -> (Vec<u8>, String) {
    use std::io::Write as _;
    let build = |signed: bool| {
        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts =
            zip::write::SimpleFileOptions::default().last_modified_time(zip::DateTime::default());
        zw.start_file(format!("{id}.nuspec"), opts).unwrap();
        write!(
            zw,
            "<package><metadata><id>{id}</id><version>{version}</version></metadata></package>"
        )
        .unwrap();
        if signed {
            zw.start_file(".signature.p7s", opts).unwrap();
            zw.write_all(b"repository-signature").unwrap();
        }
        zw.finish().unwrap().into_inner()
    };
    let unsigned = build(false);
    let hash = {
        use base64::Engine as _;
        use sha2::Digest as _;
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(&unsigned))
    };
    (build(true), hash)
}

/// Serve nuget.org's flat-container `.nupkg` for every package the
/// `input/` lock pins, and re-key the case's locks to that package's
/// content hash.
async fn nuget_mock(case: &mut Case) -> MockServer {
    let server = MockServer::start().await;
    let lock: serde_json::Value =
        serde_json::from_str(case.input.get("packages.lock.json").unwrap()).unwrap();
    for fw in lock["dependencies"].as_object().unwrap().values() {
        for (id, entry) in fw.as_object().unwrap() {
            let (id, version) = (id.to_lowercase(), entry["resolved"].as_str().unwrap());
            let (bytes, hash) = signed_nupkg(&id, version);
            Mock::given(method("GET"))
                .and(path(format!(
                    "/v3-flatcontainer/{id}/{version}/{id}.{version}.nupkg"
                )))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes))
                .mount(&server)
                .await;
            let original = entry["contentHash"].as_str().unwrap();
            for files in [&mut case.input, &mut case.expected] {
                for text in files.values_mut() {
                    *text = text.replace(original, &hash);
                }
            }
        }
    }
    server
}

/// The NuGet cases that do not round-trip byte for byte, and why.
const NUGET_NOT_INVERTIBLE: [&str; 3] = [
    // The rewriter seeded a nuget.org source into a source-less config,
    // which reads exactly like a user's own nuget.org source (`basic`); it
    // stays.
    "empty-sources",
    "empty-sources-selfclosing",
    // Two feeds serve every package once the Socket mapping is gone, so the
    // original contentHash's feed is ambiguous: refused.
    "no-preexisting-mapping",
];

#[tokio::test]
#[serial]
async fn nuget_goldens_round_trip() {
    let mut ran = 0;
    for case in load("nuget/packages-lock") {
        let name = case.dir.file_name().unwrap().to_string_lossy().into_owned();
        if NUGET_NOT_INVERTIBLE.contains(&name.as_str()) {
            continue;
        }
        let mut case = case;
        let server = nuget_mock(&mut case).await;
        let _env = EnvGuard::set("SOCKET_NUGET_URL", server.uri());
        let (after, statuses) = run_case(&case).await;
        assert_round_trip(&case, &after, &statuses);
        ran += 1;
    }
    assert!(ran > 0);
}

#[tokio::test]
#[serial]
async fn nuget_non_invertible_goldens_restore_or_refuse_as_documented() {
    for name in NUGET_NOT_INVERTIBLE {
        let case = load("nuget/packages-lock")
            .into_iter()
            .find(|c| c.dir.ends_with(name))
            .unwrap();
        let mut case = case;
        let server = nuget_mock(&mut case).await;
        let _env = EnvGuard::set("SOCKET_NUGET_URL", server.uri());
        let (after, statuses) = run_case(&case).await;
        let [(_, status)] = &statuses[..] else {
            panic!("{name}: {statuses:?}");
        };
        if name == "no-preexisting-mapping" {
            let PinStatus::Refused(why) = status else {
                panic!("{name}: {status:?}");
            };
            assert!(
                why.contains("corp-feed") && why.contains("git checkout"),
                "{why}"
            );
            assert_eq!(after, case.expected, "{name}: a refusal changes nothing");
        } else {
            assert_eq!(*status, PinStatus::Restored, "{name}");
            assert_eq!(
                after.get("packages.lock.json"),
                case.input.get("packages.lock.json")
            );
            let config = &after["nuget.config"];
            assert!(!config.contains("socket-patch") && !config.contains("packageSourceMapping"));
        }
    }
}

/// #363: yarn 1 fetches a git-pattern block with git from its `resolved`,
/// so restoring a registry tarball there would still fail every install.
/// Handed such a pin directly (discovery already refuses to attribute it),
/// the restorer refuses it and leaves the lock byte-identical, with no
/// registry lookup.
#[tokio::test]
#[serial]
async fn yarn_classic_git_pattern_pin_is_refused() {
    let uuid = "55555555-5555-4555-8555-555555555555";
    let lock = format!(
        "# yarn lockfile v1\n\n\n\"left-pad@git+https://github.com/stevemao/left-pad.git#v1.3.0\":\n  \
         version \"1.3.0\"\n  \
         resolved \"https://patch.socket.dev/patch/npm/left-pad/1.3.0/66666666-6666-4666-8666-666666666666/{uuid}/left-pad-1.3.0.tgz\"\n  \
         integrity sha512-PATCHEDpatched==\n"
    );
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("yarn.lock"), &lock).unwrap();
    let pin = HostedPin {
        purl: "pkg:npm/left-pad@1.3.0".into(),
        uuid: uuid.into(),
        files: vec!["yarn.lock".into()],
    };
    let outcome = restore_upstream(tmp.path(), &[pin], &RestoreOptions::default()).await;
    assert!(outcome.flush_error.is_none(), "{:?}", outcome.flush_error);
    match &outcome.pins[..] {
        [p] => match &p.status {
            PinStatus::Refused(why) => assert!(why.contains("installs from git"), "{why}"),
            other => panic!("expected a refusal, got {other:?}"),
        },
        other => panic!("one pin expected: {other:?}"),
    }
    assert_eq!(
        fs::read_to_string(tmp.path().join("yarn.lock")).unwrap(),
        lock
    );
}

//! Real-bundler capstone e2e for `socket-patch vendor` — the gem
//! committability proof on the HOST toolchain (the docker twin is
//! `docker_e2e_vendor_gem.rs`; this suite adds coverage on developer/CI
//! hosts that carry a modern bundler).
//!
//! Drives the REAL bundler (network used for fixture setup only):
//!   1. `bundle install` a Gemfile pinning `rack "~> 3.1"` into a
//!      project-local `vendor/bundle` (private `.bundle/config`, ambient
//!      `BUNDLE_*` scrubbed).
//!   2. Hand-stage a `.socket/` manifest + blob whose before/after Git-blob
//!      hashes are computed from the ACTUAL installed bytes (the marker
//!      reopens `module Rack` with a probe constant so the patch is
//!      observable at `require` time).
//!   3. `socket-patch vendor --json --offline` — assert the vendored gem dir
//!      (patched bytes + materialized stub `rack.gemspec`) and the MANDATORY
//!      pair edit: the Gemfile line gains the exact pin + `path:`, the lock
//!      gains the canonical PATH section (before GEM) and the
//!      `rack (= <ver>)!` DEPENDENCIES pin.
//!   4. **VEX (vendored) leg**: `socket-patch vex` attests the patch against
//!      the committed gem dir with the `(vendored)` impact marker.
//!   5. **Fresh-checkout proof**: ONLY the committable files (Gemfile,
//!      Gemfile.lock, `.socket/`, `.bundle/`) travel to a new dir;
//!      `BUNDLE_FROZEN=true bundle install` exits 0 with a byte-stable lock,
//!      and `bundle exec ruby -e 'require "rack"'` resolves the probe
//!      constant FROM the vendored path.
//!   6. Idempotency: a re-vendor leaves both files byte-identical.
//!   7. **Revert proof**: `vendor --revert` byte-restores BOTH halves of the
//!      pair edit and removes `.socket/vendor/` entirely.
//!
//! The `get <uuid> --mode vendored` twin (v3.6) drives the same
//! fresh-checkout committability proof through get's per-advisory selector:
//! the patch record comes from a wiremock `view/{uuid}` (real hashes of the
//! ACTUAL installed bytes + inline `blobContent`), `--vendor-source build`
//! keeps the artifact build local, and the result must match a plain
//! `vendor` run by construction — `.socket/vendor/` artifact + ledger (a
//! detached entry) + the mandatory Gemfile/lock pair edit, with NO manifest
//! and NO `.socket/blobs`
//! (get's vendored download phase holds content in memory).
//!
//! MANIFEST-LESS VEX (every capstone, `vendored_manifestless_vex_matrix`,
//! on the fresh checkout after its frozen install): manifest deleted →
//! `vex --offline` attests `(vendored)` from the lock's PATH wiring + the
//! vendor ledger; both ledgers deleted → still attested from the lock +
//! the patch API (and by the embedded `apply --vex` / `vendor --vex`,
//! which touch nothing); `--offline` without ledgers → `record_unavailable`
//! with zero requests; lock-only revert (Gemfile keeps `path:`) →
//! `vendor_unwired` until the real bundler re-wires the PATH section on the
//! next unfrozen install (a frozen one refuses the pair), after which it is
//! attested again; full registry revert (ledgers + artifact kept) →
//! `vendor_unwired`, also under `--no-verify`.
//!
//! PLATFORM GEMS (`gem_vendor_platform_gems_fresh_checkout_bundle_install_and_revert`,
//! bundler >= 2.3): a gem the real bundler locks as precompiled platform
//! gems, from a local source that publishes it that way, is vendored as the
//! patch service's prebuilt platform gem of every locked platform; the
//! fresh checkout loads the patched file from the tree of the platform it
//! runs on, with no request to the service.
//!
//! VERSION MATRIX: every capstone runs on bundler 1.17 → 4.x (verified
//! 1.17.3, 2.0.2 … 2.7.2, 4.0.15, 4.0.21 — the pair edit's PATH +
//! `(= v)!` shape installs frozen on all of them). Select with `PATH` and
//! name it in `SOCKET_PATCH_BUNDLER_E2E_VERSION`; `…_REQUIRED=1` turns a
//! missing toolchain into a failure (`common/bundler_e2e.rs`).
//!
//! Skips (with a println) when `bundle`/`ruby` are missing (unless
//! required) or when the fixture install cannot reach rubygems.org; every
//! assertion after that is hard.

#[path = "common/mod.rs"]
mod common;
use common::{binary, git_sha256, hermetic, hermetic_command, parse_json_envelope};

#[path = "prebuilt_common/mod.rs"]
mod prebuilt_common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "common/bundler_e2e.rs"]
mod bundler_e2e;
#[path = "common/cache_env.rs"]
mod cache_env;
#[path = "vex_e2e_common/mod.rs"]
mod vex_e2e_common;

/// Canonical lowercase patch uuid (a dedicated path level under
/// `.socket/vendor/gem/`) — also the probe constant's runtime value.
const UUID: &str = "3c4d5e6f-7a8b-4a1b-8c2d-0123456789ab";
const DEP: &str = "rack";
const GHSA: &str = "GHSA-vend-gem-host";
/// Org slug baked into the wiremock API paths of the get-driven twin.
const ORG: &str = "test-org";

// ── self-contained helpers ────────────────────────────────────────────

/// The real-bundler gate (`common/bundler_e2e.rs`: the version-matrix env
/// contract). Floor 1.17 — every bundler from the last 1.x on writes the
/// `PATH` + `(= v)!` shape the pair edit produces, and the version matrix
/// runs each major; `None` = skip (message printed).
fn gate(tag: &str) -> Option<bundler_e2e::Bundler> {
    bundler_e2e::gate("e2e_vendor_gem_build", tag, (1, 17), &|c| {
        cache_env::isolate(c);
    })
}

fn argv(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

/// Run the socket-patch binary in the hermetic environment
/// (`tests/common/hermetic.rs`: no ambient `SOCKET_*`, so a developer's
/// `SOCKET_DRY_RUN=1` etc. can't flip behavior) with the crawler's discovery
/// inputs scrubbed (`hermetic::scrub_crawler_inputs`: an ambient
/// `BUNDLE_PATH`, `BUNDLE_GEMFILE` or `~/.bundle/config` would point the
/// crawler away from the fixture).
fn run_socket(cwd: &Path, args: &[&str]) -> (i32, String, String) {
    let mut cmd = hermetic_command(&binary());
    hermetic::scrub_crawler_inputs(&mut cmd);
    cmd.current_dir(cwd);
    let _fixture = prebuilt_common::prepare_command(&mut cmd, cwd, args, &[]);
    let out = cmd.output().expect("failed to run socket-patch binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Run `bundle <args>` in `cwd` with ambient `SOCKET_*` and bundler config
/// scrubbed ([`hermetic::Extra::Bundle`]: a developer's global bundler
/// config — a different BUNDLE_PATH, frozen mode, a RUBYOPT require — must
/// not leak into the fixture) and `BUNDLE_APP_CONFIG` pinned to the
/// project's own `.bundle/` so `bundle config set --local` writes a real
/// committable file. `GEM_HOME`/`GEM_PATH` stay: `bundle` resolves through
/// them under rvm/chruby, and every install here uses the project-local
/// `path` config, so no gem lands in the ambient gem home.
fn bundle(cwd: &Path, args: &[&str], frozen: bool) -> Output {
    let mut cmd = Command::new("bundle");
    cmd.args(args).current_dir(cwd);
    hermetic::scrub_socket_vars(&mut cmd);
    hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Bundle]);
    // After the scrub, which would otherwise take the sandbox's own
    // BUNDLE_USER_HOME straight back out.
    cache_env::isolate(&mut cmd);
    cmd.env("BUNDLE_APP_CONFIG", cwd.join(".bundle"));
    if frozen {
        cmd.env("BUNDLE_FROZEN", "true");
    }
    cmd.output().expect("failed to run bundle")
}

/// Base64 for the wiremock view's inline `blobContent`.
fn b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Write `.socket/manifest.json` + the after-hash blob (with a vulnerability
/// so the VEX leg has a statement to emit) so vendor runs fully offline.
fn stage_patch_with_vuln(proj: &Path, purl: &str, file_key: &str, before: &[u8], after: &[u8]) {
    stage_patches_with_vuln(
        proj,
        &[(purl.to_string(), UUID.to_string())],
        file_key,
        before,
        after,
    );
}

/// [`stage_patch_with_vuln`] for several patches of the same change, each
/// `(purl, uuid)`: the patches of one fix of a gem, one per platform gem.
fn stage_patches_with_vuln(
    proj: &Path,
    patches: &[(String, String)],
    file_key: &str,
    before: &[u8],
    after: &[u8],
) {
    let socket = proj.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    let records: serde_json::Map<String, serde_json::Value> = patches
        .iter()
        .map(|(purl, uuid)| {
            let record = serde_json::json!({
                "uuid": uuid,
                "exportedAt": "2026-01-01T00:00:00Z",
                "files": { file_key: {
                    "beforeHash": git_sha256(before),
                    "afterHash": git_sha256(after),
                }},
                "vulnerabilities": { GHSA: {
                    "cves": ["CVE-2026-55555"],
                    "summary": "gem capstone vex vuln",
                    "severity": "high",
                    "description": "d",
                }},
                "description": "capstone marker patch",
                "license": "MIT",
                "tier": "free",
            });
            (purl.clone(), record)
        })
        .collect();
    std::fs::write(
        socket.join("manifest.json"),
        serde_json::to_string_pretty(&serde_json::json!({ "patches": records })).unwrap(),
    )
    .unwrap();
    std::fs::write(socket.join("blobs").join(git_sha256(after)), after).unwrap();
}

/// The plain resolved version of `name` from the lock's 4-space GEM spec line
/// (`    rack (3.1.16)`); platform-suffixed spec lines never match (their
/// parenthesized token does not start the version with a digit-only form we
/// accept here).
fn locked_gem_version(lock_text: &str, name: &str) -> Option<String> {
    let prefix = format!("    {name} (");
    for line in lock_text.lines() {
        if let Some(rest) = line.strip_prefix(&prefix) {
            let ver = rest.strip_suffix(')')?;
            if !ver.is_empty() && ver.chars().all(|c| c.is_ascii_digit() || c == '.') {
                return Some(ver.to_string());
            }
        }
    }
    None
}

// ── manifest-less VEX over the committed vendored state ────────────────

/// The vulnerability every capstone's patch record carries.
const VULNS: &[(&str, &[&str])] = &[(GHSA, &["CVE-2026-55555"])];
/// `--product` for the VEX legs (gem has no product auto-detect).
const PRODUCT: &str = "pkg:gem/app@1.0.0";

/// One committed vendored checkout the REAL bundler just installed from.
struct Vendored<'a> {
    bundler: &'a bundler_e2e::Bundler,
    /// The fresh checkout (Gemfile + lock + `.socket/` + `.bundle/`, then a
    /// frozen install).
    fresh: &'a Path,
    /// The project's committed `.bundle/` (bundler <= 2.0 persists
    /// `BUNDLE_FROZEN: "true"` into the checkout's config on a frozen
    /// install, so the fresh checkout's copy is no longer the committed one).
    committed_bundle: &'a Path,
    /// Scratch dir for copies.
    scratch: &'a Path,
    purl: &'a str,
    patched: &'a [u8],
    /// The pre-vendor (registry) manifest pair.
    pristine_gemfile: &'a [u8],
    pristine_lock: &'a [u8],
}

/// Manifest-less VEX over a vendored checkout, the GitHub-app shape:
///
///   1. `.socket/manifest.json` deleted: `vex --offline` attests
///      `(vendored)` from the lock's `PATH` wiring + the vendor ledger's
///      embedded record, hash-verified against the committed artifact;
///   2. both ledgers deleted too: still attested — discovery reads the lock,
///      the record comes from the patch API; the embedded `apply --vex` and
///      `vendor --vex` agree and touch nothing;
///   3. `--offline` with no ledgers: `record_unavailable`, ZERO requests;
///   4. lock-only revert (the Gemfile keeps `path:`): `vendor_unwired`,
///      because the lock an install is checked against resolves the gem
///      from the registry again — the REAL bundler re-resolves the gem from
///      the path on the next unfrozen install (a frozen one refuses the
///      pair), after which the ledger-less lock attests again;
///   4b. manifest-only revert (the lock keeps the `PATH` section, the
///      Gemfile lost its `path:`): `vendor_unwired` too, because bundler
///      takes the gem from the source the Gemfile names — the REAL bundler
///      refuses the pair frozen and, unfrozen, drops the section and
///      resolves the gem from the registry;
///   5. the manifest pair reverted to its registry version (ledgers +
///      artifact kept): `vendor_unwired`, online / offline, with and without
///      `--no-verify`.
fn vendored_manifestless_vex_matrix(v: &Vendored<'_>) {
    use vex_e2e_common::{
        assert_absent, assert_attested, assert_not_attested, patch_view, run_vex, strip_ledgers,
        strip_manifest, Marker, PatchApi, VexRun, VexVia,
    };
    let bin = binary();
    let fresh = v.fresh;
    let lock_name = "Gemfile.lock";
    let run = |base: VexRun| VexRun {
        product: Some(PRODUCT.into()),
        ..base
    };
    let api = PatchApi::start(vec![(
        UUID.into(),
        patch_view(
            UUID,
            v.purl,
            &[("lib/rack.rb", &git_sha256(v.patched))],
            VULNS,
        ),
    )]);
    let ledgers = fresh.join(".socket/vendor");
    let saved = v.scratch.join("saved-ledgers");
    std::fs::create_dir_all(&saved).unwrap();
    for f in ["state.json", "redirect-state.json"] {
        if ledgers.join(f).is_file() {
            std::fs::copy(ledgers.join(f), saved.join(f)).unwrap();
        }
    }
    let restore_ledgers = || {
        for entry in std::fs::read_dir(&saved).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), ledgers.join(entry.file_name())).unwrap();
        }
    };
    let lock = std::fs::read_to_string(fresh.join(lock_name)).unwrap();
    let ctx = format!("bundler {}\n--- {lock_name}\n{lock}", v.bundler.version);

    // 1. manifest-less, ledger kept, offline.
    strip_manifest(fresh);
    let out = run_vex(&bin, fresh, &run(VexRun::offline()));
    assert_eq!(out.code, Some(0), "manifest-less vex: {out}\n{ctx}");
    assert_attested(out.doc(), v.purl, UUID, Marker::Vendored, VULNS);
    assert_eq!(out.envelope["summary"]["verified"], 1, "{out}");
    api.assert_no_requests();

    // 2. no ledgers: lockfile discovery + the patch API.
    strip_ledgers(fresh);
    let out = run_vex(&bin, fresh, &run(VexRun::online(&api)));
    assert_eq!(out.code, Some(0), "ledger-less vex: {out}\n{ctx}");
    assert_attested(out.doc(), v.purl, UUID, Marker::Vendored, VULNS);
    assert!(api.view_requests(UUID) >= 1, "{:?}", api.requests());
    let gemfile_now = std::fs::read(fresh.join("Gemfile")).unwrap();
    for via in [VexVia::Apply, VexVia::Vendor] {
        let out = run_vex(&bin, fresh, &run(VexRun::online(&api).via(via)));
        assert_eq!(out.code, Some(0), "ledger-less {via:?} --vex: {out}\n{ctx}");
        assert_eq!(out.envelope["status"], "noManifest", "{via:?}: {out}");
        assert_eq!(out.envelope["vex"]["statements"], 1, "{via:?}: {out}");
        assert_attested(out.doc(), v.purl, UUID, Marker::Vendored, VULNS);
        assert_eq!(
            std::fs::read_to_string(fresh.join(lock_name)).unwrap(),
            lock,
            "{via:?}"
        );
        assert_eq!(
            std::fs::read(fresh.join("Gemfile")).unwrap(),
            gemfile_now,
            "{via:?}"
        );
        assert!(
            !fresh.join(".socket/manifest.json").exists(),
            "{via:?} wrote a manifest"
        );
    }

    // 3. offline, no ledgers.
    let before = api.request_count();
    let out = run_vex(&bin, fresh, &run(VexRun::offline()));
    assert_eq!(out.code, Some(1), "offline ledger-less vex: {out}");
    assert_not_attested(&out.envelope, v.purl, "record_unavailable");
    assert_eq!(api.request_count(), before, "--offline made requests");

    // 4. lock-only revert on a copy of the checkout.
    let copy = v.scratch.join("lock-only-revert");
    std::fs::create_dir_all(&copy).unwrap();
    std::fs::copy(fresh.join("Gemfile"), copy.join("Gemfile")).unwrap();
    std::fs::write(copy.join(lock_name), v.pristine_lock).unwrap();
    common::fs_tree::copy_tree(&fresh.join(".socket"), &copy.join(".socket"));
    common::fs_tree::copy_tree(v.committed_bundle, &copy.join(".bundle"));
    for f in std::fs::read_dir(&saved).unwrap() {
        let f = f.unwrap();
        std::fs::copy(f.path(), copy.join(".socket/vendor").join(f.file_name())).unwrap();
    }
    let out = run_vex(&bin, &copy, &run(VexRun::offline()));
    assert_ne!(
        out.code,
        Some(0),
        "Gemfile `path:` kept, lock reverted, ledger kept: {out}\n{ctx}"
    );
    assert_absent(out.doc.as_ref(), v.purl);
    assert_not_attested(&out.envelope, v.purl, "vendor_unwired");
    let frozen = bundle(&copy, &["install"], true);
    assert!(
        !frozen.status.success(),
        "a frozen install must refuse the Gemfile/lock disagreement (bundler {})",
        v.bundler.version
    );
    // Bundler <= 2.0 persisted `BUNDLE_FROZEN: "true"` into the copy's
    // `.bundle/config` on that frozen attempt; a developer's unfrozen
    // install runs from the committed config.
    common::fs_tree::copy_tree(v.committed_bundle, &copy.join(".bundle"));
    let install = bundle(&copy, &["install"], false);
    assert!(
        install.status.success(),
        "unfrozen install over the mixed pair (bundler {}):\n{}",
        v.bundler.version,
        String::from_utf8_lossy(&install.stderr)
    );
    let relocked = std::fs::read_to_string(copy.join(lock_name)).unwrap();
    assert!(
        relocked.contains(&format!("PATH\n  remote: .socket/vendor/gem/{UUID}/")),
        "bundler must re-resolve the gem from the Gemfile's vendored path:\n{relocked}"
    );
    strip_ledgers(&copy);
    let out = run_vex(&bin, &copy, &run(VexRun::online(&api)));
    assert_eq!(
        out.code,
        Some(0),
        "re-wired, ledger-less: {out}\n{relocked}"
    );
    assert_attested(out.doc(), v.purl, UUID, Marker::Vendored, VULNS);

    // 4b. manifest-only revert on a copy of the checkout: the Gemfile is
    //     back at its registry declaration, the lock keeps the PATH section.
    //     Bundler takes the gem from the source the Gemfile names, so the
    //     section wires nothing: no statement, with the ledger or without.
    let copy = v.scratch.join("manifest-only-revert");
    std::fs::create_dir_all(&copy).unwrap();
    std::fs::write(copy.join("Gemfile"), v.pristine_gemfile).unwrap();
    std::fs::write(copy.join(lock_name), &lock).unwrap();
    common::fs_tree::copy_tree(&fresh.join(".socket"), &copy.join(".socket"));
    common::fs_tree::copy_tree(v.committed_bundle, &copy.join(".bundle"));
    for f in std::fs::read_dir(&saved).unwrap() {
        let f = f.unwrap();
        std::fs::copy(f.path(), copy.join(".socket/vendor").join(f.file_name())).unwrap();
    }
    for no_verify in [false, true] {
        let mut r = run(VexRun::offline());
        r.no_verify = no_verify;
        let out = run_vex(&bin, &copy, &r);
        assert_eq!(
            out.code,
            Some(1),
            "Gemfile reverted, lock PATH section kept, ledger kept (no_verify={no_verify}): \
             {out}\n{ctx}"
        );
        assert_absent(out.doc.as_ref(), v.purl);
        assert_not_attested(&out.envelope, v.purl, "vendor_unwired");
    }
    let frozen = bundle(&copy, &["install"], true);
    assert!(
        !frozen.status.success(),
        "a frozen install must refuse a lock whose path the Gemfile does not name (bundler {})",
        v.bundler.version
    );
    common::fs_tree::copy_tree(v.committed_bundle, &copy.join(".bundle"));
    let install = bundle(&copy, &["install"], false);
    assert!(
        install.status.success(),
        "unfrozen install over the lock-only pair (bundler {}):\n{}",
        v.bundler.version,
        String::from_utf8_lossy(&install.stderr)
    );
    let relocked = std::fs::read_to_string(copy.join(lock_name)).unwrap();
    assert!(
        !relocked.contains(".socket/vendor/gem/"),
        "bundler must drop the PATH section the Gemfile does not name:\n{relocked}"
    );
    strip_ledgers(&copy);
    let out = run_vex(&bin, &copy, &run(VexRun::online(&api)));
    assert_eq!(
        out.code,
        Some(2),
        "re-resolved from the registry, ledger-less: {out}\n{relocked}"
    );
    assert_absent(out.doc.as_ref(), v.purl);

    // 5. full revert to the registry pair; ledgers + artifact kept.
    restore_ledgers();
    std::fs::write(fresh.join("Gemfile"), v.pristine_gemfile).unwrap();
    std::fs::write(fresh.join(lock_name), v.pristine_lock).unwrap();
    for (offline, no_verify) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut r = run(if offline {
            VexRun::offline()
        } else {
            VexRun::online(&api)
        });
        r.no_verify = no_verify;
        let out = run_vex(&bin, fresh, &r);
        let cell = format!("reverted offline={offline} no_verify={no_verify}");
        assert_eq!(out.code, Some(1), "{cell}: {out}");
        assert_not_attested(&out.envelope, v.purl, "vendor_unwired");
        assert_absent(out.doc.as_ref(), v.purl);
    }
}

// ── the capstone ──────────────────────────────────────────────────────

#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_fresh_checkout_bundle_install_and_revert() {
    let Some(bundler) = gate("direct") else {
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("Gemfile"),
        "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\"\n",
    )
    .unwrap();

    // Project-local gem home: keeps the host gem environment pristine and is
    // exactly the layout the ruby crawler discovers first.
    let config = bundle(
        &proj,
        &argv(&bundler.config_local_args("path", "vendor/bundle")),
        false,
    );
    if !config.status.success() {
        println!(
            "SKIP e2e_vendor_gem_build: `bundle config set --local path` failed:\n{}",
            String::from_utf8_lossy(&config.stderr)
        );
        return;
    }

    // 1. REAL fixture: bundle install resolves rack from rubygems.org
    //    (network allowed here only; skip when unreachable or the host ruby
    //    is too old for any rack 3.1.x).
    let install = bundle(&proj, &["install"], false);
    if !install.status.success() {
        println!(
            "SKIP e2e_vendor_gem_build: `bundle install` failed (registry unreachable, or \
             host ruby too old for rack ~> 3.1?):\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        return;
    }

    let lock_path = proj.join("Gemfile.lock");
    let lock_before = std::fs::read(&lock_path).expect("Gemfile.lock after bundle install");
    let version = locked_gem_version(&String::from_utf8_lossy(&lock_before), DEP)
        .unwrap_or_else(|| panic!("could not read the resolved {DEP} version from Gemfile.lock"));

    // The installed gem dir under bundler's deployment layout.
    let mut ruby = Command::new("ruby");
    ruby.args(["-e", "puts Gem.ruby_api_version"]);
    cache_env::isolate(&mut ruby);
    let api = ruby.output().expect("failed to run ruby");
    assert!(api.status.success(), "ruby api version probe failed");
    let api = String::from_utf8_lossy(&api.stdout).trim().to_string();
    let gem_dir = proj
        .join("vendor/bundle/ruby")
        .join(&api)
        .join("gems")
        .join(format!("{DEP}-{version}"));
    let installed_rb = gem_dir.join("lib/rack.rb");
    let orig = std::fs::read(&installed_rb).expect("installed lib/rack.rb");
    assert!(
        !String::from_utf8_lossy(&orig).contains("SOCKET_PATCH_VENDOR_E2E"),
        "pristine install must not carry the probe constant"
    );

    // 2. Marker patch = the ACTUAL installed bytes + a reopened `module Rack`
    //    defining a probe constant (observable via `require "rack"`).
    let marker = format!(
        "\n# SOCKET-PATCH-VENDOR-E2E-MARKER\nmodule Rack\n  SOCKET_PATCH_VENDOR_E2E = \"{UUID}\"\nend\n"
    );
    let patched: Vec<u8> = [orig.as_slice(), marker.as_bytes()].concat();
    let purl = format!("pkg:gem/{DEP}@{version}");
    stage_patch_with_vuln(&proj, &purl, "lib/rack.rb", &orig, &patched);

    let gemfile_path = proj.join("Gemfile");
    let gemfile_before = std::fs::read(&gemfile_path).unwrap();

    // 3. Vendor (offline: the blob is staged locally → zero network).
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(env["summary"]["applied"], 1, "one package vendored: {env}");
    assert_eq!(env["summary"]["failed"], 0, "no failures: {env}");
    let applied = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "applied" && e["purl"] == purl.as_str())
        .unwrap_or_else(|| panic!("expected an applied event for {purl}: {env}"));
    assert!(
        applied.get("errorCode").is_none(),
        "clean apply event: {applied}"
    );

    // Artifact: patched gem dir + the materialized stub gemspec (a path
    // source needs one) + the informational marker + the committed ledger.
    let copy_rel = format!(".socket/vendor/gem/{UUID}/{DEP}-{version}");
    assert_eq!(
        std::fs::read(proj.join(&copy_rel).join("lib/rack.rb")).unwrap(),
        patched,
        "vendored lib/rack.rb must hold the patched bytes"
    );
    assert!(
        proj.join(&copy_rel)
            .join(format!("{DEP}.gemspec"))
            .is_file(),
        "stub gemspec not materialized into the vendored dir"
    );
    assert!(
        proj.join(format!(
            ".socket/vendor/gem/{UUID}/socket-patch.vendor.json"
        ))
        .is_file(),
        "informational vendor marker missing"
    );
    assert!(
        proj.join(".socket/vendor/state.json").is_file(),
        "vendor ledger missing"
    );

    // The MANDATORY pair edit (a lock-only edit is a silent unpatch on the
    // next plain `bundle install`): Gemfile line → exact pin + `path:`; the
    // lock gains a PATH section (before GEM, relative remote, spec moved
    // over) and the `rack (= <ver>)!` DEPENDENCIES pin.
    let gemfile = std::fs::read_to_string(&gemfile_path).unwrap();
    assert!(
        gemfile.contains(&format!(
            "gem \"{DEP}\", \"{version}\", path: \"{copy_rel}\""
        )),
        "Gemfile line not rewritten to the exact-pin + path: form:\n{gemfile}"
    );
    let lock = std::fs::read_to_string(&lock_path).unwrap();
    let path_section = format!("PATH\n  remote: {copy_rel}\n  specs:\n    {DEP} ({version})");
    assert!(
        lock.contains(&path_section),
        "canonical PATH section missing from Gemfile.lock:\n{lock}"
    );
    assert!(
        lock.contains(&format!("\n  {DEP} (= {version})!")),
        "DEPENDENCIES pin `  {DEP} (= {version})!` missing:\n{lock}"
    );
    let path_at = lock.find(&path_section).unwrap();
    let gem_at = lock.find("\nGEM\n").expect("GEM section survives the edit");
    assert!(
        path_at < gem_at,
        "the PATH section must precede GEM (bundler's canonical placement):\n{lock}"
    );

    // 4. VEX (vendored) leg: attest the patch against the committed gem dir
    //    (gem has no product auto-detect, so `--product` is explicit).
    let vex_path = proj.join("out.vex.json");
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vex",
            "--cwd",
            proj.to_str().unwrap(),
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            "pkg:gem/app@1.0.0",
        ],
    );
    assert_eq!(code, 0, "vex failed.\nstdout:\n{stdout}\nstderr:\n{stderr}");
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&vex_path).unwrap()).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(
        stmts.len(),
        1,
        "the vendored gem patch must be attested: {doc}"
    );
    assert_eq!(stmts[0]["vulnerability"]["name"], GHSA);
    assert_eq!(stmts[0]["status"], "not_affected");
    assert_eq!(stmts[0]["products"][0]["subcomponents"][0]["@id"], purl);
    let impact = stmts[0]["impact_statement"].as_str().unwrap();
    assert!(
        impact.contains("(vendored)"),
        "vendored attestation must carry the (vendored) marker: {impact}"
    );

    // REGRESSION (#2076): the registry copy the first `bundle install` put
    // in the gem home is a leftover now. Bundler loads the vendored path
    // and installs nothing for rack, so no install replaces that copy. The
    // warning about it must name the copy and a remedy that removes it
    // (`bundle clean`, run below), not a reinstall.
    assert!(
        stderr.contains(&format!("Warning: {purl}: "))
            && stderr.contains(&format!("({})", gem_dir.display()))
            && stderr.contains("`bundle clean` prunes it"),
        "the leftover gem-home copy is named, with remedies that clear it:\n{stderr}"
    );
    assert!(
        !stderr.contains("re-run your package manager"),
        "no install resyncs a vendored gem's leftover:\n{stderr}"
    );

    // 5. FRESH-CHECKOUT PROOF: ONLY the committable files, frozen lock. The
    //    vendored path source is the only provider of rack (the fresh dir
    //    has no vendor/bundle), and the patched constant must be visible at
    //    `require` time from the vendored path.
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(&gemfile_path, fresh.join("Gemfile")).unwrap();
    std::fs::copy(&lock_path, fresh.join("Gemfile.lock")).unwrap();
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
    common::fs_tree::copy_tree(&proj.join(".bundle"), &fresh.join(".bundle"));
    assert!(
        !fresh.join("vendor").exists(),
        "fresh checkout must not carry an installed tree (test bug)"
    );

    let lock_wired = std::fs::read(&lock_path).unwrap();
    let ci = bundle(&fresh, &["install"], true);
    assert!(
        ci.status.success(),
        "fresh-checkout frozen `bundle install` must succeed from the vendored path.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
    assert_eq!(
        std::fs::read(fresh.join("Gemfile.lock")).unwrap(),
        lock_wired,
        "frozen install must leave the committed Gemfile.lock byte-identical"
    );

    // Runtime proof: rack loads FROM the vendored path and exposes the
    // patched probe constant carrying the patch uuid.
    let probe = bundle(
        &fresh,
        &[
            "exec",
            "ruby",
            "-e",
            "require \"rack\"\n\
             abort \"probe constant missing after require\" unless defined?(Rack::SOCKET_PATCH_VENDOR_E2E)\n\
             puts Rack::SOCKET_PATCH_VENDOR_E2E\n\
             puts $LOADED_FEATURES.grep(%r{/rack\\.rb\\z})",
        ],
        false,
    );
    assert!(
        probe.status.success(),
        "bundle exec runtime probe failed.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&probe.stdout),
        String::from_utf8_lossy(&probe.stderr),
    );
    let probe_out = String::from_utf8_lossy(&probe.stdout).into_owned();
    assert!(
        probe_out.contains(UUID),
        "probe constant must carry the patch uuid:\n{probe_out}"
    );
    assert!(
        probe_out.contains(&format!("{copy_rel}/lib/rack.rb")),
        "rack must be loaded from the vendored path:\n{probe_out}"
    );

    vendored_manifestless_vex_matrix(&Vendored {
        bundler: &bundler,
        fresh: &fresh,
        committed_bundle: &proj.join(".bundle"),
        scratch: &tmp.path().join("vex-scratch"),
        purl: &purl,
        patched: &patched,
        pristine_gemfile: &gemfile_before,
        pristine_lock: &lock_before,
    });

    // 6. Idempotency: a re-run exits 0 and leaves BOTH files byte-stable.
    let gemfile_wired = std::fs::read(&gemfile_path).unwrap();
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "re-vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env2 = parse_json_envelope(&stdout);
    assert_eq!(env2["summary"]["failed"], 0, "re-run must not fail: {env2}");
    assert_eq!(
        std::fs::read(&gemfile_path).unwrap(),
        gemfile_wired,
        "re-vendor must leave the Gemfile byte-identical"
    );
    assert_eq!(
        std::fs::read(&lock_path).unwrap(),
        lock_wired,
        "re-vendor must leave Gemfile.lock byte-identical"
    );

    // #2076, the remedy: `bundle clean` removes the leftover, touches
    // neither file of the pair, and `vex` then has nothing to report. Run
    // on a copy, so the revert below still starts from the tree a user
    // reverts from.
    let cleaned = tmp.path().join("cleaned");
    common::fs_tree::copy_tree(&proj, &cleaned);
    let clean = bundle(&cleaned, &["clean"], false);
    assert!(
        clean.status.success(),
        "`bundle clean` failed.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&clean.stdout),
        String::from_utf8_lossy(&clean.stderr),
    );
    let cleaned_gem_dir = cleaned.join(gem_dir.strip_prefix(&proj).unwrap());
    let vex_cleaned = || {
        let (code, stdout, stderr) = run_socket(
            &cleaned,
            &[
                "vex",
                "--json",
                "--cwd",
                cleaned.to_str().unwrap(),
                "--output",
                cleaned.join("out.vex.json").to_str().unwrap(),
                "--product",
                "pkg:gem/app@1.0.0",
            ],
        );
        assert_eq!(code, 0, "vex failed.\nstdout:\n{stdout}\nstderr:\n{stderr}");
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["status"], "success", "envelope: {env}");
        env
    };
    let out_of_sync = |env: &serde_json::Value| {
        env["warnings"]
            .as_array()
            .is_some_and(|w| w.iter().any(|w| w["code"] == "vendored_tree_out_of_sync"))
    };
    let ruby_major: u32 = api
        .split('.')
        .next()
        .and_then(|major| major.parse().ok())
        .unwrap_or_else(|| panic!("unparseable ruby api version {api:?}"));
    if bundler.clean_leaves_directories(ruby_major) {
        // #2115: this bundler decides to remove the leftover and cannot
        // delete a non-empty directory on this Ruby (see
        // `clean_leaves_directories`). The two assertions keep this arm from
        // outliving the defect; `vex` keeps warning for as long as the
        // directory is there. Then finish the removal by hand.
        let clean_out = String::from_utf8_lossy(&clean.stdout);
        assert!(
            clean_out.contains(&format!("Removing {DEP} ({version})")),
            "`bundle clean` must name the leftover as stale (bundler {}):\n{clean_out}",
            bundler.version
        );
        assert!(
            cleaned_gem_dir.exists(),
            "bundler {} on Ruby {api} removed {}: `clean_leaves_directories` is out of date",
            bundler.version,
            cleaned_gem_dir.display()
        );
        let env = vex_cleaned();
        assert!(
            out_of_sync(&env),
            "the leftover this `bundle clean` could not delete is still reported: {env}"
        );
        std::fs::remove_dir_all(&cleaned_gem_dir).unwrap();
    } else {
        assert!(
            !cleaned_gem_dir.exists(),
            "`bundle clean` must remove the leftover {} (bundler {}, Ruby {api})",
            cleaned_gem_dir.display(),
            bundler.version
        );
    }
    assert_eq!(
        std::fs::read(cleaned.join("Gemfile.lock")).unwrap(),
        lock_wired,
        "`bundle clean` must leave Gemfile.lock byte-identical"
    );
    let env = vex_cleaned();
    assert!(
        !out_of_sync(&env),
        "nothing is out of sync once the leftover is gone: {env}"
    );

    // 7. REVERT PROOF: both halves of the pair edit byte-restored, artifacts
    //    gone.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--revert",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let renv = parse_json_envelope(&stdout);
    assert_eq!(renv["status"], "success", "revert envelope: {renv}");
    assert_eq!(renv["summary"]["removed"], 1, "one entry reverted: {renv}");
    assert_eq!(
        std::fs::read(&gemfile_path).unwrap(),
        gemfile_before,
        "revert must restore the Gemfile byte-identical to the pre-vendor snapshot"
    );
    assert_eq!(
        std::fs::read(&lock_path).unwrap(),
        lock_before,
        "revert must restore Gemfile.lock byte-identical to the pre-vendor snapshot"
    );
    assert!(
        !proj.join(".socket/vendor").exists(),
        ".socket/vendor must be fully removed after revert"
    );
}

/// TRANSITIVE-dep capstone: vendoring a gem the Gemfile never declares
/// (`rack`, pulled in by `rack-test`) appends the managed block + the sorted
/// `rack (= <ver>)!` DEPENDENCIES pin — a wiring shape the direct-dep
/// capstone never produces — and a REAL frozen `bundle install` of a fresh
/// checkout must accept that pair byte-stably, load the patched bytes from
/// the vendored path through the rack-test require chain, and revert must
/// byte-restore both files (managed block gone, DEPENDENCIES entry deleted).
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_transitive_dep_fresh_checkout_and_revert() {
    let Some(bundler) = gate("transitive") else {
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("Gemfile"),
        "source \"https://rubygems.org\"\n\ngem \"rack-test\", \"~> 2.1\"\n",
    )
    .unwrap();

    let config = bundle(
        &proj,
        &argv(&bundler.config_local_args("path", "vendor/bundle")),
        false,
    );
    if !config.status.success() {
        println!(
            "SKIP e2e_vendor_gem_build (transitive): `bundle config set --local path` failed:\n{}",
            String::from_utf8_lossy(&config.stderr)
        );
        return;
    }
    // Pin the no-CHECKSUMS lock shape on every host (bundler >= 4 writes a
    // CHECKSUMS section by default; 2.5–3.x never do) — the CHECKSUMS-lock
    // vendoring flavor is covered by docker_e2e_vendor_gem's twin.
    if bundler.at_least(2, 6) {
        let no_ck = bundle(
            &proj,
            &["config", "set", "--local", "lockfile_checksums", "false"],
            false,
        );
        assert!(
            no_ck.status.success(),
            "bundle config set --local lockfile_checksums failed:\n{}",
            String::from_utf8_lossy(&no_ck.stderr)
        );
    }
    let install = bundle(&proj, &["install"], false);
    if !install.status.success() {
        println!(
            "SKIP e2e_vendor_gem_build (transitive): `bundle install` failed (registry \
             unreachable, or host ruby too old for rack-test ~> 2.1?):\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        return;
    }

    let lock_path = proj.join("Gemfile.lock");
    let lock_before = std::fs::read(&lock_path).expect("Gemfile.lock after bundle install");
    let lock_before_text = String::from_utf8_lossy(&lock_before).into_owned();
    let version = locked_gem_version(&lock_before_text, DEP)
        .unwrap_or_else(|| panic!("rack-test must resolve rack into Gemfile.lock"));

    // Anti-vacuity: rack really is transitive — undeclared in the Gemfile
    // and absent from the lock's DEPENDENCIES section (which does list
    // `  rack-test (~> 2.1)`, so the probe pins the exact token).
    let gemfile_path = proj.join("Gemfile");
    let gemfile_before = std::fs::read(&gemfile_path).unwrap();
    assert!(
        !String::from_utf8_lossy(&gemfile_before).contains("\"rack\""),
        "fixture bug: rack must not be Gemfile-declared"
    );
    assert!(
        !lock_before_text.contains("\nCHECKSUMS\n"),
        "fixture bug: this capstone pins the no-CHECKSUMS lock shape: {lock_before_text}"
    );
    let deps_section = lock_before_text
        .split("DEPENDENCIES\n")
        .nth(1)
        .and_then(|rest| rest.split("\n\n").next())
        .expect("lock has a DEPENDENCIES section");
    assert!(
        !deps_section
            .lines()
            .any(|l| l == "  rack" || l.starts_with("  rack (") || l.starts_with("  rack!")),
        "fixture bug: rack must not appear in DEPENDENCIES: {deps_section}"
    );

    // The installed transitive gem, marker patch on its ACTUAL bytes.
    let mut ruby = Command::new("ruby");
    ruby.args(["-e", "puts Gem.ruby_api_version"]);
    cache_env::isolate(&mut ruby);
    let api = ruby.output().expect("failed to run ruby");
    assert!(api.status.success(), "ruby api version probe failed");
    let api = String::from_utf8_lossy(&api.stdout).trim().to_string();
    let installed_rb = proj
        .join("vendor/bundle/ruby")
        .join(&api)
        .join("gems")
        .join(format!("{DEP}-{version}"))
        .join("lib/rack.rb");
    let orig = std::fs::read(&installed_rb).expect("installed lib/rack.rb");
    assert!(
        !String::from_utf8_lossy(&orig).contains("SOCKET_PATCH_VENDOR_E2E"),
        "pristine install must not carry the probe constant"
    );
    let marker = format!(
        "\n# SOCKET-PATCH-VENDOR-E2E-MARKER\nmodule Rack\n  SOCKET_PATCH_VENDOR_E2E = \"{UUID}\"\nend\n"
    );
    let patched: Vec<u8> = [orig.as_slice(), marker.as_bytes()].concat();
    let purl = format!("pkg:gem/{DEP}@{version}");
    stage_patch_with_vuln(&proj, &purl, "lib/rack.rb", &orig, &patched);

    // Vendor (offline). The transitive branch appends the managed block.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["summary"]["applied"], 1, "one package vendored: {env}");
    assert_eq!(env["summary"]["failed"], 0, "no failures: {env}");

    // The appended managed block, byte-exact (hand-pinned marker lines — the
    // block delimits what revert may delete, so its shape is contract).
    let copy_rel = format!(".socket/vendor/gem/{UUID}/{DEP}-{version}");
    let gemfile = std::fs::read_to_string(&gemfile_path).unwrap();
    let expected_gemfile = format!(
        "{}# >>> socket-patch vendor (managed) >>>\ngem \"{DEP}\", \"{version}\", \
         path: \"{copy_rel}\", require: false\n# <<< socket-patch vendor (managed) <<<\n",
        String::from_utf8_lossy(&gemfile_before)
    );
    assert_eq!(
        gemfile, expected_gemfile,
        "transitive vendor must append exactly the managed block"
    );

    // The lock pair: canonical PATH section before GEM, and the DEPENDENCIES
    // pin inserted at bundler's sorted position (rack before rack-test).
    let lock = std::fs::read_to_string(&lock_path).unwrap();
    assert!(
        lock.contains(&format!(
            "PATH\n  remote: {copy_rel}\n  specs:\n    {DEP} ({version})"
        )),
        "canonical PATH section missing:\n{lock}"
    );
    assert!(
        lock.contains(&format!(
            "DEPENDENCIES\n  {DEP} (= {version})!\n  rack-test (~> 2.1)\n"
        )),
        "DEPENDENCIES pin must insert at bundler's sorted position:\n{lock}"
    );

    // FRESH-CHECKOUT PROOF: committable files only, frozen install (bundler
    // validates the Gemfile↔lock dependency sets — an unsorted or malformed
    // insert fails here), byte-stable lock, patched bytes reached THROUGH the
    // rack-test require chain.
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(&gemfile_path, fresh.join("Gemfile")).unwrap();
    std::fs::copy(&lock_path, fresh.join("Gemfile.lock")).unwrap();
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
    common::fs_tree::copy_tree(&proj.join(".bundle"), &fresh.join(".bundle"));
    assert!(
        !fresh.join("vendor").exists(),
        "fresh checkout must not carry an installed tree (test bug)"
    );

    let lock_wired = std::fs::read(&lock_path).unwrap();
    let ci = bundle(&fresh, &["install"], true);
    assert!(
        ci.status.success(),
        "fresh-checkout frozen `bundle install` must accept the managed-block pair.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
    assert_eq!(
        std::fs::read(fresh.join("Gemfile.lock")).unwrap(),
        lock_wired,
        "frozen install must leave the committed Gemfile.lock byte-identical"
    );

    // BOOT PROOF (#2084): `Bundler.require` is what an app runs at boot. It
    // loads the declared `rack-test`, and must not load `rack`, which the
    // Gemfile did not declare before the managed block: `rack/test` leaves
    // `lib/rack.rb` (and with it the probe constant) unloaded, so only an
    // auto-require of the block's own declaration defines it.
    let boot = bundle(
        &fresh,
        &[
            "exec",
            "ruby",
            "-e",
            "require \"bundler/setup\"\n\
             Bundler.require(:default)\n\
             abort \"rack-test was not required at boot\" unless defined?(Rack::Test)\n\
             abort \"Bundler.require loaded the vendored transitive gem\" if defined?(Rack::SOCKET_PATCH_VENDOR_E2E)\n\
             abort \"lib/rack.rb loaded at boot\" if $LOADED_FEATURES.grep(%r{/rack\\.rb\\z}).any?",
        ],
        false,
    );
    assert!(
        boot.status.success(),
        "`Bundler.require` must not load a gem the Gemfile did not declare.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&boot.stdout),
        String::from_utf8_lossy(&boot.stderr),
    );

    // `require "rack/test"` proves the direct dep still resolves alongside
    // the vendored transitive; it does not itself load `lib/rack.rb`, so the
    // marker is probed through an explicit `require "rack"` in the same VM.
    let probe = bundle(
        &fresh,
        &[
            "exec",
            "ruby",
            "-e",
            "require \"rack/test\"\n\
             require \"rack\"\n\
             abort \"probe constant missing after require\" unless defined?(Rack::SOCKET_PATCH_VENDOR_E2E)\n\
             puts Rack::SOCKET_PATCH_VENDOR_E2E\n\
             puts $LOADED_FEATURES.grep(%r{/rack\\.rb\\z})",
        ],
        false,
    );
    assert!(
        probe.status.success(),
        "bundle exec runtime probe failed.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&probe.stdout),
        String::from_utf8_lossy(&probe.stderr),
    );
    let probe_out = String::from_utf8_lossy(&probe.stdout).into_owned();
    assert!(
        probe_out.contains(UUID),
        "probe constant must carry the patch uuid:\n{probe_out}"
    );
    assert!(
        probe_out.contains(&format!("{copy_rel}/lib/rack.rb")),
        "rack must be loaded from the vendored path via rack-test:\n{probe_out}"
    );

    vendored_manifestless_vex_matrix(&Vendored {
        bundler: &bundler,
        fresh: &fresh,
        committed_bundle: &proj.join(".bundle"),
        scratch: &tmp.path().join("vex-scratch"),
        purl: &purl,
        patched: &patched,
        pristine_gemfile: &gemfile_before,
        pristine_lock: &lock_before,
    });

    // Idempotency: a re-run leaves both files byte-identical (a second
    // managed block or a duplicated DEPENDENCIES pin breaks bundler).
    let gemfile_wired = std::fs::read(&gemfile_path).unwrap();
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "re-vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env2 = parse_json_envelope(&stdout);
    assert_eq!(env2["summary"]["failed"], 0, "re-run must not fail: {env2}");
    assert_eq!(
        std::fs::read(&gemfile_path).unwrap(),
        gemfile_wired,
        "re-vendor must leave the Gemfile byte-identical"
    );
    assert_eq!(
        std::fs::read(&lock_path).unwrap(),
        lock_wired,
        "re-vendor must leave Gemfile.lock byte-identical"
    );

    // REVERT PROOF: the managed block and the DEPENDENCIES pin are deletions
    // (no pre-vendor original exists for either) — both files must come back
    // byte-identical to the pre-vendor snapshots.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--revert",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let renv = parse_json_envelope(&stdout);
    assert_eq!(renv["summary"]["removed"], 1, "one entry reverted: {renv}");
    assert_eq!(
        std::fs::read(&gemfile_path).unwrap(),
        gemfile_before,
        "revert must restore the Gemfile byte-identical (managed block gone)"
    );
    assert_eq!(
        std::fs::read(&lock_path).unwrap(),
        lock_before,
        "revert must restore Gemfile.lock byte-identical (PATH + pin gone)"
    );
    assert!(
        !proj.join(".socket/vendor").exists(),
        ".socket/vendor must be fully removed after revert"
    );
}

/// GET-DRIVEN TWIN of the direct-dep capstone: `get <uuid> --mode vendored`
/// (v3.6, the per-advisory selector) must leave the same committable state
/// as a plain `vendor` run — the ledger's detached entry (no manifest), `.socket/vendor/` artifact +
/// ledger, the mandatory Gemfile/lock pair edit — with NO `.socket/blobs`
/// (get's vendored download phase holds content in memory) and get's
/// envelope nesting the vendor Envelope (and dropping `applied`). The patch
/// record arrives THROUGH get from a wiremock `view/{uuid}` carrying REAL
/// git-blob hashes of the actual installed bytes plus inline `blobContent`;
/// `--vendor-source build` keeps the artifact build local so that mock is
/// the only API surface. Proof is the model capstone's fresh-checkout leg
/// (frozen install, byte-stable lock, runtime require probe); the revert
/// half stays with the vendor-driven capstone.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
async fn gem_get_uuid_vendored_fresh_checkout_bundle_install() {
    let Some(bundler) = gate("get-vendored") else {
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("Gemfile"),
        "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\"\n",
    )
    .unwrap();

    let config = bundle(
        &proj,
        &argv(&bundler.config_local_args("path", "vendor/bundle")),
        false,
    );
    if !config.status.success() {
        println!(
            "SKIP e2e_vendor_gem_build (get-vendored): `bundle config set --local path` \
             failed:\n{}",
            String::from_utf8_lossy(&config.stderr)
        );
        return;
    }

    // 1. REAL fixture: bundle install resolves rack from rubygems.org
    //    (network allowed here only; skip when unreachable).
    let install = bundle(&proj, &["install"], false);
    if !install.status.success() {
        println!(
            "SKIP e2e_vendor_gem_build (get-vendored): `bundle install` failed (registry \
             unreachable, or host ruby too old for rack ~> 3.1?):\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        return;
    }

    let lock_path = proj.join("Gemfile.lock");
    let lock_before = std::fs::read(&lock_path).expect("Gemfile.lock after bundle install");
    let version = locked_gem_version(&String::from_utf8_lossy(&lock_before), DEP)
        .unwrap_or_else(|| panic!("could not read the resolved {DEP} version from Gemfile.lock"));

    // The installed gem dir under bundler's deployment layout.
    let mut ruby = Command::new("ruby");
    ruby.args(["-e", "puts Gem.ruby_api_version"]);
    cache_env::isolate(&mut ruby);
    let api = ruby.output().expect("failed to run ruby");
    assert!(api.status.success(), "ruby api version probe failed");
    let api = String::from_utf8_lossy(&api.stdout).trim().to_string();
    let installed_rb = proj
        .join("vendor/bundle/ruby")
        .join(&api)
        .join("gems")
        .join(format!("{DEP}-{version}"))
        .join("lib/rack.rb");
    let orig = std::fs::read(&installed_rb).expect("installed lib/rack.rb");
    assert!(
        !String::from_utf8_lossy(&orig).contains("SOCKET_PATCH_VENDOR_E2E"),
        "pristine install must not carry the probe constant"
    );

    // 2. Marker patch on the ACTUAL installed bytes — served by the MOCK
    //    API (view with real hashes + inline blobContent) instead of a
    //    hand-staged manifest: get is the component under test, so the
    //    record must arrive through it.
    let marker = format!(
        "\n# SOCKET-PATCH-VENDOR-E2E-MARKER\nmodule Rack\n  SOCKET_PATCH_VENDOR_E2E = \"{UUID}\"\nend\n"
    );
    let patched: Vec<u8> = [orig.as_slice(), marker.as_bytes()].concat();
    let purl = format!("pkg:gem/{DEP}@{version}");

    let server = MockServer::start().await;
    let view = serde_json::json!({
        "uuid": UUID,
        "purl": purl,
        "publishedAt": "2026-01-01T00:00:00Z",
        "files": {
            "lib/rack.rb": {
                "beforeHash": git_sha256(&orig),
                "afterHash": git_sha256(&patched),
                "blobContent": b64(&patched),
            }
        },
        "vulnerabilities": { GHSA: {
            "cves": ["CVE-2026-55555"],
            "summary": "gem capstone vex vuln",
            "severity": "high",
            "description": "d",
        }},
        "description": "capstone marker patch",
        "license": "MIT",
        "tier": "free",
    });
    prebuilt_common::mount_view_from_source(
        &server,
        &view,
        None,
        installed_rb.parent().and_then(Path::parent),
    )
    .await;
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(view.clone()))
        .mount(&server)
        .await;
    let api_url = server.uri();

    let gemfile_path = proj.join("Gemfile");
    let gemfile_before = std::fs::read(&gemfile_path).unwrap();

    // 3. get <uuid> --mode vendored: record save + scan's whole-manifest
    //    vendor step in one command. The fixture service publishes the full
    //    installed gem with its patched member, including unmodified files.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "get",
            UUID,
            "--mode",
            "vendored",
            "--json",
            "--yes",
            "--vendor-source",
            "service",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            &api_url,
            "--org",
            ORG,
            "--api-token",
            "fake",
        ],
    );
    assert_eq!(
        code, 0,
        "get --mode vendored failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(env["command"], "get", "envelope: {env}");
    assert_eq!(env["summary"]["downloaded"], 1, "envelope: {env}");
    // get's vendored envelope (CLI_CONTRACT.md "get --mode and installed
    // narrowing"): `applied` is dropped (structurally zero — nothing is
    // applied in place), and the vendor Envelope nests under "vendor".
    assert!(
        env.get("applied").is_none(),
        "get --mode vendored must drop the `applied` key: {env}"
    );
    assert_eq!(env["events"][0]["action"], "downloaded", "envelope: {env}");
    assert_eq!(env["events"][0]["purl"], purl.as_str(), "envelope: {env}");
    assert_eq!(env["events"][0]["uuid"], UUID, "envelope: {env}");
    assert_eq!(env["summary"]["applied"], 1, "one package vendored: {env}");
    assert_eq!(env["summary"]["failed"], 0, "no vendor failures: {env}");
    let applied = env["events"]
        .as_array()
        .expect("vendor events array")
        .iter()
        .find(|e| e["action"] == "applied" && e["purl"] == purl.as_str())
        .unwrap_or_else(|| panic!("expected an applied vendor event for {purl}: {env}"));
    assert!(
        applied.get("errorCode").is_none(),
        "clean vendor event: {applied}"
    );

    // Persistence: the ledger's detached entry records the patch; NO
    // manifest and NO blobs land on disk (the committed artifact IS the
    // patch — parity with scan --mode vendored).
    assert!(
        !proj.join(".socket/manifest.json").exists(),
        "get --mode vendored must NOT write the manifest (the ledger is the record)"
    );
    let state: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(proj.join(".socket/vendor/state.json"))
            .expect("vendor ledger missing"),
    )
    .unwrap();
    assert_eq!(
        state["entries"][purl.as_str()]["uuid"],
        UUID,
        "the ledger must record the vendored patch: {state}"
    );
    assert_eq!(
        state["entries"][purl.as_str()]["detached"],
        true,
        "a get --mode vendored entry is detached: {state}"
    );
    assert!(
        !proj.join(".socket/blobs").exists(),
        "get --mode vendored must NOT persist blobs"
    );

    // Artifact: patched gem dir + the materialized stub gemspec + the
    // committed ledger — identical to what a plain `vendor` run commits.
    let copy_rel = format!(".socket/vendor/gem/{UUID}/{DEP}-{version}");
    assert_eq!(
        std::fs::read(proj.join(&copy_rel).join("lib/rack.rb")).unwrap(),
        patched,
        "vendored lib/rack.rb must hold the patched bytes"
    );
    assert!(
        proj.join(&copy_rel)
            .join(format!("{DEP}.gemspec"))
            .is_file(),
        "stub gemspec not materialized into the vendored dir"
    );
    assert!(
        proj.join(".socket/vendor/state.json").is_file(),
        "vendor ledger missing"
    );

    // The MANDATORY pair edit, exactly as the vendor-driven capstone pins
    // it: Gemfile line → exact pin + `path:`; the lock gains the canonical
    // PATH section (before GEM) and the `rack (= <ver>)!` DEPENDENCIES pin.
    let gemfile = std::fs::read_to_string(&gemfile_path).unwrap();
    assert!(
        gemfile.contains(&format!(
            "gem \"{DEP}\", \"{version}\", path: \"{copy_rel}\""
        )),
        "Gemfile line not rewritten to the exact-pin + path: form:\n{gemfile}"
    );
    let lock = std::fs::read_to_string(&lock_path).unwrap();
    let path_section = format!("PATH\n  remote: {copy_rel}\n  specs:\n    {DEP} ({version})");
    assert!(
        lock.contains(&path_section),
        "canonical PATH section missing from Gemfile.lock:\n{lock}"
    );
    assert!(
        lock.contains(&format!("\n  {DEP} (= {version})!")),
        "DEPENDENCIES pin `  {DEP} (= {version})!` missing:\n{lock}"
    );
    let path_at = lock.find(&path_section).unwrap();
    let gem_at = lock.find("\nGEM\n").expect("GEM section survives the edit");
    assert!(
        path_at < gem_at,
        "the PATH section must precede GEM (bundler's canonical placement):\n{lock}"
    );

    // FRESH-CHECKOUT PROOF (the model capstone's leg): ONLY the committable
    // files, frozen lock. The vendored path source is the only provider of
    // rack, and the patched constant must be visible at `require` time.
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(&gemfile_path, fresh.join("Gemfile")).unwrap();
    std::fs::copy(&lock_path, fresh.join("Gemfile.lock")).unwrap();
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
    common::fs_tree::copy_tree(&proj.join(".bundle"), &fresh.join(".bundle"));
    assert!(
        !fresh.join("vendor").exists(),
        "fresh checkout must not carry an installed tree (test bug)"
    );

    let lock_wired = std::fs::read(&lock_path).unwrap();
    let ci = bundle(&fresh, &["install"], true);
    assert!(
        ci.status.success(),
        "fresh-checkout frozen `bundle install` must succeed from the vendored path.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
    assert_eq!(
        std::fs::read(fresh.join("Gemfile.lock")).unwrap(),
        lock_wired,
        "frozen install must leave the committed Gemfile.lock byte-identical"
    );

    // Runtime proof: rack loads FROM the vendored path and exposes the
    // patched probe constant carrying the patch uuid.
    let probe = bundle(
        &fresh,
        &[
            "exec",
            "ruby",
            "-e",
            "require \"rack\"\n\
             abort \"probe constant missing after require\" unless defined?(Rack::SOCKET_PATCH_VENDOR_E2E)\n\
             puts Rack::SOCKET_PATCH_VENDOR_E2E\n\
             puts $LOADED_FEATURES.grep(%r{/rack\\.rb\\z})",
        ],
        false,
    );
    assert!(
        probe.status.success(),
        "bundle exec runtime probe failed.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&probe.stdout),
        String::from_utf8_lossy(&probe.stderr),
    );
    let probe_out = String::from_utf8_lossy(&probe.stdout).into_owned();
    assert!(
        probe_out.contains(UUID),
        "probe constant must carry the patch uuid:\n{probe_out}"
    );
    assert!(
        probe_out.contains(&format!("{copy_rel}/lib/rack.rb")),
        "rack must be loaded from the vendored path:\n{probe_out}"
    );

    // On a plain thread: the matrix's PatchApi runs its own runtime, which
    // cannot be started (or dropped) from inside this test's async context.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            vendored_manifestless_vex_matrix(&Vendored {
                bundler: &bundler,
                fresh: &fresh,
                committed_bundle: &proj.join(".bundle"),
                scratch: &tmp.path().join("vex-scratch"),
                purl: &purl,
                patched: &patched,
                pristine_gemfile: &gemfile_before,
                pristine_lock: &lock_before,
            })
        });
    });

    // ROLLBACK (#2214): the gem was only ever vendored, so Bundler's own
    // install in `vendor/bundle` is still the upstream build. Once the
    // pair is restored no patched byte is left anywhere, and rollback
    // must not name a reinstall.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "rollback",
            "--yes",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
            "--api-url",
            &api_url,
            "--org",
            ORG,
            "--api-token",
            "fake",
        ],
    );
    assert_eq!(
        code, 0,
        "rollback failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["status"], "success", "envelope: {env}");
    assert_eq!(
        std::fs::read(&gemfile_path).unwrap(),
        gemfile_before,
        "rollback must restore the Gemfile byte for byte"
    );
    assert_eq!(
        std::fs::read(&lock_path).unwrap(),
        lock_before,
        "rollback must restore Gemfile.lock byte for byte"
    );
    assert_eq!(
        std::fs::read(&installed_rb).unwrap(),
        orig,
        "the installed gem was upstream all along"
    );
    let reinstall: Vec<&serde_json::Value> = env["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|w| w["code"] == "reinstall_required")
        .collect();
    assert!(
        reinstall.is_empty(),
        "nothing is left to reinstall after an only-vendored gem's rollback: {env}"
    );
}

/// A real `rack ~> 3.1` project installed into `vendor/bundle`, with a
/// marker patch for the installed rack staged under `.socket/`. `None` =
/// skip (message already printed).
fn staged_rack_project(
    tag: &str,
) -> Option<(tempfile::TempDir, PathBuf, bundler_e2e::Bundler, String)> {
    let bundler = gate(tag)?;
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("Gemfile"),
        "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\"\n",
    )
    .unwrap();
    let config = bundle(
        &proj,
        &argv(&bundler.config_local_args("path", "vendor/bundle")),
        false,
    );
    let install = config
        .status
        .success()
        .then(|| bundle(&proj, &["install"], false));
    if !install.as_ref().is_some_and(|i| i.status.success()) {
        println!("SKIP e2e_vendor_gem_build ({tag}): fixture `bundle install` failed");
        return None;
    }
    let lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
    let version = locked_gem_version(&lock, DEP).expect("resolved rack version");
    let mut ruby = Command::new("ruby");
    ruby.args(["-e", "puts Gem.ruby_api_version"]);
    cache_env::isolate(&mut ruby);
    let api = ruby.output().expect("failed to run ruby");
    let api = String::from_utf8_lossy(&api.stdout).trim().to_string();
    let installed_rb = proj
        .join("vendor/bundle/ruby")
        .join(&api)
        .join("gems")
        .join(format!("{DEP}-{version}"))
        .join("lib/rack.rb");
    let orig = std::fs::read(&installed_rb).expect("installed lib/rack.rb");
    let patched: Vec<u8> = [orig.as_slice(), b"\n# SOCKET-PATCH-VENDOR-E2E-MARKER\n"].concat();
    let purl = format!("pkg:gem/{DEP}@{version}");
    stage_patch_with_vuln(&proj, &purl, "lib/rack.rb", &orig, &patched);
    Some((tmp, proj, bundler, purl))
}

/// #2582: a `gem "rack"` line inside a `=begin` block, a heredoc body or
/// the `__END__` section is text, and vendored mode took it for rack's
/// declaration: it rewrote the text, left the Gemfile declaring nothing
/// new and gave the lock a direct `rack (= <version>)!`, so the next frozen
/// install failed. The declaration is now read from code alone. Where only
/// text names rack (a dependency of rack-test), the managed block is
/// appended; where the same line stands as text and as code, the code line
/// is the one wired. In each case the real bundler installs the pair
/// frozen and loads rack from the vendored copy, `vendor --check` passes
/// and the revert gives both files back byte for byte.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_reads_declarations_from_code_only() {
    let rack = "gem \"rack\", \"~> 3.1\"";
    let head = "source \"https://rubygems.org\"\n\n";
    let cases = [
        (
            "only text names rack",
            format!("{head}=begin\n{rack}\n=end\ngem \"rack-test\"\n"),
        ),
        (
            "only text names rack, CRLF",
            format!("{head}=begin\n{rack}\n=end\ngem \"rack-test\"\n").replace('\n', "\r\n"),
        ),
        (
            "=begin block above the declaration",
            format!("{head}=begin\n{rack}\n=end\n{rack}\n"),
        ),
        (
            "=begin block above the declaration, CRLF",
            format!("{head}=begin\n{rack}\n=end\n{rack}\n").replace('\n', "\r\n"),
        ),
        (
            "heredoc above the declaration",
            format!("{head}NOTE = <<TEXT\n{rack}\nTEXT\n{rack}\n"),
        ),
        (
            "data section below the declaration",
            format!("{head}{rack}\n__END__\n{rack}\n"),
        ),
    ];
    for (what, gemfile) in cases {
        let Some((_tmp, proj, _bundler, purl)) = staged_rack_project("non-code gem lines") else {
            return;
        };
        let cwd = proj.to_str().unwrap();
        std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
        let relock = bundle(&proj, &["install"], false);
        assert!(
            relock.status.success(),
            "{what}: installs before vendor (test premise):\n{}",
            String::from_utf8_lossy(&relock.stderr)
        );
        let lock_before = std::fs::read(proj.join("Gemfile.lock")).unwrap();

        let (code, stdout, stderr) =
            run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
        assert_eq!(
            code, 0,
            "{what}: vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["summary"]["applied"], 1, "{what}: {env}");
        let wired = std::fs::read_to_string(proj.join("Gemfile")).unwrap();
        // The text is as the user wrote it: every line of the Gemfile is
        // still there, but for the one declaration that was rewired.
        let nl = if gemfile.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        let text_twin = format!("{rack}{nl}");
        assert_eq!(
            wired.matches(&text_twin).count(),
            1,
            "{what}: the text keeps its `gem` line and nothing else does:\n{wired}"
        );

        let install = bundle(&proj, &["install"], true);
        assert!(
            install.status.success(),
            "{what}: frozen install of the wired Gemfile failed:\n{wired}\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        let probe = bundle(
            &proj,
            &[
                "exec",
                "ruby",
                "-e",
                "print Gem.loaded_specs.fetch(\"rack\").full_gem_path",
            ],
            true,
        );
        let loaded = String::from_utf8_lossy(&probe.stdout);
        assert!(
            probe.status.success() && loaded.contains(".socket/vendor/gem/"),
            "{what}: rack must load from the vendored path ({purl}), got {loaded:?}:\n{}",
            String::from_utf8_lossy(&probe.stderr)
        );
        let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--check", "--cwd", cwd]);
        assert_eq!(
            code, 0,
            "{what}: vendor --check after vendor.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );

        let (code, stdout, stderr) =
            run_socket(&proj, &["vendor", "--revert", "--json", "--cwd", cwd]);
        assert_eq!(
            code, 0,
            "{what}: revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            gemfile,
            "{what}: revert restores the Gemfile byte for byte"
        );
        assert_eq!(
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
            lock_before,
            "{what}: revert restores Gemfile.lock byte for byte"
        );
    }
}

/// Run `vendor` on a project whose manifest choice vendored mode cannot
/// follow (`loaded` is what the host bundler loads), and assert the refusal: a `gemfile_not_loaded` failure for the
/// gem, and every manifest and lock byte-untouched.
fn assert_vendor_refuses_unloaded_gemfile(proj: &Path, purl: &str, loaded: &str, files: &[&str]) {
    // The premise: the host bundler loads `loaded`.
    let probe = bundle(
        proj,
        &["exec", "ruby", "-e", "puts Bundler.default_gemfile"],
        false,
    );
    assert!(
        String::from_utf8_lossy(&probe.stdout)
            .trim()
            .ends_with(&format!("/{loaded}")),
        "bundler must load {loaded} (test premise):\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&probe.stdout),
        String::from_utf8_lossy(&probe.stderr)
    );
    let before: Vec<Vec<u8>> = files
        .iter()
        .map(|f| std::fs::read(proj.join(f)).unwrap())
        .collect();
    let (code, stdout, stderr) = run_socket(
        proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_ne!(
        code, 0,
        "vendor must not succeed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["summary"]["applied"], 0, "nothing vendored: {env}");
    let event = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["purl"] == purl)
        .unwrap_or_else(|| panic!("an event for {purl}: {env}"));
    assert_eq!(event["errorCode"], "gemfile_not_loaded", "event: {event}");
    for (file, before) in files.iter().zip(before) {
        assert_eq!(
            std::fs::read(proj.join(file)).unwrap(),
            before,
            "{file} must be byte-untouched"
        );
    }
    assert!(
        !proj.join(".socket/vendor/gem").exists(),
        "no vendored copy is written"
    );
}

/// #341: a `gems.rb` / `gems.locked` twin beside the Gemfile pair is what
/// bundler loads. Vendor used to wire the ignored Gemfile, exit 0, and
/// leave bundler installing upstream rack; it must refuse before any write.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_refuses_a_gems_rb_twin() {
    let Some((_tmp, proj, bundler, purl)) = staged_rack_project("gems.rb twin") else {
        return;
    };
    std::fs::copy(proj.join("Gemfile"), proj.join("gems.rb")).unwrap();
    std::fs::copy(proj.join("Gemfile.lock"), proj.join("gems.locked")).unwrap();
    // bundler >= 2 loads gems.rb; 1.x still reads the Gemfile first. The
    // twin is refused either way (vendor cannot tell which bundler runs).
    let loaded = if bundler.at_least(2, 0) {
        "gems.rb"
    } else {
        "Gemfile"
    };
    assert_vendor_refuses_unloaded_gemfile(
        &proj,
        &purl,
        loaded,
        &["Gemfile", "Gemfile.lock", "gems.rb", "gems.locked"],
    );
}

/// #390: `bundle config set --local gemfile Gemfile.next` (the dual-boot
/// layout) makes bundler load `Gemfile.next`. Vendor used to wire the
/// ignored Gemfile; it must refuse before any write.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_refuses_a_bundle_gemfile_dual_boot() {
    let Some((_tmp, proj, bundler, purl)) = staged_rack_project("dual boot") else {
        return;
    };
    std::fs::copy(proj.join("Gemfile"), proj.join("Gemfile.next")).unwrap();
    std::fs::copy(proj.join("Gemfile.lock"), proj.join("Gemfile.next.lock")).unwrap();
    let cfg = bundle(
        &proj,
        &argv(&bundler.config_local_args("gemfile", "Gemfile.next")),
        false,
    );
    assert!(cfg.status.success(), "bundle config set --local gemfile");
    assert_vendor_refuses_unloaded_gemfile(
        &proj,
        &purl,
        "Gemfile.next",
        &[
            "Gemfile",
            "Gemfile.lock",
            "Gemfile.next",
            "Gemfile.next.lock",
        ],
    );
}

/// #482: a direct dependency declared through `eval_gemfile` is invisible to
/// the Gemfile line grammar. Vendor used to treat it as transitive, append a
/// managed `path:` declaration, exit 0, and leave every `bundle install`
/// failing on the duplicate; it must refuse before any write.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_refuses_an_eval_gemfile_direct_dep() {
    let Some((_tmp, proj, _bundler, purl)) = staged_rack_project("eval_gemfile") else {
        return;
    };
    std::fs::write(proj.join("Gemfile.common"), "gem \"rack\", \"~> 3.1\"\n").unwrap();
    std::fs::write(
        proj.join("Gemfile"),
        "source \"https://rubygems.org\"\n\neval_gemfile \"Gemfile.common\"\n",
    )
    .unwrap();
    let relock = bundle(&proj, &["install"], false);
    assert!(
        relock.status.success(),
        "the eval_gemfile layout installs (test premise):\n{}",
        String::from_utf8_lossy(&relock.stderr)
    );
    let files = ["Gemfile", "Gemfile.common", "Gemfile.lock"];
    let before: Vec<Vec<u8>> = files
        .iter()
        .map(|f| std::fs::read(proj.join(f)).unwrap())
        .collect();
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_ne!(
        code, 0,
        "vendor must not succeed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["summary"]["applied"], 0, "nothing vendored: {env}");
    let event = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["purl"] == purl)
        .unwrap_or_else(|| panic!("an event for {purl}: {env}"));
    assert_eq!(
        event["errorCode"], "gemfile_declaration_not_editable",
        "event: {event}"
    );
    for (file, before) in files.iter().zip(before) {
        assert_eq!(
            std::fs::read(proj.join(file)).unwrap(),
            before,
            "{file} must be byte-untouched"
        );
    }
    assert!(
        !proj.join(".socket/vendor/gem").exists(),
        "no vendored copy is written"
    );
    // Bundler <= 2.0 persists `BUNDLE_FROZEN: "true"` into `.bundle/config`
    // on the frozen install below; the install after the remedy runs from
    // the committed config, as a developer's does.
    let bundle_config = proj.join(".bundle/config");
    let committed_config = std::fs::read(&bundle_config).unwrap();
    for frozen in [false, true] {
        let install = bundle(&proj, &["install"], frozen);
        assert!(
            install.status.success(),
            "bundle install (frozen: {frozen}) must still succeed:\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
    }
    std::fs::write(&bundle_config, &committed_config).unwrap();

    // #2151: the refusal names its way out, and following it works. The
    // literal line takes the hidden declaration's place: left next to it,
    // the vendored pin would be a second declaration that differs, which
    // bundler refuses.
    let error = event["error"].as_str().unwrap_or_default();
    assert!(
        error.contains(
            "one literal `gem \"rack\"` line in the Gemfile, in place of any other `gem` call \
             that declares it"
        ) && error.contains("`--mode agent`"),
        "the refusal names its ways out: {event}"
    );
    assert!(
        !error.contains("--mode hosted"),
        "hosted mode refuses this gem for the same reason: {event}"
    );
    std::fs::write(proj.join("Gemfile.common"), "# shared gems\n").unwrap();
    std::fs::write(
        proj.join("Gemfile"),
        "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\"\neval_gemfile \"Gemfile.common\"\n",
    )
    .unwrap();
    let relock = bundle(&proj, &["install"], false);
    assert!(
        relock.status.success(),
        "the Gemfile installs with the remedy followed (test premise):\n{}",
        String::from_utf8_lossy(&relock.stderr)
    );
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--json",
            "--offline",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "vendor failed with the remedy followed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(parse_json_envelope(&stdout)["summary"]["applied"], 1);
    let install = bundle(&proj, &["install"], true);
    assert!(
        install.status.success(),
        "frozen install of the vendored pair failed:\n{}",
        String::from_utf8_lossy(&install.stderr)
    );
}

/// A static `file://` rubygems source serving one empty gem,
/// `aaa-internal 1.0.0`. It writes the full-index files bundler reads from
/// a file remote (`specs.4.8.gz`, the quick gemspec, the `.gem`), so it
/// works without `gem generate_index` (no longer bundled with RubyGems).
fn private_gem_source(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let script = r#"
require "rubygems/package"
require "zlib"
require "fileutils"
spec = Gem::Specification.new do |s|
  s.name = "aaa-internal"
  s.version = "1.0.0"
  s.summary = "fixture"
  s.authors = ["fixture"]
  s.files = []
end
FileUtils.mkdir_p(["gems", "quick/Marshal.4.8"])
file = Gem::Package.build(spec)
FileUtils.mv(file, "gems/#{file}")
tuple = [[spec.name, spec.version, "ruby"]]
{ "specs.4.8.gz" => tuple, "latest_specs.4.8.gz" => tuple, "prerelease_specs.4.8.gz" => [] }.each do |f, v|
  Zlib::GzipWriter.open(f) { |gz| gz.write(Marshal.dump(v)) }
end
File.binwrite("quick/Marshal.4.8/#{spec.full_name}.gemspec.rz", Zlib::Deflate.deflate(Marshal.dump(spec)))
"#;
    let mut ruby = Command::new("ruby");
    ruby.args(["-e", script]).current_dir(dir);
    cache_env::isolate(&mut ruby);
    let out = ruby.output().expect("failed to run ruby");
    assert!(
        out.status.success(),
        "building the private gem source failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// #779: a Gemfile with a second rubygems source. Bundler 2.2+ writes one
/// GEM section per source, sorted by remote, so the `file://` source comes
/// first and rack sits in the second GEM section. Vendor used to fail with
/// "GEM specs has no entry". It must wire rack so a fresh frozen install
/// loads the patched copy, and `vendor --revert` must put rack back into
/// its own section, restoring the lock byte for byte.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_second_gem_section_fresh_checkout_and_revert() {
    let Some(bundler) = gate("second GEM section") else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("private-gems");
    private_gem_source(&repo);
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let gemfile_text = format!(
        "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\"\n\nsource \"file://{}\" do\n  gem \"aaa-internal\"\nend\n",
        repo.display()
    );
    std::fs::write(proj.join("Gemfile"), &gemfile_text).unwrap();
    let config = bundle(
        &proj,
        &argv(&bundler.config_local_args("path", "vendor/bundle")),
        false,
    );
    let install = config
        .status
        .success()
        .then(|| bundle(&proj, &["install"], false));
    if !install.as_ref().is_some_and(|i| i.status.success()) {
        println!(
            "SKIP e2e_vendor_gem_build (second GEM section): fixture `bundle install` failed:\n{}",
            install
                .map(|i| String::from_utf8_lossy(&i.stderr).into_owned())
                .unwrap_or_default()
        );
        return;
    }
    let lock_path = proj.join("Gemfile.lock");
    let gemfile_path = proj.join("Gemfile");
    let lock_before = std::fs::read(&lock_path).unwrap();
    let gemfile_before = std::fs::read(&gemfile_path).unwrap();
    let lock_text = String::from_utf8_lossy(&lock_before).into_owned();
    let version = locked_gem_version(&lock_text, DEP).expect("resolved rack version");
    if bundler.at_least(2, 2) {
        // The premise: rack is NOT in the first GEM section. (Bundler
        // <= 2.1 merges every rubygems remote into one GEM section; the
        // round trip below must hold on that layout too.)
        let sections: Vec<&str> = lock_text
            .split("\n\n")
            .filter(|s| s.starts_with("GEM\n"))
            .collect();
        let spec = format!("\n    {DEP} ({version})");
        assert!(
            sections.len() == 2 && !sections[0].contains(&spec) && sections[1].contains(&spec),
            "rack must sit in the second of two GEM sections (test premise):\n{lock_text}"
        );
    }

    let mut ruby = Command::new("ruby");
    ruby.args(["-e", "puts Gem.ruby_api_version"]);
    cache_env::isolate(&mut ruby);
    let api = ruby.output().expect("failed to run ruby");
    let api = String::from_utf8_lossy(&api.stdout).trim().to_string();
    let installed_rb = proj
        .join("vendor/bundle/ruby")
        .join(&api)
        .join("gems")
        .join(format!("{DEP}-{version}"))
        .join("lib/rack.rb");
    let orig = std::fs::read(&installed_rb).expect("installed lib/rack.rb");
    let marker = format!(
        "\n# SOCKET-PATCH-VENDOR-E2E-MARKER\nmodule Rack\n  SOCKET_PATCH_VENDOR_E2E = \"{UUID}\"\nend\n"
    );
    let patched: Vec<u8> = [orig.as_slice(), marker.as_bytes()].concat();
    let purl = format!("pkg:gem/{DEP}@{version}");
    stage_patch_with_vuln(&proj, &purl, "lib/rack.rb", &orig, &patched);

    let vendor_args = [
        "vendor",
        "--json",
        "--offline",
        "--cwd",
        proj.to_str().unwrap(),
    ];
    let (code, stdout, stderr) = run_socket(&proj, &vendor_args);
    assert_eq!(
        code, 0,
        "vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["summary"]["applied"], 1, "one package vendored: {env}");
    assert_eq!(env["summary"]["failed"], 0, "no failures: {env}");

    let copy_rel = format!(".socket/vendor/gem/{UUID}/{DEP}-{version}");
    let lock = std::fs::read_to_string(&lock_path).unwrap();
    assert!(
        lock.contains(&format!(
            "PATH\n  remote: {copy_rel}\n  specs:\n    {DEP} ({version})"
        )),
        "canonical PATH section missing from Gemfile.lock:\n{lock}"
    );
    assert!(
        lock.contains("    aaa-internal (1.0.0)"),
        "the private source's spec stays in its GEM section:\n{lock}"
    );

    // Fresh checkout: only the committable files, frozen install, and rack
    // loads the patched bytes from the vendored path.
    let fresh = tmp.path().join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(&gemfile_path, fresh.join("Gemfile")).unwrap();
    std::fs::copy(&lock_path, fresh.join("Gemfile.lock")).unwrap();
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
    common::fs_tree::copy_tree(&proj.join(".bundle"), &fresh.join(".bundle"));
    let lock_wired = std::fs::read(&lock_path).unwrap();
    let ci = bundle(&fresh, &["install"], true);
    assert!(
        ci.status.success(),
        "fresh-checkout frozen `bundle install` must succeed.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
    assert_eq!(
        std::fs::read(fresh.join("Gemfile.lock")).unwrap(),
        lock_wired,
        "frozen install must leave the committed Gemfile.lock byte-identical"
    );
    let probe = bundle(
        &fresh,
        &[
            "exec",
            "ruby",
            "-e",
            "require \"rack\"\n\
             abort \"probe constant missing after require\" unless defined?(Rack::SOCKET_PATCH_VENDOR_E2E)\n\
             puts $LOADED_FEATURES.grep(%r{/rack\\.rb\\z})",
        ],
        false,
    );
    assert!(
        probe.status.success(),
        "bundle exec runtime probe failed.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&probe.stdout),
        String::from_utf8_lossy(&probe.stderr),
    );
    assert!(
        String::from_utf8_lossy(&probe.stdout).contains(&format!("{copy_rel}/lib/rack.rb")),
        "rack must be loaded from the vendored path:\n{}",
        String::from_utf8_lossy(&probe.stdout)
    );

    // Idempotent re-run.
    let (code, stdout, stderr) = run_socket(&proj, &vendor_args);
    assert_eq!(
        code, 0,
        "re-vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(std::fs::read(&lock_path).unwrap(), lock_wired);

    // Revert: the spec goes back into the second GEM section.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--revert",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let renv = parse_json_envelope(&stdout);
    assert_eq!(renv["summary"]["removed"], 1, "one entry reverted: {renv}");
    assert_eq!(
        std::fs::read(&gemfile_path).unwrap(),
        gemfile_before,
        "revert must restore the Gemfile byte for byte"
    );
    assert_eq!(
        String::from_utf8(std::fs::read(&lock_path).unwrap()).unwrap(),
        lock_text,
        "revert must restore Gemfile.lock byte for byte"
    );
    assert!(!proj.join(".socket/vendor").exists());
}

/// #847: a declaration whose version comes from a splat, a method call or
/// a constant. Vendor used to carry that positional argument after the
/// inserted `path:` keyword, a Ruby syntax error, and exit 0 with a Gemfile
/// every `bundle` command failed to parse. The exact pin supersedes it, so
/// it is dropped like a quoted constraint (`require: false` survives). The
/// real bundler must parse the rewritten Gemfile, install it frozen and load
/// rack from the vendored path; revert restores the original bytes.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_drops_positional_constraints() {
    for gemfile in [
        "source \"https://rubygems.org\"\n\nRV = [\"~> 3.1\"]\ngem \"rack\", *RV\n",
        "source \"https://rubygems.org\"\n\ngem \"rack\", ENV.fetch(\"SOCKET_E2E_RV\", \"~> 3.1\")\n",
        "source \"https://rubygems.org\"\n\nRACK_VERSION = \"~> 3.1\"\ngem \"rack\", RACK_VERSION, require: false\n",
    ] {
        let Some((_tmp, proj, _bundler, purl)) = staged_rack_project("positional args") else {
            return;
        };
        std::fs::write(proj.join("Gemfile"), gemfile).unwrap();
        let relock = bundle(&proj, &["install"], false);
        assert!(
            relock.status.success(),
            "{gemfile:?} installs before vendor (test premise):\n{}",
            String::from_utf8_lossy(&relock.stderr)
        );
        let lock_before = std::fs::read(proj.join("Gemfile.lock")).unwrap();

        let (code, stdout, stderr) = run_socket(
            &proj,
            &[
                "vendor",
                "--json",
                "--offline",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        );
        assert_eq!(
            code, 0,
            "{gemfile:?}: vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["summary"]["applied"], 1, "{gemfile:?}: {env}");
        let wired = std::fs::read_to_string(proj.join("Gemfile")).unwrap();

        let install = bundle(&proj, &["install"], true);
        assert!(
            install.status.success(),
            "{gemfile:?}: frozen install of the rewritten Gemfile failed:\n{wired}\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        let probe = bundle(
            &proj,
            &[
                "exec",
                "ruby",
                "-e",
                "print Gem.loaded_specs.fetch(\"rack\").full_gem_path",
            ],
            true,
        );
        let loaded = String::from_utf8_lossy(&probe.stdout);
        assert!(
            probe.status.success() && loaded.contains(".socket/vendor/gem/"),
            "{gemfile:?}: rack must load from the vendored path ({purl}), got {loaded:?}:\n{}",
            String::from_utf8_lossy(&probe.stderr)
        );

        let (code, stdout, stderr) = run_socket(
            &proj,
            &[
                "vendor",
                "--revert",
                "--json",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        );
        assert_eq!(
            code, 0,
            "{gemfile:?}: revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            gemfile,
            "revert restores the Gemfile byte-identical"
        );
        assert_eq!(
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
            lock_before,
            "revert restores Gemfile.lock byte-identical"
        );
    }
}

/// What the application sees of rack: whether `Bundler.require` loads it,
/// and the groups and `require:` setting of its declaration.
fn rack_declaration_probe(proj: &Path) -> String {
    let probe = bundle(
        proj,
        &[
            "exec",
            "ruby",
            "-e",
            "require \"bundler/setup\"; Bundler.require; \
             dep = Bundler.definition.dependencies.find { |d| d.name == \"rack\" }; \
             print [defined?(Rack) ? \"loaded\" : \"not loaded\", dep.groups.inspect, \
             dep.autorequire.inspect].join(\" | \")",
        ],
        false,
    );
    assert!(
        probe.status.success(),
        "the declaration probe failed:\n{}",
        String::from_utf8_lossy(&probe.stderr)
    );
    String::from_utf8_lossy(&probe.stdout).into_owned()
}

/// #2518: bundler takes a trailing Hash as a `gem` call's options. The
/// vendored rewrite used to drop a `{ … }` literal or a constant holding
/// the options as a version requirement: `vendor` said `success`, the
/// frozen install passed, and from then on `Bundler.require` loaded a gem
/// declared `require: false`, in the default group. It refuses before any
/// write instead, and the application loads what it did before.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_refuses_a_trailing_options_hash() {
    for (gemfile, seen) in [
        (
            "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\", { require: false }\n",
            "not loaded | [:default] | []",
        ),
        (
            "source \"https://rubygems.org\"\n\nOPTS = { require: false, group: :web }\ngem \"rack\", \"~> 3.1\", OPTS\n",
            "not loaded | [:web] | []",
        ),
        // #2614: the same below Ruby that prints a message with an
        // apostrophe, as a `%( … )` string and as a heredoc after a
        // command call.
        (
            "source \"https://rubygems.org\"\n\nputs %(Don't run bundler as root) if ENV[\"WARN_ROOT\"]\ngem \"rack\", \"~> 3.1\", { require: false }\n",
            "not loaded | [:default] | []",
        ),
        (
            "source \"https://rubygems.org\"\n\nOPTS = { require: false, group: :web }\nwarn <<MSG if ENV[\"WARN_ROOT\"]\nDon't run bundler as root\nMSG\ngem \"rack\", \"~> 3.1\", OPTS\n",
            "not loaded | [:web] | []",
        ),
    ] {
        let Some((_tmp, proj, _bundler, purl)) = staged_rack_project("options hash") else {
            return;
        };
        std::fs::write(proj.join("Gemfile"), gemfile).unwrap();
        let relock = bundle(&proj, &["install"], false);
        assert!(
            relock.status.success(),
            "{gemfile:?} installs before vendor (test premise):\n{}",
            String::from_utf8_lossy(&relock.stderr)
        );
        let lock_before = std::fs::read(proj.join("Gemfile.lock")).unwrap();
        assert_eq!(
            rack_declaration_probe(&proj),
            seen,
            "{gemfile:?}: bundler reads the hash as the options (test premise)"
        );

        let (code, stdout, stderr) = run_socket(
            &proj,
            &[
                "vendor",
                "--json",
                "--offline",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        );
        assert_ne!(
            code, 0,
            "{gemfile:?}: vendor must not succeed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["summary"]["applied"], 0, "{gemfile:?}: {env}");
        let event = env["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["purl"] == purl.as_str())
            .unwrap_or_else(|| panic!("an event for {purl}: {env}"));
        assert_eq!(
            event["errorCode"], "gemfile_declaration_not_editable",
            "{gemfile:?}: {event}"
        );
        assert!(
            event.to_string().contains("`key: value` arguments"),
            "{gemfile:?}: the refusal names the spelling that is kept: {event}"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            gemfile,
            "the Gemfile is byte-untouched"
        );
        assert_eq!(
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
            lock_before,
            "Gemfile.lock is byte-untouched"
        );
        assert!(
            !proj.join(".socket/vendor/gem").exists(),
            "no vendored copy is written"
        );
        assert_eq!(
            rack_declaration_probe(&proj),
            seen,
            "{gemfile:?}: the application loads what it did before"
        );
    }
}

/// #2325: after the project drops a vendored gem (`bundle remove`) or moves
/// it to another release, nothing bundler reads names the vendored copy any
/// more. `vendor --check` reports the dead entry, and each undo command
/// then cleans it up: the copy and its ledger record go, the user's
/// Gemfile and Gemfile.lock stay byte for byte, a frozen install still
/// passes, and `vendor --check` is green again.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_dropped_gem_is_cleaned_up_by_every_undo_command() {
    // How the project drops the gem, and the command that cleans up.
    let cases: [(&str, &[&str]); 4] = [
        ("remove", &["vendor", "--revert"]),
        ("remove", &["rollback"]),
        ("remove", &["remove", "--yes"]),
        ("upgrade", &["vendor", "--revert"]),
    ];
    for (how, undo) in cases {
        let what = format!("{how}, then `{}`", undo.join(" "));
        let Some((_tmp, proj, _bundler, purl)) = staged_rack_project("dropped gem") else {
            return;
        };
        let cwd = proj.to_str().unwrap();
        let (code, stdout, stderr) =
            run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
        assert_eq!(code, 0, "{what}: vendor failed.\n{stdout}\n{stderr}");
        let uuid_dir = proj.join(".socket/vendor/gem").join(UUID);
        assert!(uuid_dir.is_dir(), "{what}: vendored copy written");

        // The user's edit, with real bundler.
        let edit = match how {
            // Bundler <= 2.1 edits only the Gemfile on `remove`; the
            // install that follows re-locks, as it does for such a user.
            "remove" => {
                let remove = bundle(&proj, &["remove", DEP], false);
                assert!(
                    remove.status.success(),
                    "{what}: `bundle remove` (test premise):\n{}",
                    String::from_utf8_lossy(&remove.stderr)
                );
                bundle(&proj, &["install"], false)
            }
            _ => {
                let version = purl.rsplit('@').next().unwrap();
                let other = if version == "3.1.8" { "3.1.9" } else { "3.1.8" };
                std::fs::write(
                    proj.join("Gemfile"),
                    format!("source \"https://rubygems.org\"\n\ngem \"rack\", \"{other}\"\n"),
                )
                .unwrap();
                bundle(&proj, &["install"], false)
            }
        };
        assert!(
            edit.status.success(),
            "{what}: the user's bundler command (test premise):\n{}",
            String::from_utf8_lossy(&edit.stderr)
        );
        let gemfile = std::fs::read(proj.join("Gemfile")).unwrap();
        let lock = std::fs::read(proj.join("Gemfile.lock")).unwrap();
        for file in [&gemfile, &lock] {
            assert!(
                !String::from_utf8_lossy(file).contains(".socket/vendor"),
                "{what}: bundler left no reference to the vendored copy (test premise)"
            );
        }
        let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--check", "--cwd", cwd]);
        assert!(
            code == 1 && format!("{stdout}{stderr}").contains("wiring missing"),
            "{what}: vendor --check reports the dead entry.\n{stdout}\n{stderr}"
        );

        // The clean-up.
        let mut args: Vec<&str> = undo.to_vec();
        if undo[0] != "vendor" {
            args.push(&purl);
        }
        args.extend(["--json", "--cwd", cwd]);
        let (code, stdout, stderr) = run_socket(&proj, &args);
        assert_eq!(
            code, 0,
            "{what}: failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["status"], "success", "{what}: {env}");
        let all = format!("{stdout}{stderr}");
        assert!(
            !all.contains("drift"),
            "{what}: a dropped gem is not reported as drift:\n{all}"
        );

        assert!(!uuid_dir.exists(), "{what}: the dead copy is removed");
        let state = proj.join(".socket/vendor/state.json");
        assert!(
            !state.exists() || !std::fs::read_to_string(&state).unwrap().contains(UUID),
            "{what}: the ledger record is dropped"
        );
        assert_eq!(
            std::fs::read(proj.join("Gemfile")).unwrap(),
            gemfile,
            "{what}: the user's Gemfile is left alone"
        );
        assert_eq!(
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
            lock,
            "{what}: the user's Gemfile.lock is left alone"
        );
        let install = bundle(&proj, &["install"], true);
        assert!(
            install.status.success(),
            "{what}: a frozen install passes after the clean-up:\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        // `remove` drops the manifest's patch too, so the audit has nothing
        // left to hold the project to. The other two keep that patch, which
        // the audit then reports as not vendored: no longer a dead entry.
        let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--check", "--cwd", cwd]);
        let audit = format!("{stdout}{stderr}");
        assert!(
            !audit.contains("wiring missing") && !audit.contains(UUID),
            "{what}: vendor --check no longer reports the dead entry:\n{audit}"
        );
        if undo[0] == "remove" {
            assert_eq!(code, 0, "{what}: vendor --check is green again:\n{audit}");
        }
    }
}

/// #2338: the user edits the Gemfile line of a vendored gem (an option
/// added, the line moved into a `group` block, the quotes switched).
/// Bundler takes the edited pair as it is, with the lock unchanged, and
/// `vendor --check` passes. Each undo command then reverts the gem: the
/// line gets its version requirement back, loses the `path:` and keeps the
/// edit, the lock is the pre-vendor one byte for byte, the copy and its
/// ledger record go, and a frozen install passes.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_edited_gemfile_line_is_undone_by_every_undo_command() {
    const ORIGINAL_LINE: &str = "gem \"rack\", \"~> 3.1\"";
    // The user's edit of a `gem` line, and the command that undoes the
    // vendoring.
    type Edit = fn(&str) -> String;
    let cases: [(&str, Edit, &[&str]); 4] = [
        (
            "require: false added",
            |line| format!("{line}, require: false"),
            &["vendor", "--revert"],
        ),
        (
            "moved into a group block",
            |line| format!("group :test do\n  {line}\nend"),
            &["rollback"],
        ),
        (
            "group: option added",
            |line| format!("{line}, group: :web"),
            &["remove", "--yes"],
        ),
        (
            "quotes switched",
            |line| line.replace('"', "'"),
            &["rollback"],
        ),
    ];
    for (how, edit, undo) in cases {
        let what = format!("{how}, then `{}`", undo.join(" "));
        let Some((_tmp, proj, _bundler, purl)) = staged_rack_project("edited line") else {
            return;
        };
        let cwd = proj.to_str().unwrap();
        let original_gemfile = std::fs::read_to_string(proj.join("Gemfile")).unwrap();
        assert!(original_gemfile.contains(ORIGINAL_LINE), "test premise");
        let original_lock = std::fs::read(proj.join("Gemfile.lock")).unwrap();
        let (code, stdout, stderr) =
            run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
        assert_eq!(code, 0, "{what}: vendor failed.\n{stdout}\n{stderr}");
        let uuid_dir = proj.join(".socket/vendor/gem").join(UUID);
        assert!(uuid_dir.is_dir(), "{what}: vendored copy written");
        let vendored_lock = std::fs::read(proj.join("Gemfile.lock")).unwrap();

        // The user's edit: bundler takes the pair as it is.
        let wired = std::fs::read_to_string(proj.join("Gemfile")).unwrap();
        let wired_line = wired
            .lines()
            .find(|l| l.contains("path:"))
            .expect("the wired line");
        let edited = wired.replace(wired_line, &edit(wired_line));
        std::fs::write(proj.join("Gemfile"), &edited).unwrap();
        for frozen in [false, true] {
            let install = bundle(&proj, &["install"], frozen);
            assert!(
                install.status.success(),
                "{what}: bundler accepts the edited pair (test premise, frozen: {frozen}):\n{}",
                String::from_utf8_lossy(&install.stderr)
            );
        }
        assert_eq!(
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
            vendored_lock,
            "{what}: the edit leaves the lock as vendor wrote it (test premise)"
        );
        let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--check", "--cwd", cwd]);
        assert_eq!(
            code, 0,
            "{what}: vendor --check takes the edited line as wired.\n{stdout}\n{stderr}"
        );

        // The undo.
        let mut args: Vec<&str> = undo.to_vec();
        if undo[0] != "vendor" {
            args.push(&purl);
        }
        args.extend(["--json", "--cwd", cwd]);
        let (code, stdout, stderr) = run_socket(&proj, &args);
        assert_eq!(
            code, 0,
            "{what}: failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["status"], "success", "{what}: {env}");
        let all = format!("{stdout}{stderr}");
        assert!(
            !all.contains("drift"),
            "{what}: a still-wired line is not reported as drift:\n{all}"
        );

        assert!(!uuid_dir.exists(), "{what}: the copy is removed");
        let state = proj.join(".socket/vendor/state.json");
        assert!(
            !state.exists() || !std::fs::read_to_string(&state).unwrap().contains(UUID),
            "{what}: the ledger record is dropped"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            original_gemfile.replace(ORIGINAL_LINE, &edit(ORIGINAL_LINE)),
            "{what}: the requirement is back, the `path:` is gone and the edit is kept"
        );
        assert_eq!(
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
            original_lock,
            "{what}: the lock is the pre-vendor one"
        );
        let install = bundle(&proj, &["install"], true);
        assert!(
            install.status.success(),
            "{what}: a frozen install passes after the undo:\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
    }
}

/// #2782: `rubocop -a` requotes the declaration the vendored scan wrote
/// and, when it is over 120 characters, wraps its last option onto the
/// next line. Bundler takes the wrapped pair as it is, with the lock
/// unchanged, and `vendor --check` passes. Each undo command then reverts
/// the gem. The managed block of a transitive gem goes whole and the
/// Gemfile is the pre-vendor one byte for byte; a declared gem's line gets
/// its requirement back on one line with the option kept. The lock is the
/// pre-vendor one, the copy and its ledger record go, and a frozen install
/// passes.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_wrapped_gemfile_line_is_undone_by_every_undo_command() {
    const DECLARED: &str = "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\"\n";
    const TRANSITIVE: &str = "source \"https://rubygems.org\"\n\ngem \"rack-test\"\n";
    // What `rubocop -a` leaves of the wired line.
    let wrap = |line: &str| {
        let code = line.strip_suffix(", require: false").unwrap_or(line);
        format!(
            "{},\n                      require: false",
            code.replace('"', "'")
        )
    };
    let cases: [(&str, &str, &[&str]); 6] = [
        (TRANSITIVE, "\n", &["rollback"]),
        (TRANSITIVE, "\r\n", &["remove", "--yes"]),
        (TRANSITIVE, "\n", &["vendor", "--revert"]),
        (DECLARED, "\r\n", &["rollback"]),
        (DECLARED, "\n", &["remove", "--yes"]),
        (DECLARED, "\n", &["vendor", "--revert"]),
    ];
    for (gemfile, nl, undo) in cases {
        let transitive = gemfile == TRANSITIVE;
        let gemfile = gemfile.replace('\n', nl);
        let what = format!(
            "{} gem, {nl:?} lines, then `{}`",
            if transitive { "transitive" } else { "declared" },
            undo.join(" ")
        );
        let Some((_tmp, proj, _bundler, purl)) = staged_rack_project("wrapped line") else {
            return;
        };
        let cwd = proj.to_str().unwrap();
        std::fs::write(proj.join("Gemfile"), &gemfile).unwrap();
        let relock = bundle(&proj, &["install"], false);
        assert!(
            relock.status.success(),
            "{what}: installs before vendor (test premise):\n{}",
            String::from_utf8_lossy(&relock.stderr)
        );
        let original_lock = std::fs::read(proj.join("Gemfile.lock")).unwrap();
        let (code, stdout, stderr) =
            run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
        assert_eq!(code, 0, "{what}: vendor failed.\n{stdout}\n{stderr}");
        let uuid_dir = proj.join(".socket/vendor/gem").join(UUID);
        assert!(uuid_dir.is_dir(), "{what}: vendored copy written");
        let vendored_lock = std::fs::read(proj.join("Gemfile.lock")).unwrap();

        // The formatter's edit: bundler takes the pair as it is.
        let wired = std::fs::read_to_string(proj.join("Gemfile")).unwrap();
        let wired_line = wired
            .lines()
            .find(|l| l.contains("path:"))
            .expect("the wired line");
        assert_eq!(
            wired_line.ends_with(", require: false"),
            transitive,
            "{what}: the line vendor writes (test premise):\n{wired}"
        );
        let edited = wired.replace(wired_line, &wrap(wired_line).replace('\n', nl));
        assert_eq!(
            edited.lines().count(),
            wired.lines().count() + 1,
            "{what}: the declaration is wrapped (test premise):\n{edited}"
        );
        std::fs::write(proj.join("Gemfile"), &edited).unwrap();
        for frozen in [false, true] {
            let install = bundle(&proj, &["install"], frozen);
            assert!(
                install.status.success(),
                "{what}: bundler accepts the wrapped pair (test premise, frozen: {frozen}):\n{}",
                String::from_utf8_lossy(&install.stderr)
            );
        }
        assert_eq!(
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
            vendored_lock,
            "{what}: the edit leaves the lock as vendor wrote it (test premise)"
        );
        let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--check", "--cwd", cwd]);
        assert_eq!(
            code, 0,
            "{what}: vendor --check takes the wrapped line as wired.\n{stdout}\n{stderr}"
        );

        // The undo.
        let mut args: Vec<&str> = undo.to_vec();
        if undo[0] != "vendor" {
            args.push(&purl);
        }
        args.extend(["--json", "--cwd", cwd]);
        let (code, stdout, stderr) = run_socket(&proj, &args);
        assert_eq!(
            code, 0,
            "{what}: failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["status"], "success", "{what}: {env}");
        let all = format!("{stdout}{stderr}");
        assert!(
            !all.contains("drift"),
            "{what}: a still-wired declaration is not reported as drift:\n{all}"
        );

        assert!(!uuid_dir.exists(), "{what}: the copy is removed");
        let state = proj.join(".socket/vendor/state.json");
        assert!(
            !state.exists() || !std::fs::read_to_string(&state).unwrap().contains(UUID),
            "{what}: the ledger record is dropped"
        );
        let restored = if transitive {
            gemfile.clone()
        } else {
            gemfile.replace(
                "gem \"rack\", \"~> 3.1\"",
                "gem 'rack', '~> 3.1', require: false",
            )
        };
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            restored,
            "{what}: the Gemfile no longer names the copy"
        );
        assert_eq!(
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
            original_lock,
            "{what}: the lock is the pre-vendor one"
        );
        let install = bundle(&proj, &["install"], true);
        assert!(
            install.status.success(),
            "{what}: a frozen install passes after the undo:\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
    }
}

/// #2903: a newer patch vendored over the managed block of a transitive gem
/// that a formatter wrapped (what `rubocop -a` leaves of a block line over
/// 120 characters), then each undo command: the block goes whole, the copy
/// and its ledger record go, and both files are the pre-vendor ones byte
/// for byte, as they are after a patch update over a block nothing wrapped.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_wrapped_managed_block_is_undone_after_a_patch_update() {
    const TRANSITIVE: &str = "source \"https://rubygems.org\"\n\ngem \"rack-test\"\n";
    let undos: [&[&str]; 3] = [&["vendor", "--revert"], &["rollback"], &["remove", "--yes"]];
    let mut failures = Vec::new();
    for wrapped in [false, true] {
        for undo in undos {
            let what = format!(
                "{} block, a newer patch, then `{}`",
                if wrapped { "wrapped" } else { "unwrapped" },
                undo.join(" ")
            );
            let Some((_tmp, proj, _bundler, purl)) = staged_rack_project("wrapped block update")
            else {
                return;
            };
            let cwd = proj.to_str().unwrap();
            std::fs::write(proj.join("Gemfile"), TRANSITIVE).unwrap();
            let relock = bundle(&proj, &["install"], false);
            assert!(relock.status.success(), "{what}: installs before vendor");
            let original_lock = std::fs::read(proj.join("Gemfile.lock")).unwrap();
            let version = purl.rsplit('@').next().unwrap();
            let installed = std::fs::read_dir(proj.join("vendor/bundle/ruby"))
                .unwrap()
                .flatten()
                .map(|api| {
                    api.path()
                        .join("gems")
                        .join(format!("{DEP}-{version}"))
                        .join("lib/rack.rb")
                })
                .find(|lib| lib.is_file())
                .expect("installed lib/rack.rb");
            let orig = std::fs::read(&installed).unwrap();
            let vendor = ["vendor", "--json", "--offline", "--cwd", cwd];
            let (code, stdout, stderr) = run_socket(&proj, &vendor);
            assert_eq!(code, 0, "{what}: vendor failed.\n{stdout}\n{stderr}");

            if wrapped {
                // The formatter's edit, as in the test above.
                let wired = std::fs::read_to_string(proj.join("Gemfile")).unwrap();
                let line = wired.lines().find(|l| l.contains("path:")).unwrap();
                let code_part = line
                    .strip_suffix(", require: false")
                    .expect("the block line");
                let edited = wired.replace(
                    line,
                    &format!(
                        "{},\n                      require: false",
                        code_part.replace('"', "'")
                    ),
                );
                std::fs::write(proj.join("Gemfile"), edited).unwrap();
            }

            // The newer patch of the same release.
            let next: Vec<u8> = [orig.as_slice(), b"\n# SOCKET-PATCH-NEXT-MARKER\n"].concat();
            stage_patches_with_vuln(
                &proj,
                &[(purl.clone(), UUID_NEXT.to_string())],
                "lib/rack.rb",
                &orig,
                &next,
            );
            let (code, stdout, stderr) = run_socket(&proj, &vendor);
            assert_eq!(
                code, 0,
                "{what}: the patch update failed.\n{stdout}\n{stderr}"
            );
            let next_dir = proj.join(".socket/vendor/gem").join(UUID_NEXT);
            assert!(next_dir.is_dir(), "{what}: the newer copy is vendored");
            assert!(
                bundle(&proj, &["install"], true).status.success(),
                "{what}: a frozen install takes the updated pair (test premise)"
            );
            let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--check", "--cwd", cwd]);
            assert_eq!(
                code, 0,
                "{what}: vendor --check passes.\n{stdout}\n{stderr}"
            );

            // The undo.
            let mut args: Vec<&str> = undo.to_vec();
            if undo[0] != "vendor" {
                args.push(&purl);
            }
            args.extend(["--json", "--cwd", cwd]);
            let (code, stdout, _stderr) = run_socket(&proj, &args);
            let env = parse_json_envelope(&stdout);
            let codes: Vec<&str> = env["events"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|e| e["errorCode"].as_str())
                .collect();
            let gemfile_back = std::fs::read_to_string(proj.join("Gemfile")).unwrap() == TRANSITIVE;
            let lock_back = std::fs::read(proj.join("Gemfile.lock")).unwrap() == original_lock;
            if code != 0 || next_dir.exists() || !gemfile_back || !lock_back {
                failures.push(format!(
                    "{what}: exit {code}, status {}, {codes:?}; the copy {}; the Gemfile {}; the lock {}",
                    env["status"],
                    if next_dir.exists() { "is kept" } else { "is removed" },
                    if gemfile_back { "is the pre-vendor one" } else { "still names the copy" },
                    if lock_back { "is the pre-vendor one" } else { "still names the copy" },
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "a vendored gem no undo command removes:\n{}",
        failures.join("\n")
    );
}

/// #1821: vendoring over a CRLF Gemfile keeps every line CRLF (the rewired
/// `gem` line used to end in a bare LF), a real frozen install accepts the
/// result, and revert restores the Gemfile byte for byte.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_keeps_a_crlf_gemfile_crlf() {
    for gemfile in [
        "source \"https://rubygems.org\"\r\n\r\ngem \"rack\", \"~> 3.1\"\r\n",
        "source \"https://rubygems.org\"\r\n\r\ngem \"rack\", \"~> 3.1\", require: false # pinned\r\n",
    ] {
        let Some((_tmp, proj, _bundler, _purl)) = staged_rack_project("crlf gemfile") else {
            return;
        };
        std::fs::write(proj.join("Gemfile"), gemfile).unwrap();
        let relock = bundle(&proj, &["install"], false);
        assert!(
            relock.status.success(),
            "{gemfile:?} installs before vendor (test premise):\n{}",
            String::from_utf8_lossy(&relock.stderr)
        );
        let lock_before = std::fs::read(proj.join("Gemfile.lock")).unwrap();

        let (code, stdout, stderr) = run_socket(
            &proj,
            &[
                "vendor",
                "--json",
                "--offline",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        );
        assert_eq!(
            code, 0,
            "{gemfile:?}: vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["summary"]["applied"], 1, "{gemfile:?}: {env}");
        let wired = std::fs::read_to_string(proj.join("Gemfile")).unwrap();
        assert!(
            wired.contains(".socket/vendor/gem/")
                && wired.matches("\r\n").count() == wired.matches('\n').count()
                && wired.matches("\r\n").count() == wired.matches('\r').count(),
            "{gemfile:?}: the vendored Gemfile must stay CRLF throughout: {wired:?}"
        );

        let install = bundle(&proj, &["install"], true);
        assert!(
            install.status.success(),
            "{gemfile:?}: frozen install of the rewritten Gemfile failed:\n{wired}\n{}",
            String::from_utf8_lossy(&install.stderr)
        );

        let (code, stdout, stderr) = run_socket(
            &proj,
            &[
                "vendor",
                "--revert",
                "--json",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        );
        assert_eq!(
            code, 0,
            "{gemfile:?}: revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            gemfile,
            "revert restores the Gemfile byte-identical"
        );
        assert_eq!(
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
            lock_before,
            "revert restores Gemfile.lock byte-identical"
        );
    }
}

/// The gem library a #985 project builds: its gemspec declares rack as a
/// development dependency. Writes `Gemfile` (the given body), the gemspec
/// and its lib, then installs unfrozen (see [`gemspec_library_declaring`]).
fn gemspec_library(proj: &Path, gemfile: &str) {
    gemspec_library_declaring(
        proj,
        gemfile,
        "s.add_development_dependency \"rack\", \">= 3\"",
    );
}

/// [`gemspec_library`] with the gemspec's development-dependency code
/// spelled as `declaration` (inside the `Gem::Specification.new do |s|`
/// block).
///
/// The install is a developer's unfrozen one, whatever ran before it.
/// Bundler <= 2.0 persists `BUNDLE_FROZEN: "true"` into `.bundle/config`
/// when an install runs frozen, and would then refuse the Gemfile this
/// writes whenever it changes the dependencies (#2648, #2680). So the
/// setting is taken back out of the config first, here and not in each
/// test that follows a frozen install with another library.
fn gemspec_library_declaring(proj: &Path, gemfile: &str, declaration: &str) {
    let bundle_config = proj.join(".bundle/config");
    let config = match std::fs::read_to_string(&bundle_config) {
        Ok(config) => config,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => panic!("read {}: {e}", bundle_config.display()),
    };
    let unfrozen: String = config
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("BUNDLE_FROZEN:"))
        .collect();
    if unfrozen != config {
        std::fs::write(&bundle_config, unfrozen).unwrap();
    }
    std::fs::write(proj.join("Gemfile"), gemfile).unwrap();
    std::fs::create_dir_all(proj.join("lib")).unwrap();
    std::fs::write(proj.join("lib/mylib.rb"), "module Mylib; end\n").unwrap();
    std::fs::write(
        proj.join("mylib.gemspec"),
        format!(
            "Gem::Specification.new do |s|\n  s.name = \"mylib\"\n  s.version = \"0.1.0\"\n  \
             s.summary = \"x\"\n  s.authors = [\"x\"]\n  s.files = [\"lib/mylib.rb\"]\n  \
             {declaration}\nend\n"
        ),
    )
    .unwrap();
    let relock = bundle(proj, &["install"], false);
    assert!(
        relock.status.success(),
        "the gem library installs before vendor (test premise):\n{}\n{}",
        String::from_utf8_lossy(&relock.stdout),
        String::from_utf8_lossy(&relock.stderr)
    );
}

/// #985: a gem library whose Gemfile's `gemspec` directive declares rack as
/// a development dependency, and whose Gemfile declares rack AFTER the
/// directive. Bundler 2.7+ merges the two requirements, and for a path gem
/// it then rejects even the lock it writes itself under frozen mode, so
/// vendoring refuses before any write (before the fix it wrote a pair whose
/// frozen install exited 16) and names the remedy. With the `gem` line moved
/// above `gemspec`, the vendored pair installs frozen and reverts cleanly.
/// Bundler < 2.7 never merges and vendors either order.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_gemspec_dev_dependency_refuses_or_installs_frozen() {
    let Some((_tmp, proj, bundler, purl)) = staged_rack_project("gemspec dev dependency") else {
        return;
    };
    let after = "source \"https://rubygems.org\"\n\ngemspec\n\ngem \"rack\", \"~> 3.1\"\n";
    let before = "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\"\n\ngemspec\n";
    let vendor = |proj: &Path| {
        run_socket(
            proj,
            &[
                "vendor",
                "--json",
                "--offline",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        )
    };

    if bundler.at_least(2, 7) {
        gemspec_library(&proj, after);
        let lock_before = std::fs::read(proj.join("Gemfile.lock")).unwrap();
        let (code, stdout, stderr) = vendor(&proj);
        assert_ne!(
            code, 0,
            "vendor must refuse.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["summary"]["applied"], 0, "nothing vendored: {env}");
        let event = env["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["purl"] == purl)
            .unwrap_or_else(|| panic!("an event for {purl}: {env}"));
        assert_eq!(
            event["errorCode"], "gemfile_declaration_not_editable",
            "event: {event}"
        );
        assert!(
            event["error"]
                .as_str()
                .is_some_and(|e| e.contains("above `gemspec`")),
            "the refusal names the remedy: {event}"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            after
        );
        assert_eq!(
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
            lock_before
        );
        assert!(
            !proj.join(".socket/vendor/gem").exists(),
            "no vendored copy is written"
        );
    }

    // The remedy (and, on bundler < 2.7, either order): vendored, frozen.
    let gemfile = if bundler.at_least(2, 7) {
        before
    } else {
        after
    };
    gemspec_library(&proj, gemfile);
    let lock_before = std::fs::read(proj.join("Gemfile.lock")).unwrap();
    let (code, stdout, stderr) = vendor(&proj);
    assert_eq!(
        code, 0,
        "vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    let wired = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
    let version = purl.rsplit('@').next().unwrap();
    assert!(
        wired.contains(&format!("  rack (= {version})!\n")),
        "exact pin:\n{wired}"
    );
    let install = bundle(&proj, &["install"], true);
    assert!(
        install.status.success(),
        "frozen install of the vendored pair failed:\n{wired}\n{}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        wired,
        "the frozen install keeps the lock byte-identical"
    );
    let probe = bundle(
        &proj,
        &[
            "exec",
            "ruby",
            "-e",
            "print Gem.loaded_specs.fetch(\"rack\").full_gem_path",
        ],
        true,
    );
    let loaded = String::from_utf8_lossy(&probe.stdout);
    assert!(
        probe.status.success() && loaded.contains(".socket/vendor/gem/"),
        "rack must load from the vendored path ({purl}), got {loaded:?}:\n{}",
        String::from_utf8_lossy(&probe.stderr)
    );
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--revert",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
        gemfile,
        "revert restores the Gemfile byte-identical"
    );
    assert_eq!(
        std::fs::read(proj.join("Gemfile.lock")).unwrap(),
        lock_before,
        "revert restores Gemfile.lock byte-identical"
    );
}

/// #2548: the #985 project, with the gemspec's development dependency on
/// rack declared through a loop, or in a call broken after `(`. Bundler
/// merges it all the same, but the gemspec read as declaring none, so
/// `vendor` exited 0 over a pair whose frozen install exited 16. Vendoring
/// now refuses before any write, for each spelling, and names the remedy.
/// The remedy holds whatever the gemspec says: with the `gem` line above
/// `gemspec`, each of the same gemspecs vendors and installs frozen.
/// Bundler < 2.7 never merges and vendors either order.
///
/// A gemspec that cannot be read refuses nothing where the lock answers
/// for it: a `gem` line below `gemspec` that the lock already pins to the
/// vendored requirement vendors and installs frozen.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_gemspec_dev_dependency_named_in_code_refuses_or_installs_frozen() {
    let Some((_tmp, proj, bundler, purl)) = staged_rack_project("gemspec dev dependency in code")
    else {
        return;
    };
    let after = "source \"https://rubygems.org\"\n\ngemspec\n\ngem \"rack\", \"~> 3.1\"\n";
    let before = "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\"\n\ngemspec\n";
    let declarations = [
        "{ \"rack\" => \">= 3\" }.each { |n, v| s.add_development_dependency n, v }",
        "%w[rack].each { |g| s.add_development_dependency g }",
        "dev = { \"rack\" => [\">= 3\"] }\n  dev.each do |name, reqs|\n    \
         s.add_development_dependency(name, *reqs)\n  end",
        "s.add_development_dependency(\n    \"rack\", \">= 3\"\n  )",
    ];
    let vendor = |proj: &Path| {
        run_socket(
            proj,
            &[
                "vendor",
                "--json",
                "--offline",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        )
    };
    let version = purl.rsplit('@').next().unwrap();

    for declaration in declarations {
        if bundler.at_least(2, 7) {
            gemspec_library_declaring(&proj, after, declaration);
            let lock_before = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
            // The premise: bundler merged the development dependency.
            assert!(
                !lock_before.contains("\n  rack (~> 3.1)\n"),
                "bundler merges `{declaration}` into the Gemfile's requirement:\n{lock_before}"
            );
            let (code, stdout, stderr) = vendor(&proj);
            assert_ne!(
                code, 0,
                "vendor must refuse `{declaration}`.\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            let env = parse_json_envelope(&stdout);
            assert_eq!(env["summary"]["applied"], 0, "nothing vendored: {env}");
            let event = env["events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["purl"] == purl)
                .unwrap_or_else(|| panic!("an event for {purl}: {env}"));
            assert_eq!(
                event["errorCode"], "gemfile_declaration_not_editable",
                "event: {event}"
            );
            assert!(
                event["error"]
                    .as_str()
                    .is_some_and(|e| e.contains("cannot tell") && e.contains("above `gemspec`")),
                "the refusal names the remedy: {event}"
            );
            assert_eq!(
                std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
                after
            );
            assert_eq!(
                std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
                lock_before
            );
            assert!(
                !proj.join(".socket/vendor/gem").exists(),
                "no vendored copy is written"
            );
        }

        // The remedy (and, on bundler < 2.7, either order): vendored, frozen.
        let gemfile = if bundler.at_least(2, 7) {
            before
        } else {
            after
        };
        gemspec_library_declaring(&proj, gemfile, declaration);
        let lock_before = std::fs::read(proj.join("Gemfile.lock")).unwrap();
        let (code, stdout, stderr) = vendor(&proj);
        assert_eq!(
            code, 0,
            "vendor failed for `{declaration}`.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["summary"]["applied"], 1, "{env}");
        let wired = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
        assert!(
            wired.contains(&format!("  rack (= {version})!\n")),
            "exact pin:\n{wired}"
        );
        let install = bundle(&proj, &["install"], true);
        assert!(
            install.status.success(),
            "frozen install of the vendored pair failed for `{declaration}`:\n{wired}\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
            wired,
            "the frozen install keeps the lock byte-identical"
        );
        let (code, stdout, stderr) = run_socket(
            &proj,
            &[
                "vendor",
                "--revert",
                "--json",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        );
        assert_eq!(
            code, 0,
            "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            gemfile,
            "revert restores the Gemfile byte-identical"
        );
        assert_eq!(
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
            lock_before,
            "revert restores Gemfile.lock byte-identical"
        );
    }

    // The gemspec loops over development dependencies that do not include
    // rack, and the Gemfile pins rack exactly below `gemspec`: the lock
    // bundler wrote already reads `rack (= <version>)`.
    let pinned =
        format!("source \"https://rubygems.org\"\n\ngemspec\n\ngem \"rack\", \"{version}\"\n");
    gemspec_library_declaring(
        &proj,
        &pinned,
        "%w[].each { |g| s.add_development_dependency g }",
    );
    let lock_before = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
    assert!(
        lock_before.contains(&format!("\n  rack (= {version})\n")),
        "test premise:\n{lock_before}"
    );
    let (code, stdout, stderr) = vendor(&proj);
    assert_eq!(
        code, 0,
        "vendor failed over an exact pin.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let wired = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
    assert!(
        wired.contains(&format!("  rack (= {version})!\n")),
        "exact pin:\n{wired}"
    );
    let install = bundle(&proj, &["install"], true);
    assert!(
        install.status.success(),
        "frozen install of the vendored exact pin failed:\n{wired}\n{}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        wired,
        "the frozen install keeps the lock byte-identical"
    );
}

/// #2644: the #985 project, with the gemspec's development dependency on
/// rack declared where the gemspec's own text does not state it: in a
/// file the gemspec loads (`require_relative`, `eval File.read`), or
/// pushed onto `dependencies`. Bundler merges it all the same, the
/// gemspec read as declaring none, and `vendor` exited 0 over a pair
/// whose frozen install exited 16. The lock bundler wrote states the
/// merged requirement, so vendoring now refuses before any write, for
/// each spelling, and names the remedy. With the `gem` line above
/// `gemspec`, each of the same gemspecs vendors and installs frozen.
/// Bundler < 2.7 never merges and vendors either order.
///
/// A gemspec with no development dependency on rack refuses nothing: the
/// `gem` line below `gemspec` vendors and installs frozen.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_gemspec_dev_dependency_out_of_its_text_refuses_or_installs_frozen() {
    let Some((_tmp, proj, bundler, purl)) =
        staged_rack_project("gemspec dev dependency out of its text")
    else {
        return;
    };
    let after = "source \"https://rubygems.org\"\n\ngemspec\n\ngem \"rack\", \"~> 3.1\"\n";
    let bare = "source \"https://rubygems.org\"\n\ngemspec\n\ngem \"rack\"\n";
    let before = "source \"https://rubygems.org\"\n\ngem \"rack\", \"~> 3.1\"\n\ngemspec\n";
    std::fs::write(
        proj.join("dev_deps.rb"),
        "module DevDeps\n  def self.add(s)\n    s.add_development_dependency \"rack\", \">= 3\"\n  \
         end\n\n  def self.add_any(s)\n    s.add_development_dependency \"rack\"\n  end\nend\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("deps.rb"),
        "s.add_development_dependency \"rack\", \">= 3\"\n",
    )
    .unwrap();
    // (the Gemfile, the gemspec's code, the entry bundler locks)
    let declarations = [
        (
            after,
            "require_relative \"dev_deps\"\n  DevDeps.add(s)",
            "rack (~> 3.1, >= 3)",
        ),
        (
            after,
            "require_relative \"dev_deps\"\n  DevDeps.add_any(s)",
            "rack (~> 3.1, >= 0)",
        ),
        (
            after,
            "eval File.read(File.join(__dir__, \"deps.rb\"))",
            "rack (~> 3.1, >= 3)",
        ),
        (
            after,
            "s.dependencies << Gem::Dependency.new(\"rack\", \">= 3\", :development)",
            "rack (~> 3.1, >= 3)",
        ),
        (
            bare,
            "s.dependencies << Gem::Dependency.new(\"rack\", \">= 3\", :development)",
            "rack (>= 3, >= 0)",
        ),
    ];
    let vendor = |proj: &Path| {
        run_socket(
            proj,
            &[
                "vendor",
                "--json",
                "--offline",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        )
    };
    let version = purl.rsplit('@').next().unwrap();
    // `vendor` over the project as it stands, then a frozen install of the
    // pair and a revert back to `gemfile` and the lock bundler wrote.
    let vendors_and_installs_frozen = |gemfile: &str, what: &str| {
        let lock_before = std::fs::read(proj.join("Gemfile.lock")).unwrap();
        let (code, stdout, stderr) = vendor(&proj);
        assert_eq!(
            code, 0,
            "vendor failed for `{what}`.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["summary"]["applied"], 1, "{env}");
        let wired = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
        assert!(
            wired.contains(&format!("  rack (= {version})!\n")),
            "exact pin:\n{wired}"
        );
        let install = bundle(&proj, &["install"], true);
        assert!(
            install.status.success(),
            "frozen install of the vendored pair failed for `{what}`:\n{wired}\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
            wired,
            "the frozen install keeps the lock byte-identical"
        );
        let (code, stdout, stderr) = run_socket(
            &proj,
            &[
                "vendor",
                "--revert",
                "--json",
                "--cwd",
                proj.to_str().unwrap(),
            ],
        );
        assert_eq!(
            code, 0,
            "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_eq!(
            std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
            gemfile,
            "revert restores the Gemfile byte-identical"
        );
        assert_eq!(
            std::fs::read(proj.join("Gemfile.lock")).unwrap(),
            lock_before,
            "revert restores Gemfile.lock byte-identical"
        );
    };

    for (below, declaration, entry) in declarations {
        if bundler.at_least(2, 7) {
            gemspec_library_declaring(&proj, below, declaration);
            let lock_before = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
            // The premise: bundler merged the development dependency.
            assert!(
                lock_before.contains(&format!("\n  {entry}\n")),
                "bundler merges `{declaration}` into the Gemfile's requirement as `{entry}`:\n\
                 {lock_before}"
            );
            let (code, stdout, stderr) = vendor(&proj);
            assert_ne!(
                code, 0,
                "vendor must refuse `{declaration}`.\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            let env = parse_json_envelope(&stdout);
            assert_eq!(env["summary"]["applied"], 0, "nothing vendored: {env}");
            let event = env["events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["purl"] == purl)
                .unwrap_or_else(|| panic!("an event for {purl}: {env}"));
            assert_eq!(
                event["errorCode"], "gemfile_declaration_not_editable",
                "event: {event}"
            );
            assert!(
                event["error"]
                    .as_str()
                    .is_some_and(|e| e.contains(&format!("Gemfile.lock lists `{entry}`"))
                        && e.contains("above `gemspec`")),
                "the refusal shows the lock's entry and names the remedy: {event}"
            );
            assert_eq!(
                std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
                below
            );
            assert_eq!(
                std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
                lock_before
            );
            assert!(
                !proj.join(".socket/vendor/gem").exists(),
                "no vendored copy is written"
            );
        }

        // The remedy (and, on bundler < 2.7, either order): vendored, frozen.
        let gemfile = if bundler.at_least(2, 7) {
            before
        } else {
            below
        };
        gemspec_library_declaring(&proj, gemfile, declaration);
        vendors_and_installs_frozen(gemfile, declaration);
    }

    // No development dependency on rack, in the gemspec's text or out of
    // it: the lock states what the `gem` line below `gemspec` states.
    for gemfile in [after, bare] {
        gemspec_library_declaring(&proj, gemfile, "s.add_development_dependency \"rake\"");
        vendors_and_installs_frozen(gemfile, "a development dependency on another gem");
    }
}

/// #2151: a gem only the gemspec declares (a development dependency of a
/// gem library) is refused, and both ways out the refusal names work when
/// followed. Hosted mode's warning used to send the user here, where the
/// refusal named no way out at all. With the literal `gem` line above
/// `gemspec` the gem vendors and installs frozen; with the Gemfile left as
/// it was, agent mode patches the installed gem.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_gemspec_only_dependency_refusal_names_remedies_that_work() {
    let Some((_tmp, proj, _bundler, purl)) = staged_rack_project("gemspec-only dependency") else {
        return;
    };
    let version = purl.rsplit('@').next().unwrap();
    let hidden = "source \"https://rubygems.org\"\n\ngemspec\n";
    let cwd = proj.to_str().unwrap();
    let vendor = |proj: &Path| run_socket(proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
    let locked = |proj: &Path| {
        let lock = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
        locked_gem_version(&lock, DEP)
    };

    gemspec_library(&proj, hidden);
    assert_eq!(locked(&proj).as_deref(), Some(version), "test premise");
    let lock_before = std::fs::read(proj.join("Gemfile.lock")).unwrap();
    let (code, stdout, stderr) = vendor(&proj);
    assert_ne!(
        code, 0,
        "vendor must refuse.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    let event = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["purl"] == purl)
        .unwrap_or_else(|| panic!("an event for {purl}: {env}"));
    assert_eq!(
        event["errorCode"], "gemfile_declaration_not_editable",
        "event: {event}"
    );
    let error = event["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("one literal `gem \"rack\"` line above `gemspec`")
            && error.contains("`--mode agent`"),
        "the refusal names its ways out: {event}"
    );
    assert!(
        !error.contains("--mode hosted"),
        "hosted mode refuses this gem for the same reason: {event}"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
        hidden
    );
    assert_eq!(
        std::fs::read(proj.join("Gemfile.lock")).unwrap(),
        lock_before
    );
    assert!(
        !proj.join(".socket/vendor/gem").exists(),
        "no vendored copy is written"
    );

    // The first way out: one literal `gem` line above `gemspec`.
    let declared = "source \"https://rubygems.org\"\n\ngem \"rack\"\n\ngemspec\n";
    gemspec_library(&proj, declared);
    assert_eq!(locked(&proj).as_deref(), Some(version), "test premise");
    let lock_declared = std::fs::read(proj.join("Gemfile.lock")).unwrap();
    let (code, stdout, stderr) = vendor(&proj);
    assert_eq!(
        code, 0,
        "vendor failed with the remedy followed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    let wired = std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap();
    let install = bundle(&proj, &["install"], true);
    assert!(
        install.status.success(),
        "frozen install of the vendored pair failed:\n{wired}\n{}",
        String::from_utf8_lossy(&install.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile.lock")).unwrap(),
        wired,
        "the frozen install keeps the lock byte-identical"
    );
    let gem_path = |proj: &Path| {
        let probe = bundle(
            proj,
            &[
                "exec",
                "ruby",
                "-e",
                "print Gem.loaded_specs.fetch(\"rack\").full_gem_path",
            ],
            true,
        );
        assert!(
            probe.status.success(),
            "rack must load:\n{}",
            String::from_utf8_lossy(&probe.stderr)
        );
        String::from_utf8_lossy(&probe.stdout).into_owned()
    };
    let loaded = gem_path(&proj);
    assert!(
        loaded.contains(".socket/vendor/gem/"),
        "rack must load from the vendored path ({purl}), got {loaded:?}"
    );
    let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--revert", "--json", "--cwd", cwd]);
    assert_eq!(
        code, 0,
        "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
        declared,
        "revert restores the Gemfile byte-identical"
    );
    assert_eq!(
        std::fs::read(proj.join("Gemfile.lock")).unwrap(),
        lock_declared,
        "revert restores Gemfile.lock byte-identical"
    );

    // The second way out: agent mode, with the Gemfile as it was.
    gemspec_library(&proj, hidden);
    assert_eq!(locked(&proj).as_deref(), Some(version), "test premise");
    let installed_rb = PathBuf::from(gem_path(&proj)).join("lib/rack.rb");
    let marker = "SOCKET-PATCH-VENDOR-E2E-MARKER";
    assert!(
        !std::fs::read_to_string(&installed_rb)
            .unwrap()
            .contains(marker),
        "the installed gem starts unpatched (test premise)"
    );
    let (code, stdout, stderr) = run_socket(&proj, &["apply", "--json", "--offline", "--cwd", cwd]);
    assert_eq!(
        code, 0,
        "agent mode failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        std::fs::read_to_string(&installed_rb)
            .unwrap()
            .contains(marker),
        "agent mode patches the installed gem"
    );
    assert_eq!(
        std::fs::read_to_string(proj.join("Gemfile")).unwrap(),
        hidden,
        "agent mode leaves the Gemfile alone"
    );
}

/// #1808: a CRLF `Gemfile.lock` (a Git for Windows `autocrlf` checkout, or
/// `eol=crlf`; bundler keeps CRLF on purpose) vendors like an LF one. The
/// dry run and the wet run both succeed, the wired lock keeps CRLF on every
/// line, a frozen fresh-checkout install accepts it byte-stably, a re-run
/// is byte-stable, and `--revert` hands back the CRLF lock byte for byte.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_crlf_lock_fresh_checkout_and_revert() {
    let Some((tmp, proj, _bundler, _purl)) = staged_rack_project("crlf lock") else {
        return;
    };
    let lock_path = proj.join("Gemfile.lock");
    let gemfile_path = proj.join("Gemfile");
    let lf = std::fs::read_to_string(&lock_path).unwrap();
    let crlf = lf.replace('\n', "\r\n");
    std::fs::write(&lock_path, &crlf).unwrap();
    let gemfile_before = std::fs::read(&gemfile_path).unwrap();
    // Some bundlers (4.0.21) refuse a frozen install of any CRLF lock, even
    // one socket-patch never touched; the frozen leg below then has nothing
    // to compare against.
    let pristine = tmp.path().join("pristine");
    std::fs::create_dir_all(&pristine).unwrap();
    std::fs::copy(&gemfile_path, pristine.join("Gemfile")).unwrap();
    std::fs::copy(&lock_path, pristine.join("Gemfile.lock")).unwrap();
    common::fs_tree::copy_tree(&proj.join(".bundle"), &pristine.join(".bundle"));
    let frozen_crlf_ok = bundle(&pristine, &["install"], true).status.success();
    let cwd = proj.to_str().unwrap();
    let vendor = |extra: &[&str]| {
        let mut args = vec!["vendor", "--json", "--offline", "--cwd", cwd];
        args.extend_from_slice(extra);
        run_socket(&proj, &args)
    };

    let (code, stdout, stderr) = vendor(&["--dry-run"]);
    assert_eq!(code, 0, "dry run:\nstdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(!stdout.contains("apply_failed"), "dry run:\n{stdout}");
    assert_eq!(
        std::fs::read_to_string(&lock_path).unwrap(),
        crlf,
        "a dry run writes nothing"
    );

    let (code, stdout, stderr) = vendor(&[]);
    assert_eq!(code, 0, "vendor:\nstdout:\n{stdout}\nstderr:\n{stderr}");
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    let wired = std::fs::read_to_string(&lock_path).unwrap();
    assert_eq!(
        wired.matches('\n').count(),
        wired.matches("\r\n").count(),
        "every line of the wired lock keeps CRLF:\n{wired:?}"
    );
    let copy_rel = format!(".socket/vendor/gem/{UUID}/");
    assert!(
        wired.starts_with(&format!("PATH\r\n  remote: {copy_rel}")),
        "the PATH section is spliced in CRLF:\n{wired:?}"
    );
    assert!(
        wired.contains(&format!("\r\n  {DEP} (= ")),
        "the DEPENDENCIES pin is spliced in CRLF:\n{wired:?}"
    );

    // Bundler reads the CRLF pair as wired and keeps it byte-identical.
    let fresh = tmp.path().join("fresh");
    if !frozen_crlf_ok {
        println!(
            "SKIP frozen leg of e2e_vendor_gem_build (crlf lock): this bundler refuses a \
             frozen install of the pristine CRLF lock too"
        );
    }
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(&gemfile_path, fresh.join("Gemfile")).unwrap();
    std::fs::copy(&lock_path, fresh.join("Gemfile.lock")).unwrap();
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
    common::fs_tree::copy_tree(&proj.join(".bundle"), &fresh.join(".bundle"));
    let ci = bundle(&fresh, &["install"], frozen_crlf_ok);
    assert!(
        ci.status.success(),
        "install of the CRLF pair (frozen: {frozen_crlf_ok}):\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
    assert_eq!(
        std::fs::read_to_string(fresh.join("Gemfile.lock")).unwrap(),
        wired,
        "bundler accepts the wired CRLF lock as is"
    );

    let (code, stdout, stderr) = vendor(&[]);
    assert_eq!(code, 0, "re-run:\nstdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(&lock_path).unwrap(),
        wired,
        "a re-run takes the in-sync path and leaves the lock alone"
    );

    let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--revert", "--json", "--cwd", cwd]);
    assert_eq!(code, 0, "revert:\nstdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        !stdout.contains("drifted"),
        "a clean revert reports no drift:\n{stdout}"
    );
    assert_eq!(std::fs::read(&gemfile_path).unwrap(), gemfile_before);
    assert_eq!(
        std::fs::read_to_string(&lock_path).unwrap(),
        crlf,
        "revert restores the CRLF lock byte for byte"
    );
}

// ── a gem locked as precompiled platform gems ──────────────────────────

/// The fixture gem of the platform-gem capstone: published as platform
/// gems only, with a pure-Ruby dependency.
const PLAT: &str = "sockplat";
const PLAT_VERSION: &str = "1.0.0";
const PLAT_PRISTINE: &str = "module Sockplat\n  VERSION = \"1.0.0\"\nend\n";

/// Builds, with RubyGems itself, in the current directory:
///
/// * `repo/`: a static `file://` rubygems source (see
///   [`private_gem_source`]) serving `sockplat 1.0.0` as PLATFORM gems
///   only — one for this machine's platform and two foreign ones — its
///   dependency `sockdep 1.0.0`, and `sockparent 1.0.0`, which depends on
///   it. A platform gem needs no binary: a pure-Ruby gem whose gemspec
///   sets `platform` is one.
/// * `service/`: what the patch service serves for the patch of
///   `sockplat` — the patched ruby gem, the patched platform gem of each
///   platform (a "prebuild") and the stub gemspec of each
///   (`Gem::Specification#to_ruby`).
/// * `platforms`: the platforms, this machine's first.
///
/// `pristine.rb` / `patched.rb` (the caller's) are `lib/sockplat.rb`
/// before and after the patch.
const PLATFORM_GEMS_RB: &str = r##"
require "rubygems/package"
require "zlib"
require "fileutils"

out = Dir.pwd
local = Gem::Platform.local
own = Gem::Platform.new([local.cpu, local.os, nil]).to_s
# A universal-darwin Ruby also accepts arm64-darwin.
foreign = %w[x86_64-linux arm64-darwin x64-mingw-ucrt aarch64-linux x64-mingw32].select do |token|
  platform = Gem::Platform.new(token)
  platform.to_s == token && !(platform === local)
end
platforms = [own] + foreign.first(2)
bodies = { "upstream" => File.read("pristine.rb"), "patched" => File.read("patched.rb") }

build = lambda do |dir, name, platform, body, deps|
  work = File.join(out, dir, "#{name}-#{platform || "ruby"}")
  FileUtils.mkdir_p(File.join(work, "lib"))
  File.write(File.join(work, "lib/#{name}.rb"), body)
  spec = Gem::Specification.new do |s|
    s.name = name
    s.version = "1.0.0"
    s.platform = platform if platform
    s.summary = "fixture"
    s.authors = ["fixture"]
    s.files = ["lib/#{name}.rb"]
    deps.each { |dep| s.add_runtime_dependency(dep, ">= 1.0") }
  end
  [spec, Dir.chdir(work) { File.join(work, Gem::Package.build(spec)) }]
end

FileUtils.mkdir_p(["repo/gems", "repo/quick/Marshal.4.8", "service"])
tuples = []
publish = lambda do |spec, file|
  FileUtils.cp(file, "repo/gems")
  tuples << [spec.name, spec.version, spec.platform.to_s]
  File.binwrite("repo/quick/Marshal.4.8/#{spec.full_name}.gemspec.rz",
                Zlib::Deflate.deflate(Marshal.dump(spec)))
end
publish.call(*build.call("upstream", "sockdep", nil, "module Sockdep; end\n", []))
publish.call(*build.call("upstream", "sockparent", nil, "require \"sockplat\"\n", ["sockplat"]))
platforms.each do |platform|
  publish.call(*build.call("upstream", "sockplat", platform, bodies["upstream"], ["sockdep"]))
end
{ "specs.4.8.gz" => tuples, "latest_specs.4.8.gz" => tuples, "prerelease_specs.4.8.gz" => [] }.each do |f, v|
  Zlib::GzipWriter.open("repo/#{f}") { |gz| gz.write(Marshal.dump(v)) }
end
([nil] + platforms).each do |platform|
  spec, file = build.call("patched", "sockplat", platform, bodies["patched"], ["sockdep"])
  FileUtils.cp(file, "service")
  File.write("service/#{spec.full_name}.gemspec", spec.to_ruby)
end
File.write("platforms", platforms.join("\n"))
"##;

/// The uuid of the patch of the platform gem `platform` of the fix whose
/// source patch (the ruby gem's) is `source`: each platform gem has a
/// patch of its own.
fn build_uuid(source: &str, platform: &str) -> String {
    let tail = source
        .bytes()
        .chain(platform.bytes())
        .fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
    format!("{}{:012x}", &source[..24], tail & 0xffff_ffff_ffff)
}

/// The patches of the fix `source` of the fixture gem, as `(purl, uuid)`:
/// the ruby gem's (the source, `?platform=ruby`) and one per platform gem
/// in `platforms`.
fn fix_patches(source: &str, platforms: &[String]) -> Vec<(String, String)> {
    let base = format!("pkg:gem/{PLAT}@{PLAT_VERSION}");
    let mut patches = vec![(format!("{base}?platform=ruby"), source.to_string())];
    for platform in platforms {
        patches.push((
            format!("{base}?platform={platform}"),
            build_uuid(source, platform),
        ));
    }
    patches
}

/// A patch service answering for the fix `source` of the fixture gem: one
/// patch per gem, each with its own uuid. The ruby gem's patch (`source`)
/// and the patch of each platform gem in `built` ([`build_uuid`]) answer
/// `granted` with the gem as the `tarball` and its stub gemspec; a platform
/// patch also states the patch it was built from (`rebuiltFromUuid`). The
/// patch of each platform in `pending` answers that it is still being
/// built, and any other uuid is not found. The URLs name the production
/// host, so the run reaches them only through `--patch-server-url`.
async fn platform_patch_service(
    service: &Path,
    source: &str,
    built: &[String],
    pending: &[String],
) -> MockServer {
    use base64::Engine as _;
    use sha2::{Digest as _, Sha512};
    let server = MockServer::start().await;
    let base = format!("pkg:gem/{PLAT}@{PLAT_VERSION}");
    let mut results = serde_json::Map::new();
    let gems = std::iter::once(None).chain(built.iter().map(Some));
    for platform in gems {
        let (uuid, leaf, purl) = match platform {
            Some(platform) => (
                build_uuid(source, platform),
                format!("{PLAT}-{PLAT_VERSION}-{platform}"),
                format!("{base}?platform={platform}"),
            ),
            None => (
                source.to_string(),
                format!("{PLAT}-{PLAT_VERSION}"),
                format!("{base}?platform=ruby"),
            ),
        };
        let mut artifacts = Vec::new();
        for (kind, file) in [
            ("tarball", format!("{leaf}.gem")),
            ("gem-stub-gemspec", format!("{leaf}.gemspec")),
        ] {
            let bytes = std::fs::read(service.join(&file)).unwrap();
            let route = format!("/patch/gem/{PLAT}/{PLAT_VERSION}/grant-token/{uuid}/{file}");
            artifacts.push(serde_json::json!({
                "kind": kind,
                "url": format!("https://patch.socket.dev{route}"),
                "contentType": "application/octet-stream",
                "sizeBytes": bytes.len(),
                "integrity": { "sha512": format!(
                    "sha512-{}",
                    base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&bytes))
                ) },
            }));
            Mock::given(method("GET"))
                .and(path(route))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes))
                .mount(&server)
                .await;
        }
        results.insert(
            uuid,
            serde_json::json!({
                "status": "granted",
                "purl": purl,
                "url": artifacts[0]["url"],
                "rebuiltFromUuid": platform.map(|_| source),
                "artifacts": artifacts,
            }),
        );
    }
    for platform in pending {
        results.insert(
            build_uuid(source, platform),
            serde_json::json!({ "status": "pending_build" }),
        );
    }
    Mock::given(method("POST"))
        .and(path_regex(r"/(patch|patches)/package$"))
        .respond_with(move |request: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
            let asked: serde_json::Map<String, serde_json::Value> = body["uuids"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|uuid| uuid.as_str())
                .map(|uuid| {
                    let result = results
                        .get(uuid)
                        .cloned()
                        .unwrap_or_else(|| serde_json::json!({ "status": "not_found" }));
                    (uuid.to_string(), result)
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "results": asked }))
        })
        .mount(&server)
        .await;
    server
}

/// A second patch of the fixture gem, published after [`UUID`].
const UUID_NEXT: &str = "4d5e6f7a-8b9c-4b2c-9d3e-123456789abc";

/// The artifacts `server` has been asked to serve, by file name.
async fn artifact_downloads(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path().starts_with("/patch/gem/"))
        .filter_map(|r| r.url.path().rsplit('/').next().map(str::to_string))
        .collect()
}

/// How many grants and artifact downloads `server` has answered.
async fn service_requests(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path().ends_with("/package") || r.url.path().starts_with("/patch/gem/"))
        .count()
}

/// A gem bundler locks as PRECOMPILED PLATFORM gems (the shape of
/// nokogiri: one lock entry per platform, no plain `name (version)`), which
/// cannot be vendored as its own tree because bundler never builds a
/// `path:` gem's extensions. A fix of such a gem is one patch per platform
/// gem, each with its own uuid, built from the patch of the ruby gem (the
/// fix's source). Vendor takes the patch of EVERY locked platform:
///
///   1. the REAL bundler resolves the fixture gem from a local source that
///      publishes it as platform gems only, and locks this machine's
///      platform and two foreign ones;
///   2. while one locked platform has no patch the gem is skipped, by that
///      platform's name: the run does not fail, downloads no gem and
///      writes nothing;
///   3. with a patch for every platform, `vendor` unpacks one tree per
///      platform (each from its own patch, with its stub gemspec) under
///      the directory named after the source patch, moves every platform
///      block into one `PATH` section and wires the Gemfile; the ledger
///      records each platform's own patch;
///   4. `vex` attests each platform gem by its own patch `(vendored)`, and
///      `vendor --check` covers every platform's tree (a tampered FOREIGN
///      tree fails it);
///   5. a fresh checkout — the committable files only, and no request to
///      the patch service — installs frozen with a byte-stable lock, loads
///      the PATCHED file from the tree of the running platform, and an
///      unfrozen install and `bundle lock` regenerate the same lock;
///   6. a second `vendor` run changes nothing and asks the service nothing,
///      and a newer fix whose patch for one platform is still being built
///      keeps the vendored one;
///   7. `vendor --revert` restores the Gemfile and the lock byte for byte
///      (the registry CHECKSUMS tokens included) and removes the trees.
///
/// Before the revert, a copy of the vendored project drops one platform
/// with `bundle lock --remove-platform`: it still installs frozen, and
/// `rollback` restores the lock bundler writes for that removal on the
/// registry lock (#2283).
///
/// Run for a gem the Gemfile declares, and for one it only reaches through
/// another gem (wired by the managed block).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "host capstone: shells out to a real bundler >= 2.3; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
async fn gem_vendor_platform_gems_fresh_checkout_bundle_install_and_revert() {
    // Floor 2.3: the oldest bundler this layout was run against (it locks
    // one entry per platform and reads a path source's per-platform
    // gemspecs the same way up to 4.x).
    let Some(bundler) = bundler_e2e::gate("e2e_vendor_gem_build", "platform gems", (2, 3), &|c| {
        cache_env::isolate(c);
    }) else {
        return;
    };
    for declared in ["sockplat", "sockparent"] {
        platform_gems_capstone(&bundler, declared).await;
    }
}

/// The project of the platform-gem tests under `base`: the fixture source
/// and service artifacts ([`PLATFORM_GEMS_RB`]) in `fixture/`, and in
/// `proj/` a Gemfile that declares `declared`, installed by the real
/// bundler and locked for every platform of the fixture. Returns the two
/// directories, the platforms (this machine's first) and the patched
/// `lib/sockplat.rb`.
fn platform_gem_project(
    bundler: &bundler_e2e::Bundler,
    base: &Path,
    declared: &str,
) -> (PathBuf, PathBuf, Vec<String>, String) {
    let marker = format!("module Sockplat\n  SOCKET_PATCH_VENDOR_E2E = \"{UUID}\"\nend\n");
    let patched = format!("{PLAT_PRISTINE}{marker}");
    let fixture = base.join("fixture");
    std::fs::create_dir_all(&fixture).unwrap();
    std::fs::write(fixture.join("pristine.rb"), PLAT_PRISTINE).unwrap();
    std::fs::write(fixture.join("patched.rb"), &patched).unwrap();
    let mut ruby = Command::new("ruby");
    ruby.args(["-e", PLATFORM_GEMS_RB]).current_dir(&fixture);
    cache_env::isolate(&mut ruby);
    let built = ruby.output().expect("failed to run ruby");
    assert!(
        built.status.success(),
        "building the platform gem fixture failed:\n{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let platforms: Vec<String> = std::fs::read_to_string(fixture.join("platforms"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();

    let proj = base.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("Gemfile"),
        format!(
            "source \"file://{}\"\n\ngem \"{declared}\"\n",
            fixture.join("repo").display()
        ),
    )
    .unwrap();
    let config = bundle(
        &proj,
        &argv(&bundler.config_local_args("path", "vendor/bundle")),
        false,
    );
    assert!(config.status.success(), "bundle config failed");
    let install = bundle(&proj, &["install"], false);
    assert!(
        install.status.success(),
        "fixture `bundle install` failed:\n{}",
        String::from_utf8_lossy(&install.stderr)
    );
    for platform in &platforms {
        let add = bundle(&proj, &["lock", "--add-platform", platform.as_str()], false);
        assert!(
            add.status.success(),
            "`bundle lock --add-platform {platform}` failed:\n{}",
            String::from_utf8_lossy(&add.stderr)
        );
    }
    (fixture, proj, platforms, patched)
}

/// The platform-gem capstone for a project whose Gemfile declares
/// `declared`: the platform gem itself, or `sockparent`, which makes the
/// platform gem a transitive dependency.
async fn platform_gems_capstone(bundler: &bundler_e2e::Bundler, declared: &str) {
    let tmp = tempfile::tempdir().unwrap();
    // Bundler spells the lock's `file://` remote with the real path.
    let base = tmp.path().canonicalize().unwrap();

    // 1. The fixture source and service artifacts.
    let (fixture, proj, platforms, patched) = platform_gem_project(bundler, &base, declared);
    let (own, foreign) = platforms.split_first().expect("platforms");
    assert_eq!(foreign.len(), 2, "two foreign platforms: {platforms:?}");
    let lock_path = proj.join("Gemfile.lock");
    let gemfile_path = proj.join("Gemfile");
    let lock_before = std::fs::read(&lock_path).unwrap();
    let gemfile_before = std::fs::read(&gemfile_path).unwrap();
    let lock_text = String::from_utf8(lock_before.clone()).unwrap();
    // The premise: bundler locked one entry per platform, each with its
    // dependency line, and no plain `sockplat (1.0.0)`. Bundler sorts a
    // section's specs by full name.
    let mut sorted = platforms.clone();
    sorted.sort();
    let blocks: String = sorted
        .iter()
        .map(|p| format!("    {PLAT} ({PLAT_VERSION}-{p})\n      sockdep (>= 1.0)\n"))
        .collect();
    assert!(
        lock_text.contains(&blocks)
            && !lock_text.contains(&format!("    {PLAT} ({PLAT_VERSION})\n")),
        "bundler must lock {PLAT} as platform gems only (test premise):\n{lock_text}"
    );

    let mut ruby = Command::new("ruby");
    ruby.args(["-e", "puts Gem.ruby_api_version"]);
    cache_env::isolate(&mut ruby);
    let api = ruby.output().expect("failed to run ruby");
    let api = String::from_utf8_lossy(&api.stdout).trim().to_string();
    let installed_rb = proj
        .join("vendor/bundle/ruby")
        .join(&api)
        .join("gems")
        .join(format!("{PLAT}-{PLAT_VERSION}-{own}"))
        .join("lib/sockplat.rb");
    assert_eq!(
        std::fs::read_to_string(&installed_rb).expect("the installed platform gem"),
        PLAT_PRISTINE,
        "bundler installs this machine's platform gem into a platform-suffixed dir"
    );

    // The patch records, as the patch service publishes a fix: the ruby
    // gem's (the source) and one per platform gem. The third platform's
    // patch is not published yet.
    let purl = format!("pkg:gem/{PLAT}@{PLAT_VERSION}?platform=ruby");
    let stage = |source: &str, platforms: &[String]| {
        stage_patches_with_vuln(
            &proj,
            &fix_patches(source, platforms),
            "lib/sockplat.rb",
            PLAT_PRISTINE.as_bytes(),
            patched.as_bytes(),
        );
    };
    stage(UUID, &platforms[..2]);
    let vendor = |server: &MockServer| {
        let uri = server.uri();
        run_socket(
            &proj,
            &[
                "vendor",
                "--json",
                "--cwd",
                proj.to_str().unwrap(),
                "--patch-server-url",
                &uri,
            ],
        )
    };

    // 2. One locked platform without a patch (a platform's patch is
    //    listed only once it is published and built): the gem is skipped,
    //    by name, the run does not fail, no gem is downloaded and nothing
    //    is written.
    let partial =
        platform_patch_service(&fixture.join("service"), UUID, &platforms[..2], &[]).await;
    let (code, stdout, stderr) = vendor(&partial);
    assert_eq!(
        code, 0,
        "a platform with no patch yet is no failure.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["summary"]["applied"], 0, "nothing vendored: {env}");
    assert_eq!(env["summary"]["failed"], 0, "and nothing failed: {env}");
    let skipped = env["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["errorCode"] == "vendor_prebuilt_platform_pending")
        .unwrap_or_else(|| panic!("a vendor_prebuilt_platform_pending event: {env}"));
    assert_eq!(skipped["action"], "skipped", "{skipped}");
    let said = skipped.to_string();
    assert!(
        said.contains(&format!("`{PLAT}`"))
            && said.contains(&format!("`{}`: no patch on offer", platforms[2])),
        "the skip names the gem and the platform with no patch: {skipped}"
    );
    assert_eq!(
        artifact_downloads(&partial).await,
        Vec::<String>::new(),
        "the package reference says what is built: nothing is downloaded"
    );
    assert_eq!(std::fs::read(&gemfile_path).unwrap(), gemfile_before);
    assert_eq!(std::fs::read(&lock_path).unwrap(), lock_before);
    assert!(
        !proj.join(".socket/vendor/gem").exists(),
        "no vendored copy is written"
    );
    drop(partial);

    // 3. A patch for every locked platform: vendor.
    stage(UUID, &platforms);
    let server = platform_patch_service(&fixture.join("service"), UUID, &platforms, &[]).await;
    let (code, stdout, stderr) = vendor(&server);
    assert_eq!(
        code, 0,
        "vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["status"], "success", "envelope: {env}");
    // One applied event per platform gem, each under its own patch (the
    // human summary counts the gem as one package).
    assert_eq!(
        env["summary"]["applied"],
        platforms.len(),
        "one applied event per platform gem: {env}"
    );
    let mut applied: Vec<(String, String)> = env["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["action"] == "applied")
        .map(|e| {
            assert_eq!(e["details"]["gemFix"], UUID, "{e}");
            let field = |key: &str| e[key].as_str().unwrap_or_default().to_string();
            (field("purl"), field("uuid"))
        })
        .collect();
    applied.sort();
    let mut expected_events = fix_patches(UUID, &platforms)[1..].to_vec();
    expected_events.sort();
    assert_eq!(applied, expected_events, "{env}");
    assert_eq!(env["summary"]["failed"], 0, "no failures: {env}");
    // The platform gems and their stubs are all that is downloaded: the
    // ruby gem of the source patch is not.
    let mut downloaded = artifact_downloads(&server).await;
    downloaded.sort();
    let mut prebuilds: Vec<String> = platforms
        .iter()
        .flat_map(|p| ["gem", "gemspec"].map(|ext| format!("{PLAT}-{PLAT_VERSION}-{p}.{ext}")))
        .collect();
    prebuilds.sort();
    assert_eq!(downloaded, prebuilds);

    // One tree per platform, each with its own stub gemspec, under the
    // directory named after the fix's source patch.
    let copy_rel = format!(".socket/vendor/gem/{UUID}/{PLAT}-{PLAT_VERSION}");
    for platform in &platforms {
        let tree = proj.join(&copy_rel).join(platform);
        assert_eq!(
            std::fs::read_to_string(tree.join("lib/sockplat.rb")).unwrap(),
            patched,
            "{platform}: the vendored tree must hold the patched bytes"
        );
        let stub = std::fs::read_to_string(tree.join(format!("{PLAT}.gemspec")))
            .unwrap_or_else(|e| panic!("{platform}: stub gemspec not materialized: {e}"));
        assert!(
            stub.contains(&format!("s.platform = \"{platform}\"")),
            "{platform}: the stub is the platform gem's:\n{stub}"
        );
    }
    assert!(
        !proj
            .join(&copy_rel)
            .join(format!("{PLAT}.gemspec"))
            .exists(),
        "no ruby-platform gemspec at the vendored dir's root"
    );

    // The pair edit: `path:` on the declaration, every platform block in
    // one PATH section ahead of GEM, the `(= v)!` pin, bare CHECKSUMS.
    let gemfile = std::fs::read_to_string(&gemfile_path).unwrap();
    assert!(
        gemfile.contains(&format!(
            "gem \"{PLAT}\", \"{PLAT_VERSION}\", path: \"{copy_rel}\""
        )),
        "Gemfile line not rewritten to the exact-pin + path: form:\n{gemfile}"
    );
    assert_eq!(
        gemfile.contains("# >>> socket-patch vendor (managed) >>>"),
        declared != PLAT,
        "only a gem the Gemfile did not declare is wired by the managed block:\n{gemfile}"
    );
    let lock = std::fs::read_to_string(&lock_path).unwrap();
    assert!(
        lock.starts_with(&format!(
            "PATH\n  remote: {copy_rel}\n  specs:\n{blocks}\nGEM\n"
        )),
        "every platform block must sit in one PATH section ahead of GEM:\n{lock}"
    );
    assert!(
        lock.contains(&format!("\n  {PLAT} (= {PLAT_VERSION})!\n")),
        "DEPENDENCIES pin missing:\n{lock}"
    );
    assert!(
        !lock.contains(&format!("\n  {PLAT} ({PLAT_VERSION}-{own}) sha256=")),
        "a path gem's CHECKSUMS entry is bare:\n{lock}"
    );
    let state = std::fs::read_to_string(proj.join(".socket/vendor/state.json")).unwrap();
    let state: serde_json::Value = serde_json::from_str(&state).unwrap();
    let entry = state["entries"]
        .as_object()
        .and_then(|entries| entries.values().next())
        .unwrap_or_else(|| panic!("a ledger entry: {state}"));
    assert_eq!(
        entry["uuid"], UUID,
        "the entry is the source patch's: {entry}"
    );
    let recorded: Vec<(String, String)> = entry["gemBuilds"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|built| {
            let field = |key: &str| built[key].as_str().unwrap_or_default().to_string();
            assert!(
                field("gemIntegrity").starts_with("sha512-")
                    && field("gemspecIntegrity").starts_with("sha512-"),
                "each platform's gem and stub are recorded by checksum: {built}"
            );
            (field("platform"), field("uuid"))
        })
        .collect();
    let expected: Vec<(String, String)> = sorted
        .iter()
        .map(|platform| (platform.clone(), build_uuid(UUID, platform)))
        .collect();
    assert_eq!(
        recorded, expected,
        "the ledger records each platform tree with its own patch: {entry}"
    );
    assert!(
        entry.get("gemPlatforms").is_none(),
        "one record of the platform trees: {entry}"
    );

    // 4. VEX attests the patch against the committed trees, and `--check`
    //    covers every one of them.
    let vex_path = proj.join("out.vex.json");
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vex",
            "--cwd",
            proj.to_str().unwrap(),
            "--output",
            vex_path.to_str().unwrap(),
            "--product",
            PRODUCT,
        ],
    );
    assert_eq!(code, 0, "vex failed.\nstdout:\n{stdout}\nstderr:\n{stderr}");
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&vex_path).unwrap()).unwrap();
    let stmts = doc["statements"].as_array().unwrap();
    assert_eq!(stmts.len(), 1, "the vendored patch must be attested: {doc}");
    assert_eq!(stmts[0]["vulnerability"]["name"], GHSA);
    assert_eq!(stmts[0]["status"], "not_affected");
    assert!(
        stmts[0]["impact_statement"]
            .as_str()
            .unwrap()
            .contains("(vendored)"),
        "vendored attestation must carry the (vendored) marker: {doc}"
    );
    let check = |root: &Path| {
        let uri = server.uri();
        run_socket(
            root,
            &[
                "vendor",
                "--check",
                "--json",
                "--cwd",
                root.to_str().unwrap(),
                "--patch-server-url",
                &uri,
            ],
        )
    };
    let (code, stdout, stderr) = check(&proj);
    assert_eq!(
        code, 0,
        "vendor --check failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let tampered = base.join("tampered");
    common::fs_tree::copy_tree(&proj, &tampered);
    std::fs::write(
        tampered
            .join(&copy_rel)
            .join(&foreign[0])
            .join("lib/sockplat.rb"),
        PLAT_PRISTINE,
    )
    .unwrap();
    let (code, stdout, stderr) = check(&tampered);
    assert_ne!(
        code, 0,
        "an unpatched tree of a FOREIGN platform must fail the check.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // What an earlier development build left: it vendored such a gem with
    // every tree under the ruby gem's one patch, and its ledger entry
    // names the platforms alone (`gemPlatforms`). Such a project is still
    // read, checked, attested and reverted; a run that finds no patch for
    // the platforms keeps the copy and says so, and a run with a patch for
    // every platform brings the entry to the per-platform record without
    // changing a committed file.
    let earlier_build = |name: &str, platform_patches: bool| -> PathBuf {
        let dir = base.join(name);
        common::fs_tree::copy_tree(&proj, &dir);
        let path = dir.join(".socket/vendor/state.json");
        let mut state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        for entry in state["entries"].as_object_mut().unwrap().values_mut() {
            let entry = entry.as_object_mut().unwrap();
            let built = entry.remove("gemBuilds").expect("gemBuilds");
            let platforms: Vec<serde_json::Value> = built
                .as_array()
                .into_iter()
                .flatten()
                .map(|built| built["platform"].clone())
                .collect();
            entry.insert("gemPlatforms".into(), platforms.into());
        }
        std::fs::write(&path, serde_json::to_string_pretty(&state).unwrap()).unwrap();
        if !platform_patches {
            // Its manifest held the one record.
            stage_patch_with_vuln(
                &dir,
                &purl,
                "lib/sockplat.rb",
                PLAT_PRISTINE.as_bytes(),
                patched.as_bytes(),
            );
        }
        dir
    };
    let run_in = |dir: &Path, args: &[&str], service: Option<&MockServer>| {
        let mut argv: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
        argv.extend(["--cwd".to_string(), dir.to_str().unwrap().to_string()]);
        if let Some(service) = service {
            argv.extend(["--patch-server-url".to_string(), service.uri()]);
        }
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        run_socket(dir, &argv)
    };
    let pair_of = |dir: &Path| {
        (
            std::fs::read(dir.join("Gemfile")).unwrap(),
            std::fs::read(dir.join("Gemfile.lock")).unwrap(),
        )
    };
    let wired_pair = pair_of(&proj);
    let source_only = platform_patch_service(&fixture.join("service"), UUID, &[], &[]).await;
    {
        // No patch for the platforms: checked, kept, attested, reverted.
        let kept = earlier_build("earlier-kept", false);
        let state_before = std::fs::read(kept.join(".socket/vendor/state.json")).unwrap();
        let (code, stdout, stderr) =
            run_in(&kept, &["vendor", "--check", "--json"], Some(&source_only));
        assert_eq!(
            code, 0,
            "an earlier build's copy still checks.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let (code, stdout, stderr) = run_in(&kept, &["vendor", "--json"], Some(&source_only));
        assert_eq!(
            code, 0,
            "a run with no patch for the platforms is no failure.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["summary"]["failed"], 0, "{env}");
        let said = env["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["errorCode"] == "vendor_gem_builds_kept")
            .unwrap_or_else(|| panic!("a vendor_gem_builds_kept event: {env}"));
        assert_eq!(said["action"], "skipped", "{said}");
        assert_eq!(pair_of(&kept), wired_pair, "the pair is untouched");
        assert_eq!(
            std::fs::read(kept.join(".socket/vendor/state.json")).unwrap(),
            state_before,
            "and so is the ledger"
        );
        assert_eq!(
            artifact_downloads(&source_only).await,
            Vec::<String>::new(),
            "nothing is downloaded"
        );
        let out = kept.join("out.vex.json");
        let (code, stdout, stderr) = run_in(
            &kept,
            &[
                "vex",
                "--output",
                out.to_str().unwrap(),
                "--product",
                PRODUCT,
            ],
            None,
        );
        assert_eq!(code, 0, "vex.\nstdout:\n{stdout}\nstderr:\n{stderr}");
        let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        let stmts = doc["statements"].as_array().unwrap();
        assert_eq!(stmts.len(), 1, "{doc}");
        assert!(
            stmts[0]["impact_statement"]
                .as_str()
                .unwrap()
                .contains(&format!("Patched via Socket patch {UUID} (vendored)")),
            "attested by the one patch the copy came with: {doc}"
        );
        for (name, args) in [
            ("earlier-reverted", &["vendor", "--revert", "--json"][..]),
            ("earlier-rolled-back", &["rollback", "--json"][..]),
        ] {
            let dir = earlier_build(name, false);
            let (code, stdout, stderr) = run_in(&dir, args, None);
            assert_eq!(
                code, 0,
                "{args:?} of an earlier build's copy.\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert_eq!(
                pair_of(&dir),
                (gemfile_before.clone(), lock_before.clone()),
                "{args:?} restores the pair byte for byte"
            );
            assert!(
                !dir.join(".socket/vendor/gem").exists(),
                "{args:?} removes the trees"
            );
        }
    }
    {
        // A patch for every platform: the entry is brought to the
        // per-platform record, and no committed file changes.
        let converted = earlier_build("earlier-converted", true);
        let (code, stdout, stderr) = run_in(&converted, &["vendor", "--json"], Some(&server));
        assert_eq!(
            code, 0,
            "bringing an earlier build's copy up to date.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["summary"]["failed"], 0, "{env}");
        assert_eq!(
            pair_of(&converted),
            wired_pair,
            "the pair is untouched: {env}"
        );
        let state: serde_json::Value = serde_json::from_slice(
            &std::fs::read(converted.join(".socket/vendor/state.json")).unwrap(),
        )
        .unwrap();
        let entry = state["entries"]
            .as_object()
            .and_then(|entries| entries.values().next())
            .unwrap_or_else(|| panic!("a ledger entry: {state}"));
        let built: Vec<(&str, &str)> = entry["gemBuilds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|b| Some((b["platform"].as_str()?, b["uuid"].as_str()?)))
            .collect();
        let expected: Vec<(String, String)> = sorted
            .iter()
            .map(|platform| (platform.clone(), build_uuid(UUID, platform)))
            .collect();
        assert_eq!(
            built,
            expected
                .iter()
                .map(|(p, u)| (p.as_str(), u.as_str()))
                .collect::<Vec<_>>(),
            "each tree is recorded with its own patch: {entry}"
        );
        assert!(entry.get("gemPlatforms").is_none(), "{entry}");
        let (code, stdout, stderr) =
            run_in(&converted, &["vendor", "--check", "--json"], Some(&server));
        assert_eq!(
            code, 0,
            "the converted copy checks.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
    drop(source_only);

    // The fix without its source patch (the ruby gem's patch is not
    // offered to the run): the gem is vendored through the patch of the
    // first locked platform, whose uuid names the directory. It stays
    // there once the source patch turns up, and reverts like any other.
    {
        let sourceless = base.join("sourceless");
        common::fs_tree::copy_tree(&proj, &sourceless);
        let (code, stdout, stderr) = run_in(&sourceless, &["vendor", "--revert", "--json"], None);
        assert_eq!(
            code, 0,
            "premise: revert.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_eq!(
            pair_of(&sourceless),
            (gemfile_before.clone(), lock_before.clone())
        );
        let stage_in = |patches: &[(String, String)]| {
            stage_patches_with_vuln(
                &sourceless,
                patches,
                "lib/sockplat.rb",
                PLAT_PRISTINE.as_bytes(),
                patched.as_bytes(),
            );
        };
        let fix = fix_patches(UUID, &platforms);
        stage_in(&fix[1..]);
        let lead = build_uuid(UUID, &sorted[0]);
        let lead_dir = format!(".socket/vendor/gem/{lead}/{PLAT}-{PLAT_VERSION}");
        let (code, stdout, stderr) = run_in(&sourceless, &["vendor", "--json"], Some(&server));
        assert_eq!(
            code, 0,
            "vendoring without the source patch.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["summary"]["failed"], 0, "{env}");
        assert_eq!(
            env["summary"]["applied"],
            platforms.len(),
            "one applied event per platform gem: {env}"
        );
        for platform in &platforms {
            let tree = sourceless.join(&lead_dir).join(platform);
            assert_eq!(
                std::fs::read_to_string(tree.join("lib/sockplat.rb")).unwrap(),
                patched,
                "{platform}: its tree sits under the first platform's patch"
            );
        }
        let lock = std::fs::read_to_string(sourceless.join("Gemfile.lock")).unwrap();
        assert!(
            lock.starts_with(&format!("PATH\n  remote: {lead_dir}\n")),
            "{lock}"
        );
        let (code, stdout, stderr) =
            run_in(&sourceless, &["vendor", "--check", "--json"], Some(&server));
        assert_eq!(code, 0, "check.\nstdout:\n{stdout}\nstderr:\n{stderr}");
        // The source patch turns up: the copy works, and stays where it is.
        let wired = pair_of(&sourceless);
        let state_wired = std::fs::read(sourceless.join(".socket/vendor/state.json")).unwrap();
        stage_in(&fix);
        let (code, stdout, stderr) = run_in(&sourceless, &["vendor", "--json"], Some(&server));
        assert_eq!(code, 0, "re-run.\nstdout:\n{stdout}\nstderr:\n{stderr}");
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["summary"]["failed"], 0, "{env}");
        assert_eq!(
            env["summary"]["applied"], 0,
            "nothing is vendored again: {env}"
        );
        assert_eq!(pair_of(&sourceless), wired, "{env}");
        assert_eq!(
            std::fs::read(sourceless.join(".socket/vendor/state.json")).unwrap(),
            state_wired,
            "{env}"
        );
        assert!(
            !sourceless
                .join(format!(".socket/vendor/gem/{UUID}"))
                .exists(),
            "the copy is not moved under the source patch"
        );
        let (code, stdout, stderr) = run_in(&sourceless, &["vendor", "--revert", "--json"], None);
        assert_eq!(code, 0, "revert.\nstdout:\n{stdout}\nstderr:\n{stderr}");
        assert_eq!(
            pair_of(&sourceless),
            (gemfile_before.clone(), lock_before.clone())
        );
        assert!(!sourceless.join(".socket/vendor/gem").exists());
    }

    // 5. FRESH CHECKOUT: only the committable files, and no patch service.
    let fresh = base.join("fresh");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(&gemfile_path, fresh.join("Gemfile")).unwrap();
    std::fs::copy(&lock_path, fresh.join("Gemfile.lock")).unwrap();
    common::fs_tree::copy_tree(&proj.join(".socket"), &fresh.join(".socket"));
    common::fs_tree::copy_tree(&proj.join(".bundle"), &fresh.join(".bundle"));
    let lock_wired = std::fs::read(&lock_path).unwrap();
    let served_before = service_requests(&server).await;
    let ci = bundle(&fresh, &["install"], true);
    assert!(
        ci.status.success(),
        "fresh-checkout frozen `bundle install` must succeed from the vendored trees.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
    assert_eq!(
        std::fs::read(fresh.join("Gemfile.lock")).unwrap(),
        lock_wired,
        "frozen install must leave the committed Gemfile.lock byte-identical"
    );
    let script = format!(
        "require \"{declared}\"\n\
         abort \"probe constant missing after require\" unless defined?(Sockplat::SOCKET_PATCH_VENDOR_E2E)\n\
         puts Sockplat::SOCKET_PATCH_VENDOR_E2E\n\
         puts $LOADED_FEATURES.grep(%r{{/sockplat\\.rb\\z}})"
    );
    let probe = bundle(&fresh, &["exec", "ruby", "-e", script.as_str()], false);
    assert!(
        probe.status.success(),
        "bundle exec runtime probe failed.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&probe.stdout),
        String::from_utf8_lossy(&probe.stderr),
    );
    let probe_out = String::from_utf8_lossy(&probe.stdout).into_owned();
    assert!(
        probe_out.contains(UUID),
        "probe constant must carry the patch uuid:\n{probe_out}"
    );
    assert!(
        probe_out.contains(&format!("{copy_rel}/{own}/lib/sockplat.rb")),
        "the patched file must load from the tree of the running platform:\n{probe_out}"
    );
    // The lock is the one bundler itself writes for this Gemfile: an
    // unfrozen install and a re-lock leave it byte-identical.
    for args in [&["install"][..], &["lock"][..]] {
        let regen = bundle(&fresh, args, false);
        assert!(
            regen.status.success(),
            "`bundle {}` over the vendored pair failed:\n{}",
            args.join(" "),
            String::from_utf8_lossy(&regen.stderr)
        );
        assert_eq!(
            std::fs::read(fresh.join("Gemfile.lock")).unwrap(),
            lock_wired,
            "`bundle {}` must regenerate the committed lock byte for byte (bundler {})",
            args.join(" "),
            bundler.version
        );
    }
    assert_eq!(
        service_requests(&server).await,
        served_before,
        "the fresh checkout installs with no request to the patch service"
    );

    // Manifest-less VEX over the fresh checkout: attested from the lock's
    // PATH wiring and the vendor ledger, each platform gem by its own
    // patch, and, with the ledgers gone too, from the lock and the patch
    // API alone (the platform trees are then read off the committed
    // directory, which is named after the patch they were built from: that
    // is the patch the statement names). On a plain thread: PatchApi runs
    // its own runtime, which cannot be started (or dropped) from inside
    // this test's async context.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            use vex_e2e_common::{
                assert_attested, patch_view, run_vex, strip_ledgers, strip_manifest, Marker,
                PatchApi, VexRun,
            };
            let api = PatchApi::start(vec![(
                UUID.into(),
                patch_view(
                    UUID,
                    &purl,
                    &[("lib/sockplat.rb", &git_sha256(patched.as_bytes()))],
                    VULNS,
                ),
            )]);
            let run = |base: VexRun| VexRun {
                product: Some(PRODUCT.into()),
                ..base
            };
            let base_purl = format!("pkg:gem/{PLAT}@{PLAT_VERSION}");
            strip_manifest(&fresh);
            let out = run_vex(&binary(), &fresh, &run(VexRun::offline()));
            assert_eq!(out.code, Some(0), "manifest-less vex: {out}");
            for platform in &platforms {
                let built = build_uuid(UUID, platform);
                let attested =
                    assert_attested(out.doc(), &base_purl, &built, Marker::Vendored, VULNS);
                assert_eq!(attested.len(), 1, "one statement for the gem: {out}");
            }
            strip_ledgers(&fresh);
            let out = run_vex(&binary(), &fresh, &run(VexRun::online(&api)));
            assert_eq!(out.code, Some(0), "ledger-less vex: {out}");
            assert_attested(out.doc(), &base_purl, UUID, Marker::Vendored, VULNS);
        });
    });

    // 6. A second run changes nothing and asks the service nothing.
    let gemfile_wired = std::fs::read(&gemfile_path).unwrap();
    let state_wired = std::fs::read(proj.join(".socket/vendor/state.json")).unwrap();
    let (code, stdout, stderr) = vendor(&server);
    assert_eq!(
        code, 0,
        "re-vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env2 = parse_json_envelope(&stdout);
    assert_eq!(env2["summary"]["failed"], 0, "re-run must not fail: {env2}");
    assert_eq!(std::fs::read(&gemfile_path).unwrap(), gemfile_wired);
    assert_eq!(std::fs::read(&lock_path).unwrap(), lock_wired);
    assert_eq!(
        std::fs::read(proj.join(".socket/vendor/state.json")).unwrap(),
        state_wired
    );
    assert_eq!(
        service_requests(&server).await,
        served_before,
        "an in-sync re-run downloads nothing"
    );

    // A newer fix of the gem whose patch for one platform is still being
    // built: the vendored fix stays in force, and the run says so and does
    // not fail.
    let manifest_path = proj.join(".socket/manifest.json");
    let manifest = std::fs::read_to_string(&manifest_path).unwrap();
    stage(UUID_NEXT, &platforms);
    let update = platform_patch_service(
        &fixture.join("service"),
        UUID_NEXT,
        &platforms[..2],
        &platforms[2..],
    )
    .await;
    let (code, stdout, stderr) = vendor(&update);
    assert_eq!(
        code, 0,
        "an update that is not built yet is no failure.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env3 = parse_json_envelope(&stdout);
    assert_eq!(env3["summary"]["failed"], 0, "nothing failed: {env3}");
    let kept = env3["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["errorCode"] == "vendor_prebuilt_platform_pending")
        .unwrap_or_else(|| panic!("a vendor_prebuilt_platform_pending event: {env3}"));
    assert_eq!(kept["action"], "skipped", "{kept}");
    let said = kept.to_string();
    assert!(
        said.contains(&format!("kept the vendored patch {UUID}"))
            && said.contains(&format!(
                "`{}`: its patched gem is still being built",
                platforms[2]
            ))
            && said.contains(UUID_NEXT),
        "the skip names the kept patch, the new one and the platform: {kept}"
    );
    assert_eq!(std::fs::read(&gemfile_path).unwrap(), gemfile_wired);
    assert_eq!(std::fs::read(&lock_path).unwrap(), lock_wired);
    assert_eq!(
        std::fs::read(proj.join(".socket/vendor/state.json")).unwrap(),
        state_wired
    );
    assert!(
        !proj
            .join(format!(".socket/vendor/gem/{UUID_NEXT}"))
            .exists(),
        "nothing of the unbuilt patch is written"
    );
    assert_eq!(artifact_downloads(&update).await, Vec::<String>::new());
    drop(update);
    std::fs::write(&manifest_path, manifest).unwrap();

    // A platform the project drops after the gem is vendored (#2283):
    // `bundle lock --remove-platform` takes it out of the wired lock,
    // which still installs frozen, and `rollback` then gives back the lock
    // the same bundler writes for that removal on the registry lock.
    let dropped = foreign[1].as_str();
    let dropped_entry = format!("{PLAT} ({PLAT_VERSION}-{dropped})");
    let remove_platform = |root: &Path| {
        let out = bundle(root, &["lock", "--remove-platform", dropped], false);
        assert!(
            out.status.success(),
            "`bundle lock --remove-platform {dropped}` failed in {}:\n{}",
            root.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::read_to_string(root.join("Gemfile.lock")).unwrap()
    };
    let registry = base.join("registry-removed");
    std::fs::create_dir_all(&registry).unwrap();
    std::fs::write(registry.join("Gemfile"), &gemfile_before).unwrap();
    std::fs::write(registry.join("Gemfile.lock"), &lock_before).unwrap();
    common::fs_tree::copy_tree(&proj.join(".bundle"), &registry.join(".bundle"));
    let lock_removed = remove_platform(&registry);
    let removed = base.join("vendored-removed");
    common::fs_tree::copy_tree(&proj, &removed);
    // Bundler 2.5 and later drop the platform's spec entries with it; an
    // older one keeps them, in the registry lock and in the wired one
    // alike, and the rollback then restores every entry as before.
    let wired_removed = remove_platform(&removed);
    assert!(
        wired_removed.starts_with(&format!("PATH\n  remote: {copy_rel}\n"))
            && wired_removed.contains(&dropped_entry) == lock_removed.contains(&dropped_entry),
        "the wired lock loses what the registry lock loses (test premise):\n{wired_removed}"
    );
    let ci = bundle(&removed, &["install"], true);
    assert!(
        ci.status.success(),
        "the vendored pair must install frozen without the removed platform.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr),
    );
    let (code, stdout, stderr) = run_socket(
        &removed,
        &[
            "rollback",
            "--yes",
            "--json",
            "--offline",
            "--cwd",
            removed.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "rollback after a removed platform failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(removed.join("Gemfile.lock")).unwrap(),
        lock_removed,
        "rollback must give back the registry lock without the removed platform"
    );
    assert_eq!(
        std::fs::read(removed.join("Gemfile")).unwrap(),
        gemfile_before,
        "rollback must restore the Gemfile byte for byte"
    );
    assert!(!removed.join(".socket/vendor").exists());

    // 7. Revert: both files byte for byte, every tree gone.
    let (code, stdout, stderr) = run_socket(
        &proj,
        &[
            "vendor",
            "--revert",
            "--json",
            "--cwd",
            proj.to_str().unwrap(),
        ],
    );
    assert_eq!(
        code, 0,
        "revert failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let renv = parse_json_envelope(&stdout);
    assert_eq!(renv["summary"]["removed"], 1, "one entry reverted: {renv}");
    assert_eq!(
        std::fs::read(&gemfile_path).unwrap(),
        gemfile_before,
        "revert must restore the Gemfile byte for byte"
    );
    assert_eq!(
        String::from_utf8(std::fs::read(&lock_path).unwrap()).unwrap(),
        lock_text,
        "revert must restore Gemfile.lock byte for byte"
    );
    assert!(!proj.join(".socket/vendor").exists());
}

// ── a vendored gem dir through a real commit and clone (#2348) ────────

/// `git <args>` in `cwd`, with an identity of its own and the machine's
/// git config kept out; panics on failure.
fn git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .args(["-c", "user.name=e2e", "-c", "user.email=e2e@example.com"])
        .args([
            "-c",
            "init.defaultBranch=main",
            "-c",
            "protocol.file.allow=always",
        ])
        .args(args)
        .output()
        .expect("failed to run git");
    assert!(
        out.status.success(),
        "git {args:?} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// diff-lcs 1.5.1, which ships a `.rspec`: a file GitHub's stock
/// `Rails.gitignore` names.
const LCS: &str = "diff-lcs";
const LCS_VERSION: &str = "1.5.1";
const LCS_RB: &str = "lib/diff/lcs.rb";

/// A git checkout whose `.gitignore` (lines of GitHub's `Rails.gitignore`,
/// and the gem home of the test) has a rule that matches a file the gem
/// ships, with diff-lcs installed, patched and vendored. `None` (message
/// printed) without a bundler, git or the registry.
struct VendoredLcs {
    tmp: tempfile::TempDir,
    proj: PathBuf,
    /// `bundle config set --local path vendor/bundle`, as this bundler
    /// spells it.
    path_config: Vec<String>,
}

fn vendored_lcs_project(tag: &str) -> Option<VendoredLcs> {
    const RULES: &str = "*.rbc\n.rspec\n/log/*\n/coverage/\n/vendor/bundle\n";
    let bundler = gate(tag)?;
    if Command::new("git").arg("--version").output().is_err() {
        println!("SKIP e2e_vendor_gem_build: no git on PATH");
        return None;
    }

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(
        proj.join("Gemfile"),
        format!("source \"https://rubygems.org\"\n\ngem \"{LCS}\", \"{LCS_VERSION}\"\n"),
    )
    .unwrap();
    let path_config = argv(&bundler.config_local_args("path", "vendor/bundle"))
        .iter()
        .map(|arg| arg.to_string())
        .collect::<Vec<_>>();
    let config = bundle(&proj, &argv(&path_config), false);
    let install = bundle(&proj, &["install"], false);
    if !config.status.success() || !install.status.success() {
        println!(
            "SKIP e2e_vendor_gem_build: could not install {LCS} {LCS_VERSION} (registry \
             unreachable?):\n{}",
            String::from_utf8_lossy(&install.stderr)
        );
        return None;
    }
    git(&proj, &["init", "-q"]);
    std::fs::write(proj.join(".gitignore"), RULES).unwrap();

    let mut ruby = Command::new("ruby");
    ruby.args(["-e", "puts Gem.ruby_api_version"]);
    cache_env::isolate(&mut ruby);
    let api = ruby.output().expect("failed to run ruby");
    let api = String::from_utf8_lossy(&api.stdout).trim().to_string();
    let gem_dir = proj
        .join("vendor/bundle/ruby")
        .join(&api)
        .join("gems")
        .join(format!("{LCS}-{LCS_VERSION}"));
    assert!(
        gem_dir.join(".rspec").is_file(),
        "{LCS} {LCS_VERSION} ships .rspec (test premise)"
    );
    let orig = std::fs::read(gem_dir.join(LCS_RB)).expect("the installed file");
    let marker = format!(
        "\nmodule Diff\n  module LCS\n    SOCKET_PATCH_VENDOR_E2E = \"{UUID}\"\n  end\nend\n"
    );
    let patched: Vec<u8> = [orig.as_slice(), marker.as_bytes()].concat();
    let purl = format!("pkg:gem/{LCS}@{LCS_VERSION}");
    stage_patch_with_vuln(&proj, &purl, LCS_RB, &orig, &patched);

    let cwd = proj.to_str().unwrap();
    let (code, stdout, stderr) =
        run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
    assert_eq!(
        code, 0,
        "vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["summary"]["applied"], 1, "one package vendored: {env}");
    Some(VendoredLcs {
        tmp,
        proj,
        path_config,
    })
}

/// A project whose `.gitignore` has a rule that matches a file the gem
/// ships ([`vendored_lcs_project`]). The vendoring checkout holds the file
/// either way, so the proof is a real `git commit` and `git clone`: the
/// clone holds the whole copy, `vendor --check` passes there as it does in
/// the checkout that vendored, and a frozen `bundle install` loads the
/// patched gem.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_file_a_project_rule_ignores_reaches_a_git_clone() {
    const GEM: &str = LCS;
    const VERSION: &str = LCS_VERSION;
    const RB: &str = LCS_RB;
    let Some(VendoredLcs {
        tmp,
        proj,
        path_config,
    }) = vendored_lcs_project("gitignored-file")
    else {
        return;
    };
    let cwd = proj.to_str().unwrap();

    // What the vendoring checkout says: every file of the copy is one git
    // commits, and the check passes.
    let uuid_dir = format!(".socket/vendor/gem/{UUID}");
    let copy_rel = format!("{uuid_dir}/{GEM}-{VERSION}");
    assert_eq!(
        std::fs::read_to_string(proj.join(&uuid_dir).join(".gitignore")).unwrap(),
        "!*\n"
    );
    assert!(proj.join(&uuid_dir).join(".gitattributes").is_file());
    let ignored = git(&proj, &["status", "--short", "--ignored", "--", ".socket"]);
    assert!(
        !ignored.lines().any(|line| line.starts_with("!!")),
        "git ignores files under .socket/:\n{ignored}"
    );
    let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--check", "--cwd", cwd]);
    assert_eq!(
        code, 0,
        "check in the vendoring checkout:\n{stdout}\n{stderr}"
    );

    // Commit what the next steps name and clone it.
    git(&proj, &["add", "-A"]);
    git(&proj, &["commit", "-q", "-m", "vendor"]);
    let clone = tmp.path().join("clone");
    git(tmp.path(), &["clone", "-q", cwd, clone.to_str().unwrap()]);
    assert!(
        !clone.join("vendor").exists(),
        "the clone must not carry an installed tree (test bug)"
    );
    assert!(
        clone.join(&copy_rel).join(".rspec").is_file(),
        "the clone lost the file the project's rule matches"
    );

    let clone_cwd = clone.to_str().unwrap();
    let (code, stdout, stderr) = run_socket(&clone, &["vendor", "--check", "--cwd", clone_cwd]);
    assert_eq!(
        code, 0,
        "vendor --check must pass in a fresh clone.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !format!("{stdout}{stderr}").contains("vendor_inventory_mismatch"),
        "{stdout}\n{stderr}"
    );

    // The clone installs frozen from the vendored path and loads the
    // patched file.
    let config = bundle(&clone, &argv(&path_config), false);
    assert!(config.status.success(), "bundle config in the clone");
    let lock_committed = std::fs::read(clone.join("Gemfile.lock")).unwrap();
    let ci = bundle(&clone, &["install"], true);
    assert!(
        ci.status.success(),
        "frozen `bundle install` in the clone.\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ci.stdout),
        String::from_utf8_lossy(&ci.stderr)
    );
    assert_eq!(
        std::fs::read(clone.join("Gemfile.lock")).unwrap(),
        lock_committed
    );
    let probe = bundle(
        &clone,
        &[
            "exec",
            "ruby",
            "-e",
            "require \"diff/lcs\"\nputs Diff::LCS::SOCKET_PATCH_VENDOR_E2E\n\
             puts $LOADED_FEATURES.grep(%r{/diff/lcs\\.rb\\z})",
        ],
        false,
    );
    let probe_out = String::from_utf8_lossy(&probe.stdout).into_owned();
    assert!(
        probe.status.success() && probe_out.contains(UUID),
        "the clone must load the patched gem.\nstdout:\n{probe_out}\nstderr:\n{}",
        String::from_utf8_lossy(&probe.stderr)
    );
    assert!(
        probe_out.contains(&format!("{copy_rel}/{RB}")),
        "loaded from the vendored path:\n{probe_out}"
    );
}

/// #2471: a copy that 5.1.0 vendored has no `.gitignore` or
/// `.gitattributes` in its uuid dir, and a fresh clone of it lacks the
/// files a project rule ignored. The next `vendor` (the run behind `scan
/// --mode vendored`) or `repair` restores them, and each must say so: the
/// two files by name, a summary that is not "nothing to do", and the
/// commit step, on the run that wrote them and on no later one. After the
/// commit they name, a clone passes `vendor --check`.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_and_repair_name_the_files_they_restore_and_the_commit() {
    const COMMIT: &str = "Commit .socket/vendor/: the files this run restored there";
    let Some(VendoredLcs { tmp, proj, .. }) = vendored_lcs_project("restored-files") else {
        return;
    };
    let cwd = proj.to_str().unwrap();
    let uuid_dir = format!(".socket/vendor/gem/{UUID}");
    let copy_rel = format!("{uuid_dir}/{LCS}-{LCS_VERSION}");
    let metadata = [".gitignore", ".gitattributes"].map(|file| format!("{uuid_dir}/{file}"));
    // The tree as 5.1.0 left it: no metadata in the uuid dir.
    let drop_metadata = || {
        for file in &metadata {
            std::fs::remove_file(proj.join(file)).unwrap();
        }
    };
    let assert_restored = |what: &str, stdout: &str, stderr: &str| {
        for file in &metadata {
            assert!(proj.join(file).is_file(), "{what}: {file} is back");
            assert!(
                stderr.contains(&format!("restored {}", metadata[0])) && stderr.contains(file),
                "{what} names {file}.\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
        }
        assert!(
            stdout.contains("Next steps:") && stdout.contains(COMMIT),
            "{what} names the commit.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            !stdout.contains("nothing to do"),
            "{what} did something.\nstdout:\n{stdout}"
        );
    };
    let assert_quiet = |what: &str, stdout: &str, stderr: &str| {
        assert!(
            !stdout.contains("Next steps:") && !stderr.contains("restored "),
            "{what} restored nothing.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    };

    // ── vendor: the metadata alone ───────────────────────────────────────
    drop_metadata();
    let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--offline", "--cwd", cwd]);
    assert_eq!(
        code, 0,
        "vendor re-run.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_restored("the vendor re-run", &stdout, &stderr);
    assert!(
        stdout.contains("1 package is already vendored; restored its files under .socket/vendor/."),
        "{stdout}"
    );
    // `--json` carries the same advisory, uncounted.
    drop_metadata();
    let (code, stdout, stderr) =
        run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
    assert_eq!(
        code, 0,
        "vendor --json.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let env = parse_json_envelope(&stdout);
    let events = env["events"].as_array().unwrap();
    let written: Vec<_> = events
        .iter()
        .filter(|e| e["errorCode"] == "vendor_git_metadata_written")
        .collect();
    assert_eq!(written.len(), 1, "{env}");
    assert_eq!(env["summary"]["applied"], 0, "{env}");
    // In sync: nothing restored, nothing to commit.
    let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--offline", "--cwd", cwd]);
    assert_eq!(
        code, 0,
        "in-sync vendor.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_quiet("the in-sync vendor", &stdout, &stderr);
    assert!(
        stdout.contains("1 package is already vendored; nothing to do."),
        "{stdout}"
    );

    // ── vendor: a file git left out of the clone, downloaded again ───────
    drop_metadata();
    std::fs::remove_file(proj.join(&copy_rel).join(".rspec")).unwrap();
    let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--offline", "--cwd", cwd]);
    assert_eq!(
        code, 0,
        "vendor rebuild.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        proj.join(&copy_rel).join(".rspec").is_file(),
        "the file is back"
    );
    assert!(
        stdout.contains(&format!(
            "Redownloaded pkg:gem/{LCS}@{LCS_VERSION} ({copy_rel})"
        )),
        "the rebuild names the copy.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("Next steps:") && stdout.contains(COMMIT),
        "the rebuild names the commit.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(!stdout.contains("nothing to do"), "{stdout}");

    // ── repair: the same two cases ───────────────────────────────────────
    drop_metadata();
    let (code, stdout, stderr) = run_socket(&proj, &["repair", "--offline", "--cwd", cwd]);
    assert_eq!(code, 0, "repair.\nstdout:\n{stdout}\nstderr:\n{stderr}");
    assert_restored("repair", &stdout, &stderr);
    let (code, stdout, stderr) = run_socket(&proj, &["repair", "--offline", "--cwd", cwd]);
    assert_eq!(
        code, 0,
        "in-sync repair.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_quiet("the in-sync repair", &stdout, &stderr);
    std::fs::remove_file(proj.join(&copy_rel).join(".rspec")).unwrap();
    let (code, stdout, stderr) = run_socket(&proj, &["repair", "--offline", "--cwd", cwd]);
    assert_eq!(
        code, 0,
        "repair redownload.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("Redownloaded") && stdout.contains(COMMIT),
        "the redownload names the commit.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    // A dry run restores nothing and names no commit.
    drop_metadata();
    let (code, stdout, stderr) =
        run_socket(&proj, &["repair", "--dry-run", "--offline", "--cwd", cwd]);
    assert_eq!(
        code, 0,
        "repair --dry-run.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_quiet("the dry run", &stdout, &stderr);
    assert!(
        !proj.join(&metadata[0]).exists(),
        "a dry run writes nothing"
    );
    let (code, stdout, stderr) = run_socket(&proj, &["repair", "--offline", "--cwd", cwd]);
    assert_eq!(code, 0, "repair.\nstdout:\n{stdout}\nstderr:\n{stderr}");

    // The commit the run names is what a clone needs.
    git(&proj, &["add", "-A"]);
    git(&proj, &["commit", "-q", "-m", "vendor"]);
    let clone = tmp.path().join("clone");
    git(tmp.path(), &["clone", "-q", cwd, clone.to_str().unwrap()]);
    let clone_cwd = clone.to_str().unwrap();
    let (code, stdout, stderr) = run_socket(&clone, &["vendor", "--check", "--cwd", clone_cwd]);
    assert_eq!(
        code, 0,
        "vendor --check in a clone of the commit.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

/// #2435: a gem vendored as platform gems without the patch of the ruby
/// gem (not offered to the run) is vendored through the patch of the first
/// platform the lock names, whose uuid names its directory. When that
/// platform leaves the lock (`bundle lock --remove-platform`), the next
/// run goes on through the next platform's patch, and the gem must still
/// be vendored ONCE: one directory and one ledger entry, a `vendor
/// --check` that passes, a frozen install, and a `rollback` that gives
/// back the Gemfile byte for byte and the lock bundler writes for that
/// removal on the registry lock.
///
/// Run as a vendored scan leaves the project (a detached ledger entry,
/// and a run that no longer selects the patch of the platform that left)
/// and as a `vendor` re-run finds it (that patch is still in the
/// manifest).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "host capstone: shells out to a real bundler >= 2.3; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
async fn gem_vendor_platform_gems_stay_vendored_once_when_the_lead_platform_leaves_the_lock() {
    let Some(bundler) = bundler_e2e::gate("e2e_vendor_gem_build", "platform lead", (2, 3), &|c| {
        cache_env::isolate(c);
    }) else {
        return;
    };
    for narrowed in [true, false] {
        let what = match narrowed {
            true => "a scan's detached entry",
            false => "the full manifest",
        };
        let tmp = tempfile::tempdir().unwrap();
        // Bundler spells the lock's `file://` remote with the real path.
        let base = tmp.path().canonicalize().unwrap();
        let (fixture, proj, platforms, patched) = platform_gem_project(&bundler, &base, PLAT);
        let own = platforms[0].clone();
        let gemfile_path = proj.join("Gemfile");
        let lock_path = proj.join("Gemfile.lock");
        let gemfile_before = std::fs::read(&gemfile_path).unwrap();
        let lock_before = std::fs::read(&lock_path).unwrap();

        // The platform patches alone: the ruby gem's is not offered.
        let stage = |platforms: &[String]| {
            stage_patches_with_vuln(
                &proj,
                &fix_patches(UUID, platforms)[1..],
                "lib/sockplat.rb",
                PLAT_PRISTINE.as_bytes(),
                patched.as_bytes(),
            );
        };
        stage(&platforms);
        let server = platform_patch_service(&fixture.join("service"), UUID, &platforms, &[]).await;
        let uri = server.uri();
        let cwd = proj.to_str().unwrap();
        let vendor = || {
            run_socket(
                &proj,
                &["vendor", "--json", "--cwd", cwd, "--patch-server-url", &uri],
            )
        };
        // The ledger's entries, as `(purl, uuid)`, and the directories
        // under `.socket/vendor/gem/`.
        let vendored = || {
            let state = std::fs::read_to_string(proj.join(".socket/vendor/state.json")).unwrap();
            let state: serde_json::Value = serde_json::from_str(&state).unwrap();
            let entries: Vec<(String, String)> = state["entries"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(purl, entry)| (purl.clone(), entry["uuid"].as_str().unwrap().to_string()))
                .collect();
            let mut dirs: Vec<String> = std::fs::read_dir(proj.join(".socket/vendor/gem"))
                .unwrap()
                .map(|dir| dir.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            dirs.sort();
            (entries, dirs)
        };

        let (code, stdout, stderr) = vendor();
        assert_eq!(
            code, 0,
            "{what}: vendor failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        // The lead is the patch of the first platform the lock names
        // (bundler sorts them).
        let mut sorted = platforms.clone();
        sorted.sort();
        let patch_of = |platform: &str| {
            (
                format!("pkg:gem/{PLAT}@{PLAT_VERSION}?platform={platform}"),
                build_uuid(UUID, platform),
            )
        };
        let lead = patch_of(&sorted[0]);
        assert_eq!(
            vendored(),
            (vec![lead.clone()], vec![lead.1.clone()]),
            "{what}: vendored through the first locked platform's patch (test premise)"
        );

        // That platform leaves the lock. The same removal on the registry
        // lock is what a rollback owes afterwards.
        let dropped = sorted[0].as_str();
        let remove_platform = |root: &Path| {
            let out = bundle(root, &["lock", "--remove-platform", dropped], false);
            assert!(
                out.status.success(),
                "{what}: `bundle lock --remove-platform {dropped}` failed in {}:\n{}",
                root.display(),
                String::from_utf8_lossy(&out.stderr)
            );
            std::fs::read_to_string(root.join("Gemfile.lock")).unwrap()
        };
        let registry = base.join("registry-removed");
        std::fs::create_dir_all(&registry).unwrap();
        std::fs::write(registry.join("Gemfile"), &gemfile_before).unwrap();
        std::fs::write(registry.join("Gemfile.lock"), &lock_before).unwrap();
        common::fs_tree::copy_tree(&proj.join(".bundle"), &registry.join(".bundle"));
        let lock_removed = remove_platform(&registry);
        let wired_removed = remove_platform(&proj);
        // A bundler before 2.5 keeps the platform's spec entries, so the
        // lock still names the gem's first platform: nothing to test.
        if wired_removed.contains(&format!("{PLAT} ({PLAT_VERSION}-{dropped})")) {
            eprintln!("e2e_vendor_gem_build (platform lead): this bundler keeps the removed platform's lock entry; skipping");
            return;
        }
        if narrowed {
            // A scan's entry is detached: the ledger keeps it whatever the
            // run's patches are, so it is this run's to replace.
            let state_path = proj.join(".socket/vendor/state.json");
            let state = std::fs::read_to_string(&state_path).unwrap();
            let mut state: serde_json::Value = serde_json::from_str(&state).unwrap();
            state["entries"][lead.0.as_str()]["detached"] = serde_json::json!(true);
            std::fs::write(&state_path, serde_json::to_string_pretty(&state).unwrap()).unwrap();
            stage(&sorted[1..]);
        }

        // The next run: the gem is vendored through the next platform's
        // patch, and nothing of the first copy is left.
        let (code, stdout, stderr) = vendor();
        assert_eq!(
            code, 0,
            "{what}: the run after the removal failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        let next = patch_of(&sorted[1]);
        assert_eq!(
            vendored(),
            (vec![next.clone()], vec![next.1.clone()]),
            "{what}: one ledger entry and one directory, the next platform's"
        );
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["summary"]["failed"], 0, "{what}: nothing failed: {env}");
        assert!(
            env["events"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|e| e["errorCode"] == "vendor_stale_artifact_removed"),
            "{what}: the run says it removed the first copy: {env}"
        );
        let copy_rel = format!(".socket/vendor/gem/{}/{PLAT}-{PLAT_VERSION}", next.1);
        let gemfile = std::fs::read_to_string(&gemfile_path).unwrap();
        assert!(
            gemfile.contains(&format!("path: \"{copy_rel}\"")) && !gemfile.contains(&lead.1),
            "{what}: the Gemfile names the one directory:\n{gemfile}"
        );
        let lock = std::fs::read_to_string(&lock_path).unwrap();
        assert!(
            lock.starts_with(&format!("PATH\n  remote: {copy_rel}\n")) && !lock.contains(&lead.1),
            "{what}: the lock names the one directory:\n{lock}"
        );
        let mut trees: Vec<String> = std::fs::read_dir(proj.join(&copy_rel))
            .unwrap()
            .map(|dir| dir.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        trees.sort();
        assert_eq!(
            trees,
            sorted[1..],
            "{what}: one tree per platform still locked"
        );

        let (code, stdout, stderr) = run_socket(
            &proj,
            &[
                "vendor",
                "--check",
                "--cwd",
                cwd,
                "--patch-server-url",
                &uri,
            ],
        );
        let audit = format!("{stdout}{stderr}");
        assert!(
            !audit.contains("wiring missing") && !audit.contains(&lead.1),
            "{what}: vendor --check has no entry of the first copy to report:\n{audit}"
        );
        // The full manifest still records the patch of the platform that
        // left, which the audit reports as not vendored whichever patch
        // the gem is vendored through.
        if narrowed {
            assert_eq!(code, 0, "{what}: vendor --check must pass:\n{audit}");
        }
        // A frozen install needs this machine's platform in the lock.
        if dropped != own {
            let ci = bundle(&proj, &["install"], true);
            assert!(
                ci.status.success(),
                "{what}: the vendored pair must install frozen.\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&ci.stdout),
                String::from_utf8_lossy(&ci.stderr),
            );
        }

        let (code, stdout, stderr) = run_socket(
            &proj,
            &["rollback", "--yes", "--json", "--offline", "--cwd", cwd],
        );
        assert_eq!(
            code, 0,
            "{what}: rollback failed.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_eq!(
            std::fs::read_to_string(&lock_path).unwrap(),
            lock_removed,
            "{what}: rollback must give back the registry lock without the removed platform"
        );
        assert_eq!(
            std::fs::read(&gemfile_path).unwrap(),
            gemfile_before,
            "{what}: rollback must restore the Gemfile byte for byte"
        );
        assert!(!proj.join(".socket/vendor").exists(), "{what}");
    }
}

/// The `vendor_gem_other_lock_out_of_date` advisories of a JSON envelope.
fn other_lock_advisories(env: &serde_json::Value) -> Vec<String> {
    env["events"]
        .as_array()
        .map(|events| {
            events
                .iter()
                .filter(|e| e["errorCode"] == "vendor_gem_other_lock_out_of_date")
                .map(|e| e["reason"].as_str().unwrap_or_default().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// #2715: a dual boot whose `Gemfile.next` loads the `Gemfile` with
/// `eval_gemfile` keeps a second lock, `Gemfile.next.lock`. Vendoring
/// rack edits `Gemfile` and `Gemfile.lock`, so the second lock is out of
/// date and its frozen install fails; the run said nothing. It now names
/// that lock and the command that updates it, the command works, and
/// `vendor --revert`, which leaves the updated second lock on the
/// vendored copy, names it again.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_and_revert_name_a_dual_boot_lock_they_leave_out_of_date() {
    let Some((_tmp, proj, _bundler, _purl)) = staged_rack_project("second lock") else {
        return;
    };
    let cwd = proj.to_str().unwrap();
    // Bundler <= 2.0 persists `BUNDLE_FROZEN: "true"` into `.bundle/config`
    // on a frozen install; a developer's unfrozen install runs from the
    // committed config.
    let bundle_config = proj.join(".bundle/config");
    let committed_config = std::fs::read(&bundle_config).unwrap();
    let bundle_next = |frozen: bool| {
        if !frozen {
            std::fs::write(&bundle_config, &committed_config).unwrap();
        }
        let mut cmd = Command::new("bundle");
        cmd.arg("install").current_dir(&proj);
        hermetic::scrub_socket_vars(&mut cmd);
        hermetic::scrub_extra(&mut cmd, &[hermetic::Extra::Bundle]);
        cache_env::isolate(&mut cmd);
        cmd.env("BUNDLE_APP_CONFIG", proj.join(".bundle"));
        cmd.env("BUNDLE_GEMFILE", "Gemfile.next");
        if frozen {
            cmd.env("BUNDLE_FROZEN", "true");
        }
        cmd.output().expect("failed to run bundle")
    };
    let text = |out: &Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    const REMEDY: &str =
        "Run `BUNDLE_GEMFILE=Gemfile.next bundle install` and commit Gemfile.next.lock";

    std::fs::write(proj.join("Gemfile.next"), "eval_gemfile \"Gemfile\"\n").unwrap();
    let lock = bundle_next(false);
    assert!(lock.status.success(), "{}", text(&lock));
    let original_next_lock = std::fs::read(proj.join("Gemfile.next.lock")).unwrap();
    let frozen = bundle_next(true);
    assert!(frozen.status.success(), "{}", text(&frozen));

    let (code, stdout, stderr) =
        run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
    assert_eq!(code, 0, "vendor failed.\n{stdout}\n{stderr}");
    let env = parse_json_envelope(&stdout);
    let warned = other_lock_advisories(&env);
    assert_eq!(warned.len(), 1, "vendor names the second lock once: {env}");
    assert!(
        warned[0].starts_with(
            "Gemfile.next.lock is also resolved from Gemfile (Gemfile.next loads it with \
             `eval_gemfile`)"
        ),
        "{}",
        warned[0]
    );
    assert!(warned[0].ends_with(REMEDY), "{}", warned[0]);
    assert_eq!(
        std::fs::read(proj.join("Gemfile.next.lock")).unwrap(),
        original_next_lock,
        "vendor leaves the second lock to Bundler"
    );
    let broken = bundle_next(true);
    assert!(
        !broken.status.success(),
        "the second lock is out of date after vendor (test premise):\n{}",
        text(&broken)
    );

    // The command it names updates the lock, and a re-run is quiet.
    let update = bundle_next(false);
    assert!(update.status.success(), "{}", text(&update));
    let fixed = bundle_next(true);
    assert!(fixed.status.success(), "{}", text(&fixed));
    let (code, stdout, stderr) =
        run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
    assert_eq!(code, 0, "vendor re-run failed.\n{stdout}\n{stderr}");
    assert_eq!(
        other_lock_advisories(&parse_json_envelope(&stdout)),
        [] as [&str; 0],
        "an updated second lock is not warned about"
    );

    // The way back: the second lock still names the vendored copy.
    let (code, stdout, stderr) = run_socket(&proj, &["vendor", "--revert", "--json", "--cwd", cwd]);
    assert_eq!(code, 0, "revert failed.\n{stdout}\n{stderr}");
    let env = parse_json_envelope(&stdout);
    let warned = other_lock_advisories(&env);
    assert_eq!(warned.len(), 1, "revert names the second lock once: {env}");
    assert!(
        warned[0].contains("still names the patch source"),
        "{}",
        warned[0]
    );
    assert!(warned[0].ends_with(REMEDY), "{}", warned[0]);
    let broken = bundle_next(true);
    assert!(
        !broken.status.success(),
        "the second lock is out of date after the revert (test premise):\n{}",
        text(&broken)
    );
    let update = bundle_next(false);
    assert!(update.status.success(), "{}", text(&update));
    let fixed = bundle_next(true);
    assert!(fixed.status.success(), "{}", text(&fixed));
}

/// A nested project whose `Gemfile` loads the root one with `eval_gemfile`
/// and keeps a lock of its own (docs/ecosystems.md, "Ruby gems: a second
/// lock for the same Gemfile"). The managed block the root project gets
/// for a transitive gem is part of the nested `Gemfile` too, so a block of
/// the nested project's own is a second declaration of the gem. Whatever
/// the order of the two runs, and whether or not the two projects hold the
/// same patch, Bundler still takes the nested project afterwards: one
/// `bundle install` (the lock update the root run asks for), then a frozen
/// one.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_nested_project_that_loads_the_root_gemfile_still_installs() {
    const ROOT: &str = "source \"https://rubygems.org\"\n\ngem \"rack-test\"\n";
    const NESTED: &str = "eval_gemfile \"../../Gemfile\"\n";
    let mut failures = Vec::new();
    for (root_first, root_patch) in [
        (true, UUID),
        (false, UUID),
        (true, UUID_NEXT),
        (false, UUID_NEXT),
    ] {
        let what = format!(
            "{}, the root project on {}",
            if root_first {
                "root, then services/api"
            } else {
                "services/api, then root"
            },
            if root_patch == UUID {
                "the same patch"
            } else {
                "a newer patch"
            },
        );
        let Some((_tmp, proj, bundler, purl)) = staged_rack_project("nested project") else {
            return;
        };
        std::fs::write(proj.join("Gemfile"), ROOT).unwrap();
        assert!(
            bundle(&proj, &["install"], false).status.success(),
            "{what}: root installs"
        );
        let nested = proj.join("services/api");
        std::fs::create_dir_all(nested.join(".socket/blobs")).unwrap();
        std::fs::write(nested.join("Gemfile"), NESTED).unwrap();
        let config = bundler.config_local_args("path", "vendor/bundle");
        assert!(bundle(&nested, &argv(&config), false).status.success());
        assert!(
            bundle(&nested, &["install"], false).status.success(),
            "{what}: nested installs"
        );
        // Bundler <= 2.0 persists `BUNDLE_FROZEN: "true"` into
        // `.bundle/config` on a frozen install; the developer's unfrozen
        // install after the vendor runs is made from the committed config.
        let bundle_config = nested.join(".bundle/config");
        let committed_config = std::fs::read(&bundle_config).unwrap();
        assert!(
            bundle(&nested, &["install"], true).status.success(),
            "{what}: and frozen"
        );

        // Each project holds the patch in its own manifest: the nested one
        // the first patch, the root one that patch or a newer one.
        for file in ["manifest.json", "blobs"] {
            let (from, to) = (
                proj.join(".socket").join(file),
                nested.join(".socket").join(file),
            );
            if from.is_dir() {
                for blob in std::fs::read_dir(&from).unwrap().flatten() {
                    std::fs::copy(blob.path(), to.join(blob.file_name())).unwrap();
                }
            } else {
                std::fs::copy(&from, &to).unwrap();
            }
        }
        if root_patch != UUID {
            let version = purl.rsplit('@').next().unwrap();
            let installed = std::fs::read_dir(proj.join("vendor/bundle/ruby"))
                .unwrap()
                .flatten()
                .map(|api| {
                    api.path()
                        .join("gems")
                        .join(format!("{DEP}-{version}"))
                        .join("lib/rack.rb")
                })
                .find(|lib| lib.is_file())
                .expect("installed lib/rack.rb");
            let orig = std::fs::read(&installed).unwrap();
            let next: Vec<u8> = [orig.as_slice(), b"\n# SOCKET-PATCH-NEXT-MARKER\n"].concat();
            stage_patches_with_vuln(
                &proj,
                &[(purl.clone(), root_patch.to_string())],
                "lib/rack.rb",
                &orig,
                &next,
            );
        }

        // The root `Gemfile` is above the nested project: it is read
        // inside a git checkout only.
        git(&proj, &["init", "-q"]);
        let nested_gemfile = || std::fs::read_to_string(nested.join("Gemfile")).unwrap();

        let mut runs = Vec::new();
        let order = if root_first {
            [&proj, &nested]
        } else {
            [&nested, &proj]
        };
        for dir in order {
            let cwd = dir.to_str().unwrap();
            let (code, stdout, _) =
                run_socket(dir, &["vendor", "--json", "--offline", "--cwd", cwd]);
            let env = parse_json_envelope(&stdout);
            runs.push(format!(
                "{} exit {code} {}",
                if dir == &proj { "root" } else { "services/api" },
                env["status"]
            ));
            if dir == &nested {
                // The gem is the root project's: skipped, and said so.
                assert_eq!(code, 0, "{what}: the nested run: {env}");
                let skips = loaded_project_skips(&env);
                assert_eq!(skips.len(), 1, "{what}: {env}");
                assert!(
                    skips[0].starts_with(
                        "Gemfile loads ../../Gemfile with `eval_gemfile`, and \
                         ../../Gemfile.lock locks rack too: "
                    ) && skips[0].contains(
                        "Vendor rack in the project of ../../Gemfile, then run `bundle \
                         install` here and commit Gemfile.lock"
                    ),
                    "{what}: {}",
                    skips[0]
                );
            }
        }
        assert_eq!(
            nested_gemfile(),
            NESTED,
            "{what}: the nested Gemfile gets no block"
        );
        assert!(
            !nested.join(".socket/vendor").exists(),
            "{what}: nothing is vendored in the nested project"
        );
        // The check agrees: the patch the nested manifest records is the
        // root project's to vendor, not one whose ledger entry is missing.
        let cwd = nested.to_str().unwrap();
        let (code, stdout, stderr) =
            run_socket(&nested, &["vendor", "--check", "--json", "--cwd", cwd]);
        assert_eq!(
            code, 0,
            "{what}: vendor --check failed.\n{stdout}\n{stderr}"
        );
        assert_eq!(
            loaded_project_skips(&parse_json_envelope(&stdout)).len(),
            1,
            "{what}: {stdout}"
        );

        std::fs::write(&bundle_config, &committed_config).unwrap();
        let install = bundle(&nested, &["install"], false);
        let frozen = bundle(&nested, &["install"], true);
        if !install.status.success() || !frozen.status.success() {
            let said = |out: &Output| {
                let all = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                [
                    "You cannot specify the same gem twice",
                    "more than once",
                    "The list of sources changed",
                ]
                .into_iter()
                .filter(|needle| all.contains(needle))
                .collect::<Vec<_>>()
                .join("; ")
            };
            failures.push(format!(
                "{what}: vendor runs [{}]; then in services/api `bundle install` exit {} ({}), frozen exit {} ({})",
                runs.join(", "),
                install.status.code().unwrap_or(-1),
                said(&install),
                frozen.status.code().unwrap_or(-1),
                said(&frozen),
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "Bundler refuses the nested project after vendor runs that succeeded:\n{}",
        failures.join("\n")
    );
}

/// The details of the `vendor_gem_loaded_project_owns_gem` skips of a
/// `vendor --json` envelope.
fn loaded_project_skips(env: &serde_json::Value) -> Vec<String> {
    env["events"]
        .as_array()
        .map(|events| {
            events
                .iter()
                .filter(|e| {
                    e["action"] == "skipped"
                        && e["errorCode"] == "vendor_gem_loaded_project_owns_gem"
                })
                .map(|e| e["reason"].as_str().unwrap_or_default().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// #2904, a nested project that already holds a managed block beside the
/// root project's (an earlier release wrote it, or a run made outside a
/// git checkout, which is how this test gets one). The nested run leaves
/// the block as it is and names the way out, and that way out works: the
/// rollback takes the block out, one `bundle install` brings the nested
/// lock in step with the root `Gemfile`, and the nested project then
/// installs frozen and loads rack from the root project's vendored copy.
#[test]
#[ignore = "host capstone: shells out to a real bundler >= 1.17; the unpinned `test` job \
            skips it, the e2e job runs it with a pinned toolchain via --ignored"]
fn gem_vendor_nested_project_with_a_block_of_its_own_is_shown_the_way_out() {
    const ROOT: &str = "source \"https://rubygems.org\"\n\ngem \"rack-test\"\n";
    const NESTED: &str = "eval_gemfile \"../../Gemfile\"\n";
    let Some((_tmp, proj, bundler, purl)) = staged_rack_project("nested project block") else {
        return;
    };
    std::fs::write(proj.join("Gemfile"), ROOT).unwrap();
    assert!(bundle(&proj, &["install"], false).status.success());
    let nested = proj.join("services/api");
    std::fs::create_dir_all(nested.join(".socket/blobs")).unwrap();
    std::fs::write(nested.join("Gemfile"), NESTED).unwrap();
    let config = bundler.config_local_args("path", "vendor/bundle");
    assert!(bundle(&nested, &argv(&config), false).status.success());
    assert!(bundle(&nested, &["install"], false).status.success());
    let bundle_config = nested.join(".bundle/config");
    let committed_config = std::fs::read(&bundle_config).unwrap();
    std::fs::copy(
        proj.join(".socket/manifest.json"),
        nested.join(".socket/manifest.json"),
    )
    .unwrap();
    for blob in std::fs::read_dir(proj.join(".socket/blobs"))
        .unwrap()
        .flatten()
    {
        std::fs::copy(
            blob.path(),
            nested.join(".socket/blobs").join(blob.file_name()),
        )
        .unwrap();
    }
    let vendor = |dir: &Path| {
        let cwd = dir.to_str().unwrap();
        let (code, stdout, stderr) =
            run_socket(dir, &["vendor", "--json", "--offline", "--cwd", cwd]);
        assert_eq!(code, 0, "vendor in {cwd} failed.\n{stdout}\n{stderr}");
        parse_json_envelope(&stdout)
    };

    let manifest = std::fs::read(nested.join(".socket/manifest.json")).unwrap();

    // Outside a checkout the root `Gemfile` is not read, and the nested
    // project gets its block as before.
    vendor(&nested);
    let with_block = std::fs::read_to_string(nested.join("Gemfile")).unwrap();
    assert!(
        with_block.contains("# >>> socket-patch vendor (managed) >>>"),
        "the nested project holds a block of its own (test premise):\n{with_block}"
    );
    let lock_with_block = std::fs::read_to_string(nested.join("Gemfile.lock")).unwrap();
    git(&proj, &["init", "-q"]);
    vendor(&proj);
    assert!(
        !bundle(&nested, &["install"], true).status.success(),
        "two blocks fail the frozen install (test premise)"
    );

    // The nested run changes nothing and names the rollback.
    let env = vendor(&nested);
    let skips = loaded_project_skips(&env);
    assert_eq!(skips.len(), 1, "{env}");
    assert!(
        skips[0]
            .starts_with("Gemfile holds the managed block an earlier vendored run added for rack")
            && skips[0].contains(&format!("Run `socket-patch rollback {purl}` here")),
        "{}",
        skips[0]
    );
    assert_eq!(
        std::fs::read_to_string(nested.join("Gemfile")).unwrap(),
        with_block
    );
    assert_eq!(
        std::fs::read_to_string(nested.join("Gemfile.lock")).unwrap(),
        lock_with_block
    );

    // The way out it names. The check passes over the block, which is
    // wired as recorded, and warns of it with the same way out.
    let cwd = nested.to_str().unwrap();
    let (code, stdout, stderr) =
        run_socket(&nested, &["vendor", "--check", "--json", "--cwd", cwd]);
    assert_eq!(code, 0, "vendor --check failed.\n{stdout}\n{stderr}");
    let check = parse_json_envelope(&stdout);
    let warned: Vec<&str> = check["warnings"]
        .as_array()
        .map(|warnings| {
            warnings
                .iter()
                .filter(|w| w["code"] == "vendor_gem_loaded_project_owns_gem")
                .filter_map(|w| w["detail"].as_str())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(warned.len(), 1, "{check}");
    assert!(
        warned[0].contains(&format!("Run `socket-patch rollback {purl}` here")),
        "{}",
        warned[0]
    );
    let (code, stdout, stderr) = run_socket(
        &nested,
        &["rollback", &purl, "--json", "--offline", "--cwd", cwd],
    );
    assert_eq!(code, 0, "rollback failed.\n{stdout}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(nested.join("Gemfile")).unwrap(),
        NESTED,
        "the rollback takes the block out"
    );
    // Bundler <= 2.0 persisted `BUNDLE_FROZEN: "true"` into `.bundle/config`
    // on the frozen install above; a developer's unfrozen install runs
    // from the committed config.
    std::fs::write(&bundle_config, &committed_config).unwrap();
    let install = bundle(&nested, &["install"], false);
    assert!(
        install.status.success(),
        "{}",
        String::from_utf8_lossy(&install.stderr)
    );
    let frozen = bundle(&nested, &["install"], true);
    assert!(
        frozen.status.success(),
        "{}",
        String::from_utf8_lossy(&frozen.stderr)
    );
    let loaded = bundle(
        &nested,
        &[
            "exec",
            "ruby",
            "-e",
            "require \"rack\"; puts $LOADED_FEATURES.grep(/rack\\.rb$/)",
        ],
        true,
    );
    let loaded = String::from_utf8_lossy(&loaded.stdout).into_owned();
    let root_copy = format!(".socket/vendor/gem/{UUID}/");
    assert!(
        loaded.contains(&root_copy) && !loaded.contains("services/api"),
        "the nested project loads rack from the root project's copy: {loaded}"
    );
    let patched = std::fs::read_to_string(loaded.trim()).unwrap();
    assert!(
        patched.contains("SOCKET-PATCH-VENDOR-E2E-MARKER"),
        "{loaded}"
    );
    // The nested lock now names the root project's copy, whose ledger
    // entry is the root project's: no entry this project lost.
    let (code, stdout, stderr) =
        run_socket(&nested, &["vendor", "--check", "--json", "--cwd", cwd]);
    assert_eq!(code, 0, "vendor --check failed.\n{stdout}\n{stderr}");
    // And a later nested run for the same patch stays a skip that changes
    // nothing: the copy the nested lock now names is the root project's,
    // and its ledger entry is there, not one this project lost.
    std::fs::write(nested.join(".socket/manifest.json"), &manifest).unwrap();
    let env = vendor(&nested);
    assert_eq!(loaded_project_skips(&env).len(), 1, "{env}");
    assert_eq!(
        std::fs::read_to_string(nested.join("Gemfile")).unwrap(),
        NESTED
    );
}

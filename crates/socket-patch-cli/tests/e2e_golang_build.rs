#![cfg(unix)]
//! Full go-toolchain capstone for the Go `replace`-redirect: proves the patched
//! bytes are actually LINKED by `go build`, and that the read-only
//! `apply --check` redirect auditor detects drift in the committed copy.
//!
//! Go is the one ecosystem that still uses the project-local `replace`-redirect
//! (the module cache is `go.sum`-verified, so in-place patching can't build).
//! There is no longer a build-time guard or `setup` step for Go — the committed
//! `go.mod` `replace` + `.socket/go-patches/` copy is the whole mechanism, and
//! `go build` links it with no extra wiring.
//!
//! Hermetic + offline: a tiny upstream module is served from a local file
//! GOPROXY into a temp GOMODCACHE, so no network and no pre-cached module are
//! needed. Skips when `go`/`zip` aren't installed (a failure under
//! `SOCKET_PATCH_GO_E2E_REQUIRED`; the Go release is whatever `go` is on
//! `PATH` — see `golang_e2e_matrix`).
//!
//! VEX tail: the committed go-patches redirect attests (manifest record) on
//! a fresh checkout built fully offline; with the manifest deleted it is NOT
//! attestable — `./.socket/go-patches/M@v` carries no patch uuid, so there
//! is no record to resolve (documented limitation of `apply`'s agent-mode
//! redirect; hosted/vendored wiring carries the uuid and is covered by
//! `e2e_golang_hosted_build` / `e2e_vendor_golang_build`).

use std::path::Path;
use std::process::Command;

#[path = "common/mod.rs"]
mod common;
#[path = "golang_e2e_matrix/mod.rs"]
mod golang_e2e_matrix;
#[path = "vex_e2e_common/mod.rs"]
mod vex_e2e_common;

use common::{cache_env, git_sha256};
use vex_e2e_common::{
    assert_absent, assert_attested, run_vex, strip_manifest, Marker, VexRun, VexVia,
};

const UMOD: &str = "example.com/upstream";
const UVER: &str = "v1.0.0";
const UPURL: &str = "pkg:golang/example.com/upstream@v1.0.0";
const UUID: &str = "4d5e6f70-8192-4a1b-8c2d-0123456789ab";
const GHSA: &str = "GHSA-gogo-patc-hes1";
const CVE: &str = "CVE-2026-5151";
const PRISTINE_LIB: &str = "package upstream\n\nfunc Greeting() string { return \"PRISTINE\" }\n";
const PATCHED_LIB: &str = "package upstream\n\nfunc Greeting() string { return \"PATCHED\" }\n";

/// Env for every `go` invocation: hermetic file-proxy + temp cache, sums off.
/// `GOTOOLCHAIN=local` keeps the installed toolchain from trying to download
/// a different one — an ambient `GOTOOLCHAIN` pin would otherwise send every
/// `go` command chasing a toolchain the file proxy can't serve.
fn go_env<'a>(modcache: &'a str, proxy_url: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("GOMODCACHE", modcache),
        ("GOPROXY", proxy_url),
        ("GOSUMDB", "off"),
        ("GOFLAGS", "-mod=mod"),
        ("GOTOOLCHAIN", "local"),
    ]
}

/// [`go_env`] with `GOFLAGS=-mod=readonly`: a build that proves the
/// committed go.mod and go.sum are complete.
fn readonly_env<'a>(env: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    env.iter()
        .map(|&(k, v)| {
            if k == "GOFLAGS" {
                (k, "-mod=readonly")
            } else {
                (k, v)
            }
        })
        .collect()
}

/// Run socket-patch through the shared hermetic runner with the fixture
/// GOMODCACHE (the go crawler resolves installed modules through it).
fn run_socket(cwd: &Path, args: &[&str], modcache: &Path) -> (i32, String, String) {
    common::run_with_env(cwd, args, &[("GOMODCACHE", modcache.to_str().unwrap())])
}

/// Run `go` with its caches sandboxed, then the fixture's own env on top.
///
/// `GOMODCACHE` alone is not isolation: `go build` keeps its compiled objects
/// in `GOCACHE`, a different directory that does not follow `GOPATH` either,
/// so without [`cache_env::isolate`] this test still filled the real home.
fn go(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new("go");
    cmd.args(args).current_dir(dir);
    // No ambient `GOWORK`/`GOFLAGS`/`go env -w` file: an exported
    // `GOWORK=<file>` fails every `go mod download` in `stage`.
    common::hermetic::scrub_extra(&mut cmd, &[common::hermetic::Extra::Go]);
    cache_env::isolate(&mut cmd);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run go")
}

/// Build the upstream module into a file-proxy and `go mod download` it into a
/// temp GOMODCACHE. Returns (consumer_dir, modcache, proxy_url).
fn stage(tmp: &Path) -> (std::path::PathBuf, std::path::PathBuf, String) {
    stage_with(tmp, golang_e2e_matrix::go_directive())
}

/// [`stage`] with the upstream module's `go` directive version. `go mod
/// tidy` raises the consumer's directive to its dependencies' highest, so
/// an unpruned (go 1.16) consumer needs a go 1.16 upstream.
fn stage_with(tmp: &Path, upstream_go: &str) -> (std::path::PathBuf, std::path::PathBuf, String) {
    let godir = golang_e2e_matrix::go_directive();
    // Staging dir holding `<mod>@<ver>/` for zipping.
    let stage = tmp.join("stage").join(format!("{UMOD}@{UVER}"));
    std::fs::create_dir_all(&stage).unwrap();
    std::fs::write(
        stage.join("go.mod"),
        format!("module {UMOD}\n\ngo {upstream_go}\n"),
    )
    .unwrap();
    std::fs::write(stage.join("lib.go"), PRISTINE_LIB).unwrap();

    // File-proxy layout: proxy/<mod>/@v/<ver>.{info,mod,zip}.
    let pxv = tmp.join("proxy").join(UMOD).join("@v");
    std::fs::create_dir_all(&pxv).unwrap();
    std::fs::write(
        pxv.join(format!("{UVER}.info")),
        format!("{{\"Version\":\"{UVER}\"}}"),
    )
    .unwrap();
    std::fs::write(
        pxv.join(format!("{UVER}.mod")),
        format!("module {UMOD}\n\ngo {upstream_go}\n"),
    )
    .unwrap();
    let zip_out = pxv.join(format!("{UVER}.zip"));
    let zip_status = Command::new("zip")
        .args([
            "-q",
            "-r",
            zip_out.to_str().unwrap(),
            &format!("{UMOD}@{UVER}"),
        ])
        .current_dir(tmp.join("stage"))
        .status()
        .expect("run zip");
    assert!(zip_status.success(), "zip failed");

    let modcache = tmp.join("modcache");
    std::fs::create_dir_all(&modcache).unwrap();
    let proxy_url = format!("file://{}", tmp.join("proxy").display());

    // Consumer module that calls the patched symbol.
    let consumer = tmp.join("consumer");
    std::fs::create_dir_all(&consumer).unwrap();
    std::fs::write(
        consumer.join("go.mod"),
        format!("module example.com/consumer\n\ngo {godir}\n\nrequire {UMOD} {UVER}\n"),
    )
    .unwrap();
    std::fs::write(
        consumer.join("main.go"),
        format!(
            "package main\n\nimport (\n\t\"fmt\"\n\t\"{UMOD}\"\n)\n\nfunc main() {{ fmt.Println(\"OUT:\", upstream.Greeting()) }}\n"
        ),
    )
    .unwrap();

    let env = go_env(modcache.to_str().unwrap(), &proxy_url);
    let dl = go(
        &consumer,
        &["mod", "download", &format!("{UMOD}@{UVER}")],
        &env,
    );
    assert!(
        dl.status.success(),
        "go mod download failed: {}",
        String::from_utf8_lossy(&dl.stderr)
    );

    (consumer, modcache, proxy_url)
}

/// Hand-build the patch manifest + blob (apply will read these offline).
fn write_patch(consumer: &Path) {
    let socket = consumer.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    let before = git_sha256(PRISTINE_LIB.as_bytes());
    let after = git_sha256(PATCHED_LIB.as_bytes());
    let manifest = format!(
        "{{\"patches\":{{\"{UPURL}\":{{\"uuid\":\"{UUID}\",\"exportedAt\":\"t\",\"files\":{{\"lib.go\":{{\"beforeHash\":\"{before}\",\"afterHash\":\"{after}\"}}}},\"vulnerabilities\":{{\"{GHSA}\":{{\"cves\":[\"{CVE}\"],\"summary\":\"s\",\"severity\":\"high\",\"description\":\"d\"}}}},\"description\":\"\",\"license\":\"\",\"tier\":\"\"}}}},\"setup\":{{\"manual\":[\"golang\"]}}}}"
    );
    std::fs::write(socket.join("manifest.json"), manifest).unwrap();
    std::fs::write(socket.join("blobs").join(&after), PATCHED_LIB).unwrap();
}

fn chmod_writable(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for e in walkdir(dir) {
        let _ = std::fs::set_permissions(&e, std::fs::Permissions::from_mode(0o755));
    }
}
fn walkdir(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![dir.to_path_buf()];
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walkdir(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

#[test]
fn go_build_links_patch_via_replace_redirect() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build") {
        return;
    }
    // RED guard for the toolchain pin: bake the hostile ambient value in so
    // this suite fails deterministically if the leak returns. `GOTOOLCHAIN`
    // must lose to go_env's `local` pin (or every `go` command chases a
    // nonexistent toolchain through the file proxy). `SOCKET_DRY_RUN` needs
    // no guard here: `spawn_env_hygiene` pins `hermetic::command`'s scrub.
    std::env::set_var("GOTOOLCHAIN", "go1.99.99");
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy_url) = stage(tmp.path());
    let cs = consumer.to_str().unwrap();
    let mc = modcache.to_str().unwrap();
    let goenv = go_env(mc, &proxy_url);

    // Baseline build links PRISTINE.
    let base = go(&consumer, &["run", "."], &goenv);
    assert!(
        base.status.success(),
        "baseline run failed: {}",
        String::from_utf8_lossy(&base.stderr)
    );
    assert!(String::from_utf8_lossy(&base.stdout).contains("OUT: PRISTINE"));

    // Patch + apply (socket-patch reads only the cache; no `go`). This writes the
    // project-local copy under `.socket/go-patches/` and the `go.mod` `replace`.
    write_patch(&consumer);
    let (code, so, se) = run_socket(
        &consumer,
        &["apply", "--offline", "--ecosystems", "golang", "--cwd", cs],
        &modcache,
    );
    assert_eq!(code, 0, "apply failed.\n{so}\n{se}");

    // The patched bytes are now LINKED by `go build` via the `replace` redirect.
    let patched = go(&consumer, &["run", "."], &goenv);
    assert!(
        patched.status.success(),
        "patched run failed: {}",
        String::from_utf8_lossy(&patched.stderr)
    );
    assert!(
        String::from_utf8_lossy(&patched.stdout).contains("OUT: PATCHED"),
        "patched symbol not linked: {}",
        String::from_utf8_lossy(&patched.stdout)
    );

    // `apply --check` (read-only redirect auditor) reports the committed
    // redirect as in sync.
    let (code, _so, _se) = run_socket(
        &consumer,
        &["apply", "--check", "--ecosystems", "golang", "--cwd", cs],
        &modcache,
    );
    assert_eq!(code, 0, "apply --check should be in sync after apply");

    // Corrupt the committed copy → `apply --check` must detect drift (exit !=0).
    let copy_file = consumer
        .join(".socket/go-patches/example.com")
        .join(format!("upstream@{UVER}"))
        .join("lib.go");
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&copy_file, std::fs::Permissions::from_mode(0o644));
    }
    std::fs::write(
        &copy_file,
        "package upstream\n\nfunc Greeting() string { return \"DRIFT\" }\n",
    )
    .unwrap();
    let (code, _so, _se) = run_socket(
        &consumer,
        &["apply", "--check", "--ecosystems", "golang", "--cwd", cs],
        &modcache,
    );
    assert_ne!(
        code, 0,
        "apply --check must detect drift in the committed copy"
    );

    // A fresh `apply` re-materialises the copy and `go build` links PATCHED again.
    let (code, _so, _se) = run_socket(
        &consumer,
        &["apply", "--offline", "--ecosystems", "golang", "--cwd", cs],
        &modcache,
    );
    assert_eq!(code, 0, "re-apply should heal the drifted copy");
    let healed = go(&consumer, &["run", "."], &goenv);
    assert!(
        String::from_utf8_lossy(&healed.stdout).contains("OUT: PATCHED"),
        "re-apply should restore the patched bytes: {}",
        String::from_utf8_lossy(&healed.stdout)
    );

    // ── VEX over a fresh checkout of the committed redirect ─────────────
    let fresh = tmp.path().join("fresh");
    golang_e2e_matrix::checkout(&consumer, &fresh);
    let fresh_mc = tmp.path().join("fresh-modcache");
    std::fs::create_dir_all(&fresh_mc).unwrap();
    let offline = go_env(fresh_mc.to_str().unwrap(), "off");
    let run = go(&fresh, &["run", "."], &offline);
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("OUT: PATCHED"),
        "fresh checkout (GOPROXY=off) must link the committed copy: {}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    // `vex` reads the committed copy only (empty cache); `apply` needs the
    // pristine module the redirect copies from, so it runs after the
    // checkout's `go mod download` (the stage's populated cache).
    let vex = |via: VexVia, offline: bool| {
        let cache = if via == VexVia::Apply {
            &modcache
        } else {
            &fresh_mc
        };
        let r = VexRun {
            offline,
            product: Some("pkg:golang/example.com/consumer@v0.0.1".into()),
            ..VexRun::default()
        }
        .via(via)
        .env("GOMODCACHE", cache)
        .env("GOFLAGS", "");
        run_vex(&vex_e2e_common::binary(), &fresh, &r)
    };
    // With the manifest (the record owner in agent mode): attested.
    let out = vex(VexVia::Vex, true);
    assert_eq!(out.code, Some(0), "{out}");
    assert_attested(out.doc(), UPURL, UUID, Marker::Applied, &[(GHSA, &[CVE])]);
    let out = vex(VexVia::Apply, true);
    assert_eq!(out.code, Some(0), "{out}");
    assert_attested(out.doc(), UPURL, UUID, Marker::Applied, &[(GHSA, &[CVE])]);
    // Manifest deleted: the go-patches path names no patch uuid, so there is
    // nothing to attest (not a false attestation: exit 2, no document), and
    // an embedded `apply --vex` keeps its calm no-manifest exit 0.
    strip_manifest(&fresh);
    let out = vex(VexVia::Vex, false);
    assert_eq!(out.code, Some(2), "{out}");
    assert_eq!(out.envelope["error"]["code"], "manifest_not_found", "{out}");
    assert_absent(out.doc.as_ref(), UPURL);
    let out = vex(VexVia::Apply, false);
    assert_eq!(out.code, Some(0), "{out}");
    assert_eq!(out.envelope["status"], "noManifest", "{out}");
    assert!(out.doc.is_none(), "{out}");

    // Best-effort: relax perms so the temp cache cleans up.
    chmod_writable(tmp.path());
}

// ── consumer sync: vendor/modules.txt (#343) and requirements (#618) ──

/// Publish `module@version` (its files, `go.mod` included) into the file
/// proxy at `tmp/proxy`.
fn publish(tmp: &Path, module: &str, version: &str, files: &[(&str, &str)]) {
    let stage_root = tmp.join("stage-pub");
    let _ = std::fs::remove_dir_all(&stage_root);
    let dir = stage_root.join(format!("{module}@{version}"));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, body) in files {
        std::fs::write(dir.join(name), body).unwrap();
    }
    let pxv = tmp.join("proxy").join(module).join("@v");
    std::fs::create_dir_all(&pxv).unwrap();
    std::fs::write(
        pxv.join(format!("{version}.info")),
        format!("{{\"Version\":\"{version}\"}}"),
    )
    .unwrap();
    let go_mod = files.iter().find(|(n, _)| *n == "go.mod").unwrap().1;
    std::fs::write(pxv.join(format!("{version}.mod")), go_mod).unwrap();
    let status = Command::new("zip")
        .args([
            "-q",
            "-r",
            pxv.join(format!("{version}.zip")).to_str().unwrap(),
            &format!("{module}@{version}"),
        ])
        .current_dir(&stage_root)
        .status()
        .expect("run zip");
    assert!(status.success(), "zip failed");
    let mut list = std::fs::read_to_string(pxv.join("list")).unwrap_or_default();
    list.push_str(&format!("{version}\n"));
    std::fs::write(pxv.join("list"), list).unwrap();
}

/// The JSON `warnings[]` codes of a `--json` run's stdout.
fn warnings_of(stdout: &str) -> Vec<String> {
    common::envelope::codes_in(&common::envelope::parse_json_envelope(stdout)["warnings"])
}

/// #343: in a project with a committed `vendor/` (`go mod vendor`), the
/// redirect alone breaks every default build ("inconsistent vendoring").
/// apply names `go mod vendor`, `apply --check` reports the drift until it
/// is run, and the same holds the other way round after a rollback.
#[test]
fn committed_vendor_dir_needs_go_mod_vendor_after_apply_and_rollback() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(vendor-dir)") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy_url) = stage(tmp.path());
    let cs = consumer.to_str().unwrap();
    let mc = modcache.to_str().unwrap();
    let mut goenv = go_env(mc, &proxy_url);
    let vendored = go(&consumer, &["mod", "vendor"], &goenv);
    assert!(
        vendored.status.success(),
        "go mod vendor: {}",
        String::from_utf8_lossy(&vendored.stderr)
    );
    // Default flags from here on: go builds from vendor/.
    goenv.retain(|(k, _)| *k != "GOFLAGS");
    goenv.push(("GOFLAGS", ""));
    let base = go(&consumer, &["build", "./..."], &goenv);
    assert!(
        base.status.success(),
        "{}",
        String::from_utf8_lossy(&base.stderr)
    );

    write_patch(&consumer);
    let (code, so, se) = run_socket(
        &consumer,
        &[
            "apply",
            "--offline",
            "--ecosystems",
            "golang",
            "--json",
            "--cwd",
            cs,
        ],
        &modcache,
    );
    assert_eq!(code, 0, "apply failed.\n{so}\n{se}");
    assert!(
        warnings_of(&so).contains(&"go_vendor_modules_txt_out_of_sync".to_string()),
        "apply must name the vendor/modules.txt regeneration:\n{so}"
    );
    let broken = go(&consumer, &["build", "./..."], &goenv);
    assert!(
        !broken.status.success()
            && String::from_utf8_lossy(&broken.stderr).contains("inconsistent vendoring"),
        "the fixture reproduces the broken build: {}",
        String::from_utf8_lossy(&broken.stderr)
    );
    let (code, _so, se) = run_socket(
        &consumer,
        &["apply", "--check", "--ecosystems", "golang", "--cwd", cs],
        &modcache,
    );
    assert_eq!(
        code, 1,
        "apply --check must report the out-of-sync vendor/:\n{se}"
    );
    assert!(se.contains("go mod vendor"), "{se}");

    // The step the warning names fixes the build, and --check agrees.
    let revendor = go(&consumer, &["mod", "vendor"], &goenv);
    assert!(
        revendor.status.success(),
        "{}",
        String::from_utf8_lossy(&revendor.stderr)
    );
    let run = go(&consumer, &["run", "."], &goenv);
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("OUT: PATCHED"),
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let (code, so, se) = run_socket(
        &consumer,
        &["apply", "--check", "--ecosystems", "golang", "--cwd", cs],
        &modcache,
    );
    assert_eq!(code, 0, "in sync after go mod vendor:\n{so}\n{se}");

    std::fs::write(
        consumer.join("vendor").join(UMOD).join("lib.go"),
        PRISTINE_LIB,
    )
    .unwrap();
    let native = go(&consumer, &["run", "."], &goenv);
    assert!(String::from_utf8_lossy(&native.stdout).contains("OUT: PRISTINE"));
    let (code, so, se) = run_socket(
        &consumer,
        &[
            "apply",
            "--check",
            "--offline",
            "--json",
            "--ecosystems",
            "golang",
        ],
        &modcache,
    );
    assert_eq!(code, 1, "native vendor drift must fail audit: {so} {se}");
    assert!(so.contains("go_vendor_content_mismatch"), "{so}");
    let (code, so, se) = run_socket(
        &consumer,
        &[
            "vex",
            "--offline",
            "--json",
            "--product",
            "pkg:golang/example.com/consumer@v1.0.0",
            "--output",
            "vex.json",
        ],
        &modcache,
    );
    assert_eq!(code, 1, "native vendor drift must not attest: {so} {se}");
    assert!(so.contains("go_vendor_content_mismatch"), "{so}");
    assert!(go(&consumer, &["mod", "vendor"], &goenv).status.success());

    // Rollback drops the replace; modules.txt still records it.
    let (code, so, se) = run_socket(
        &consumer,
        &[
            "rollback",
            "--offline",
            "--ecosystems",
            "golang",
            "--json",
            "--cwd",
            cs,
        ],
        &modcache,
    );
    assert_eq!(code, 0, "rollback failed.\n{so}\n{se}");
    assert!(
        warnings_of(&so).contains(&"go_vendor_modules_txt_out_of_sync".to_string()),
        "rollback must name the vendor/modules.txt regeneration:\n{so}"
    );
    let (code, _so, se) = run_socket(
        &consumer,
        &["apply", "--check", "--ecosystems", "golang", "--cwd", cs],
        &modcache,
    );
    assert_eq!(code, 1, "stale vendor/modules.txt is drift:\n{se}");
    assert!(
        se.contains("no longer has") && se.contains("go mod vendor"),
        "{se}"
    );

    chmod_writable(tmp.path());
}

/// #1766: `go work vendor` records a non-root member's replace relative to
/// the workspace root (`./consumer/.socket/go-patches/…`). After rollback
/// or remove in that member every workspace build fails "inconsistent
/// vendoring", so both must warn and `apply --check` must report it.
#[test]
fn go_work_vendor_member_needs_go_work_vendor_after_rollback_and_remove() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(go-work-vendor)") {
        return;
    }
    if golang_e2e_matrix::go_minor() < 22 {
        eprintln!("SKIP: `go work vendor` needs Go 1.22+");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy_url) = stage(tmp.path());
    let ws = tmp.path();
    std::fs::write(ws.join("go.work"), "go 1.22\n\nuse ./consumer\n").unwrap();
    let cs = consumer.to_str().unwrap();
    let mc = modcache.to_str().unwrap();
    let mut goenv = go_env(mc, &proxy_url);
    goenv.retain(|(k, _)| *k != "GOFLAGS");
    goenv.push(("GOFLAGS", ""));
    let vendor = |what: &str| {
        let out = go(ws, &["work", "vendor"], &goenv);
        assert!(
            out.status.success(),
            "go work vendor ({what}): {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let warns = |args: &[&str], what: &str| {
        let (code, so, se) = run_socket(&consumer, args, &modcache);
        assert_eq!(code, 0, "{what} failed.\n{so}\n{se}");
        assert!(
            warnings_of(&so).contains(&"go_vendor_modules_txt_out_of_sync".to_string()),
            "{what} must name the vendor/modules.txt regeneration:\n{so}"
        );
    };
    let apply = ["apply", "--offline", "--json", "--cwd", cs];
    vendor("before apply");

    write_patch(&consumer);
    warns(&apply, "apply");
    vendor("after apply");
    let run = go(ws, &["run", "./consumer"], &goenv);
    assert!(
        String::from_utf8_lossy(&run.stdout).contains("OUT: PATCHED"),
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let modules_txt = std::fs::read_to_string(ws.join("vendor/modules.txt")).unwrap();
    assert!(
        modules_txt.contains("=> ./consumer/.socket/go-patches/"),
        "the fixture records the member replace relative to go.work:\n{modules_txt}"
    );

    for (what, args) in [
        (
            "rollback",
            vec!["rollback", "--offline", "--json", "--cwd", cs],
        ),
        (
            "remove",
            vec!["remove", UPURL, "--offline", "--json", "--cwd", cs],
        ),
    ] {
        warns(&args, what);
        let broken = go(ws, &["build", "./consumer"], &goenv);
        assert!(
            !broken.status.success()
                && String::from_utf8_lossy(&broken.stderr).contains("inconsistent vendoring"),
            "{what}: the fixture reproduces the broken build: {}",
            String::from_utf8_lossy(&broken.stderr)
        );
        let (code, _so, se) = run_socket(
            &consumer,
            &["apply", "--check", "--ecosystems", "golang", "--cwd", cs],
            &modcache,
        );
        assert_eq!(code, 1, "{what}: stale vendor/modules.txt is drift:\n{se}");
        assert!(
            se.contains("no longer has") && se.contains("go work vendor"),
            "{what}: {se}"
        );

        // The step the warning names fixes the build.
        vendor(what);
        let run = go(ws, &["run", "./consumer"], &goenv);
        assert!(
            String::from_utf8_lossy(&run.stdout).contains("OUT: PRISTINE"),
            "{what}: {}{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        if what == "rollback" {
            // Re-apply and re-vendor so `remove` starts from a patched,
            // in-sync workspace (rollback dropped the manifest entry).
            write_patch(&consumer);
            warns(&apply, "re-apply");
            vendor("after re-apply");
        }
    }

    chmod_writable(tmp.path());
}

/// #618: a patch whose go.mod raises a requirement (the common security-fix
/// shape) leaves the default `-mod=readonly` build failing with "updates
/// to go.mod needed". apply names `go mod tidy`, `apply --check` reports
/// the drift until it is run, and after it the patched bytes build.
#[test]
fn patched_go_mod_requirement_bump_needs_go_mod_tidy() {
    requirement_bump(false);
}

#[test]
fn dependency_only_patch_attests_after_native_vendoring() {
    requirement_bump(true);
}

fn requirement_bump(dependency_only: bool) {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(requirements)") {
        return;
    }
    let godir = golang_e2e_matrix::go_directive();
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    const DEP: &str = "example.com/dep";
    let dep_mod = format!("module {DEP}\n\ngo {godir}\n");
    let dep_src = |tag: &str| {
        format!("package dep\n\nfunc Safe(s string) string {{ return \"{tag}-\" + s }}\n")
    };
    publish(
        t,
        DEP,
        "v1.0.0",
        &[("go.mod", &dep_mod), ("dep.go", &dep_src("OLD"))],
    );
    publish(
        t,
        DEP,
        "v1.1.0",
        &[("go.mod", &dep_mod), ("dep.go", &dep_src("FIXED"))],
    );
    let up_mod = |v: &str| format!("module {UMOD}\n\ngo {godir}\n\nrequire {DEP} {v}\n");
    let up_lib = |tag: &str| {
        format!(
            "package upstream\n\nimport \"{DEP}\"\n\nfunc Greeting() string {{ return dep.Safe(\"{tag}\") }}\n"
        )
    };
    let (before_mod, after_mod) = (up_mod("v1.0.0"), up_mod("v1.1.0"));
    let marker = if dependency_only {
        "PRISTINE"
    } else {
        "PATCHED"
    };
    let (before_lib, after_lib) = (up_lib("PRISTINE"), up_lib(marker));
    publish(
        t,
        UMOD,
        UVER,
        &[("go.mod", &before_mod), ("lib.go", &before_lib)],
    );

    let modcache = t.join("modcache");
    std::fs::create_dir_all(&modcache).unwrap();
    let proxy_url = format!("file://{}", t.join("proxy").display());
    let consumer = t.join("consumer");
    std::fs::create_dir_all(&consumer).unwrap();
    std::fs::write(
        consumer.join("go.mod"),
        format!("module example.com/consumer\n\ngo {godir}\n\nrequire {UMOD} {UVER}\n"),
    )
    .unwrap();
    std::fs::write(
        consumer.join("main.go"),
        format!(
            "package main\n\nimport (\n\t\"fmt\"\n\t\"{UMOD}\"\n)\n\nfunc main() {{ fmt.Println(\"OUT:\", upstream.Greeting()) }}\n"
        ),
    )
    .unwrap();
    let mc = modcache.to_str().unwrap();
    let mut goenv = go_env(mc, &proxy_url);
    let tidy = go(&consumer, &["mod", "tidy"], &goenv);
    assert!(
        tidy.status.success(),
        "{}",
        String::from_utf8_lossy(&tidy.stderr)
    );
    goenv.retain(|(k, _)| *k != "GOFLAGS");
    goenv.push(("GOFLAGS", ""));
    let base = go(&consumer, &["run", "."], &goenv);
    assert!(
        String::from_utf8_lossy(&base.stdout).contains("OUT: OLD-PRISTINE"),
        "{}",
        String::from_utf8_lossy(&base.stderr)
    );

    // The patch: lib.go and the go.mod requirement bump.
    let socket = consumer.join(".socket");
    std::fs::create_dir_all(socket.join("blobs")).unwrap();
    for body in [&after_lib, &after_mod] {
        std::fs::write(socket.join("blobs").join(git_sha256(body.as_bytes())), body).unwrap();
    }
    let mut manifest = serde_json::json!({"patches": {UPURL: {
        "uuid": UUID, "exportedAt": "t",
        "files": {
            "lib.go": {"beforeHash": git_sha256(before_lib.as_bytes()),
                       "afterHash": git_sha256(after_lib.as_bytes())},
            "go.mod": {"beforeHash": git_sha256(before_mod.as_bytes()),
                       "afterHash": git_sha256(after_mod.as_bytes())},
        },
        "vulnerabilities": {GHSA: {"cves": [CVE], "summary": "s", "severity": "high",
                                   "description": "d"}},
        "description": "", "license": "", "tier": ""}}});
    if dependency_only {
        manifest["patches"][UPURL]["files"]
            .as_object_mut()
            .unwrap()
            .remove("lib.go");
    }
    std::fs::write(socket.join("manifest.json"), manifest.to_string()).unwrap();

    let cs = consumer.to_str().unwrap();
    let (code, so, se) = run_socket(
        &consumer,
        &[
            "apply",
            "--offline",
            "--ecosystems",
            "golang",
            "--json",
            "--cwd",
            cs,
        ],
        &modcache,
    );
    assert_eq!(code, 0, "apply failed.\n{so}\n{se}");
    assert!(
        warnings_of(&so).contains(&"go_requirements_out_of_sync".to_string()),
        "apply must name the go.mod/go.sum refresh:\n{so}"
    );
    let broken = go(&consumer, &["build", "./..."], &goenv);
    assert!(
        !broken.status.success(),
        "the fixture reproduces the readonly failure"
    );
    let (code, _so, se) = run_socket(
        &consumer,
        &["apply", "--check", "--ecosystems", "golang", "--cwd", cs],
        &modcache,
    );
    assert_eq!(
        code, 1,
        "apply --check must report the requirement drift:\n{se}"
    );
    assert!(se.contains("go mod tidy"), "{se}");

    let mut tidy_env = goenv.clone();
    tidy_env.retain(|(k, _)| *k != "GOFLAGS");
    tidy_env.push(("GOFLAGS", "-mod=mod"));
    let tidy = go(&consumer, &["mod", "tidy"], &tidy_env);
    assert!(
        tidy.status.success(),
        "{}",
        String::from_utf8_lossy(&tidy.stderr)
    );
    let run = go(&consumer, &["run", "."], &goenv);
    assert!(
        String::from_utf8_lossy(&run.stdout).contains(&format!("OUT: FIXED-{marker}")),
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let (code, so, se) = run_socket(
        &consumer,
        &["apply", "--check", "--ecosystems", "golang", "--cwd", cs],
        &modcache,
    );
    assert_eq!(code, 0, "in sync after go mod tidy:\n{so}\n{se}");
    assert!(go(&consumer, &["mod", "vendor"], &goenv).status.success());
    assert!(go_out(&consumer, &goenv).contains(&format!("OUT: FIXED-{marker}")));
    let (code, so, se) = check(&consumer, &modcache);
    assert_eq!(code, 0, "native vendor requirements in sync: {so} {se}");
    let (code, so, se) = run_socket(
        &consumer,
        &[
            "vex",
            "--offline",
            "--json",
            "--product",
            "pkg:golang/example.com/consumer@v1.0.0",
            "--output",
            "vex.json",
        ],
        &modcache,
    );
    assert_eq!(code, 0, "dependency patch must attest: {so} {se}");
    assert!(std::fs::read_to_string(consumer.join("vex.json"))
        .unwrap()
        .contains(GHSA));
    let modules = consumer.join("vendor/modules.txt");
    let text = std::fs::read_to_string(&modules)
        .unwrap()
        .replace("# example.com/dep v1.1.0", "# example.com/dep v1.0.0");
    std::fs::write(modules, text).unwrap();
    let (code, so, se) = run_socket(
        &consumer,
        &[
            "vex",
            "--offline",
            "--json",
            "--product",
            "pkg:golang/example.com/consumer@v1.0.0",
            "--output",
            "vex.json",
        ],
        &modcache,
    );
    assert_eq!(code, 1, "old dependency must not attest: {so} {se}");
    assert!(so.contains("go_vendor_content_mismatch"), "{so}");

    chmod_writable(tmp.path());
}

// ── the go.work in effect (#393, #458, #531) ─────────────────────────

/// Workspace-mode go env: `-mod=mod` is rejected in workspace mode, so
/// `GOFLAGS` is cleared (the consumers carry a tidy go.sum instead).
fn workspace_env<'a>(modcache: &'a str, proxy_url: &'a str) -> Vec<(&'a str, &'a str)> {
    let mut env = go_env(modcache, proxy_url);
    env.retain(|(k, _)| *k != "GOFLAGS");
    env.push(("GOFLAGS", ""));
    env
}

/// A module at `dir` that requires the upstream and prints its greeting,
/// with the go.sum `go mod tidy` writes (outside any workspace).
fn consumer_module(dir: &Path, module: &str, modcache: &str, proxy_url: &str) {
    let godir = golang_e2e_matrix::go_directive();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("go.mod"),
        format!("module {module}\n\ngo {godir}\n\nrequire {UMOD} {UVER}\n"),
    )
    .unwrap();
    std::fs::write(
        dir.join("main.go"),
        format!(
            "package main\n\nimport (\n\t\"fmt\"\n\t\"{UMOD}\"\n)\n\nfunc main() {{ fmt.Println(\"OUT:\", upstream.Greeting()) }}\n"
        ),
    )
    .unwrap();
    let mut env = go_env(modcache, proxy_url);
    env.push(("GOWORK", "off"));
    let tidy = go(dir, &["mod", "tidy"], &env);
    assert!(
        tidy.status.success(),
        "go mod tidy: {}",
        String::from_utf8_lossy(&tidy.stderr)
    );
}

fn go_out(dir: &Path, env: &[(&str, &str)]) -> String {
    let out = go(dir, &["run", "."], env);
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn apply_json(dir: &Path, modcache: &Path) -> (i32, String, String) {
    run_socket(
        dir,
        &[
            "apply",
            "--offline",
            "--ecosystems",
            "golang",
            "--json",
            "--cwd",
            dir.to_str().unwrap(),
        ],
        modcache,
    )
}

/// [`apply_json`] with `--allow-patch-conflicts`, for guards behind that gate.
fn apply_json_consented(dir: &Path, modcache: &Path) -> (i32, String, String) {
    run_socket(
        dir,
        &[
            "apply",
            "--offline",
            "--allow-patch-conflicts",
            "--ecosystems",
            "golang",
            "--json",
            "--cwd",
            dir.to_str().unwrap(),
        ],
        modcache,
    )
}

fn check(dir: &Path, modcache: &Path) -> (i32, String, String) {
    run_socket(
        dir,
        &[
            "apply",
            "--check",
            "--ecosystems",
            "golang",
            "--cwd",
            dir.to_str().unwrap(),
        ],
        modcache,
    )
}

/// Standalone `vex --json` over `dir`: must not attest the upstream patch
/// and must say why (`go_workspace_override`).
fn assert_vex_omits(dir: &Path, modcache: &Path, product: &str) {
    let r = VexRun {
        offline: true,
        product: Some(product.into()),
        ..VexRun::default()
    }
    .env("GOMODCACHE", modcache)
    .env("GOFLAGS", "");
    let out = run_vex(&vex_e2e_common::binary(), dir, &r);
    assert_absent(out.doc.as_ref(), UPURL);
    vex_e2e_common::assert_not_attested(&out.envelope, UPURL, "go_workspace_override");
    assert!(
        warnings_of(&out.stdout).contains(&"go_workspace_replace_ineffective".to_string()),
        "{out}"
    );
}

fn replace_lines(go_mod: &Path) -> Vec<String> {
    std::fs::read_to_string(go_mod)
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("replace "))
        .map(str::to_string)
        .collect()
}

/// #393: a user `replace` of the module in go.work overrides any member
/// replace. apply must refuse instead of reporting a patch the build
/// doesn't link; a replace written before the go.work appeared fails
/// `apply --check` and is left out of VEX.
#[test]
fn go_work_replace_overrides_the_socket_replace() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(go-work-replace)") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy_url) = stage(tmp.path());
    let mc = modcache.to_str().unwrap();
    let mut tidy_env = go_env(mc, &proxy_url);
    tidy_env.push(("GOWORK", "off"));
    assert!(go(&consumer, &["mod", "tidy"], &tidy_env).status.success());
    let fork = tmp.path().join("fork");
    std::fs::create_dir_all(&fork).unwrap();
    std::fs::write(fork.join("go.mod"), format!("module {UMOD}\n\ngo 1.21\n")).unwrap();
    std::fs::write(
        fork.join("lib.go"),
        "package upstream\n\nfunc Greeting() string { return \"FORK\" }\n",
    )
    .unwrap();
    let go_work = format!("go 1.21\n\nuse .\n\nreplace {UMOD} {UVER} => ../fork\n");
    std::fs::write(consumer.join("go.work"), &go_work).unwrap();
    let env = workspace_env(mc, &proxy_url);
    assert!(go_out(&consumer, &env).contains("OUT: FORK"));

    write_patch(&consumer);
    // The go.work replace is also a user patch; consent past that gate so
    // the run reaches the go.work guard this test is about.
    // The dry run predicts the refusal.
    let (code, so, se) = run_socket(
        &consumer,
        &[
            "apply",
            "--offline",
            "--dry-run",
            "--allow-patch-conflicts",
            "--ecosystems",
            "golang",
            "--json",
            "--cwd",
            consumer.to_str().unwrap(),
        ],
        &modcache,
    );
    assert_ne!(
        code, 0,
        "apply --dry-run must predict the refusal:\n{so}\n{se}"
    );
    assert!(so.contains("go.work replaces"), "{so}");
    let (code, so, se) = apply_json_consented(&consumer, &modcache);
    assert_ne!(
        code, 0,
        "apply must refuse an overridden replace:\n{so}\n{se}"
    );
    assert!(so.contains("go.work replaces"), "{so}");
    assert!(replace_lines(&consumer.join("go.mod")).is_empty());
    assert!(
        !consumer.join(".socket/go-patches").exists(),
        "a refused apply leaves no copy behind"
    );
    assert!(go_out(&consumer, &env).contains("OUT: FORK"));

    // Applied before the go.work replace existed: the replace is inert.
    std::fs::remove_file(consumer.join("go.work")).unwrap();
    let (code, so, se) = apply_json_consented(&consumer, &modcache);
    assert_eq!(code, 0, "apply without go.work:\n{so}\n{se}");
    std::fs::write(consumer.join("go.work"), &go_work).unwrap();
    assert!(go_out(&consumer, &env).contains("OUT: FORK"));
    // A re-run doesn't call the inert replace in sync.
    let (code, so, se) = apply_json_consented(&consumer, &modcache);
    assert_ne!(code, 0, "re-run apply must refuse:\n{so}\n{se}");
    let (code, so, se) = check(&consumer, &modcache);
    assert_eq!(
        code, 1,
        "apply --check must flag the inert replace:\n{so}\n{se}"
    );
    assert!(
        se.contains("go_workspace_replace_ineffective") || se.contains("go.work replaces"),
        "{se}"
    );
    assert_vex_omits(
        &consumer,
        &modcache,
        "pkg:golang/example.com/consumer@v0.0.1",
    );

    chmod_writable(tmp.path());
}

/// #458: a go.work that doesn't `use` the project makes every workspace
/// build ignore the project's go.mod, replace included. Run beside that
/// go.work, apply still refuses: a go.work replace would patch its member,
/// never the project.
#[test]
fn go_work_without_the_project_ignores_its_replace() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(go-work-not-member)") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy_url) = stage(tmp.path());
    let mc = modcache.to_str().unwrap();
    let mut tidy_env = go_env(mc, &proxy_url);
    tidy_env.push(("GOWORK", "off"));
    assert!(go(&consumer, &["mod", "tidy"], &tidy_env).status.success());
    let svc = consumer.join("svc");
    consumer_module(&svc, "example.com/svc", mc, &proxy_url);
    let go_work = "go 1.21\n\nuse ./svc\n";
    std::fs::write(consumer.join("go.work"), go_work).unwrap();
    let env = workspace_env(mc, &proxy_url);
    assert!(go_out(&svc, &env).contains("OUT: PRISTINE"));

    write_patch(&consumer);
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_ne!(code, 0, "apply must refuse an ignored replace:\n{so}\n{se}");
    assert!(so.contains("does not `use` this module"), "{so}");
    assert!(replace_lines(&consumer.join("go.mod")).is_empty());
    assert_eq!(
        std::fs::read_to_string(consumer.join("go.work")).unwrap(),
        go_work
    );
    assert!(go_out(&svc, &env).contains("OUT: PRISTINE"));

    // Applied before the go.work existed.
    std::fs::remove_file(consumer.join("go.work")).unwrap();
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_eq!(code, 0, "apply without go.work:\n{so}\n{se}");
    std::fs::write(consumer.join("go.work"), go_work).unwrap();
    assert!(go_out(&svc, &env).contains("OUT: PRISTINE"));
    let (code, so, se) = check(&consumer, &modcache);
    assert_eq!(
        code, 1,
        "apply --check must flag the ignored replace:\n{so}\n{se}"
    );
    assert_vex_omits(
        &consumer,
        &modcache,
        "pkg:golang/example.com/consumer@v0.0.1",
    );

    // Positive control: once go.work uses the project, the same replace
    // works and nothing is flagged.
    std::fs::write(
        consumer.join("go.work"),
        "go 1.21\n\nuse (\n\t.\n\t./svc\n)\n",
    )
    .unwrap();
    assert!(go_out(&svc, &env).contains("OUT: PATCHED"));
    let (code, so, se) = check(&consumer, &modcache);
    assert_eq!(code, 0, "{so}\n{se}");

    chmod_writable(tmp.path());
}

/// #531: two members replacing the same module@version with different
/// directories break the whole workspace build ("conflicting
/// replacements"). The second apply must refuse (the first member's
/// replace already patches the whole workspace); two replaces written
/// before the go.work appeared fail `apply --check` and VEX.
#[test]
fn go_work_member_replaces_must_not_conflict() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(go-work-conflict)") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (_consumer, modcache, proxy_url) = stage(tmp.path());
    let mc = modcache.to_str().unwrap();
    let ws = tmp.path().join("ws");
    let (a, b) = (ws.join("a"), ws.join("b"));
    consumer_module(&a, "example.com/a", mc, &proxy_url);
    consumer_module(&b, "example.com/b", mc, &proxy_url);
    write_patch(&a);
    write_patch(&b);
    let go_work = "go 1.21\n\nuse (\n\t./a\n\t./b\n)\n";
    std::fs::write(ws.join("go.work"), go_work).unwrap();
    let env = workspace_env(mc, &proxy_url);

    let (code, so, se) = apply_json(&a, &modcache);
    assert_eq!(code, 0, "first member apply:\n{so}\n{se}");
    assert!(go_out(&b, &env).contains("OUT: PATCHED"));
    let (code, so, se) = apply_json(&b, &modcache);
    assert_ne!(code, 0, "second member apply must refuse:\n{so}\n{se}");
    assert!(so.contains("conflicting"), "{so}");
    assert!(replace_lines(&b.join("go.mod")).is_empty());
    let out = go_out(&b, &env);
    assert!(
        out.contains("OUT: PATCHED"),
        "the workspace still builds: {out}"
    );
    let (code, so, se) = check(&a, &modcache);
    assert_eq!(code, 0, "{so}\n{se}");

    // Both applied before the go.work existed: the workspace can't build.
    std::fs::remove_file(ws.join("go.work")).unwrap();
    let (code, so, se) = apply_json(&b, &modcache);
    assert_eq!(code, 0, "apply without go.work:\n{so}\n{se}");
    std::fs::write(ws.join("go.work"), go_work).unwrap();
    assert!(go_out(&b, &env).contains("conflicting replacements"));
    for member in [&a, &b] {
        let (code, so, se) = check(member, &modcache);
        assert_eq!(code, 1, "apply --check must flag the conflict:\n{so}\n{se}");
    }
    assert_vex_omits(&b, &modcache, "pkg:golang/example.com/b@v0.0.1");

    chmod_writable(tmp.path());
}

#[test]
fn go_rollback_after_tidy_restores_upstream_sums_offline() {
    if !golang_e2e_matrix::toolchain_ready("rollback after tidy") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy) = stage(tmp.path());
    let original_sums = std::fs::read_to_string(consumer.join("go.sum")).unwrap();
    write_patch(&consumer);
    let (code, so, se) = run_socket(
        &consumer,
        &["apply", "--offline", "--ecosystems", "golang"],
        &modcache,
    );
    assert_eq!(code, 0, "{so} {se}");
    let mut env = go_env(modcache.to_str().unwrap(), &proxy);
    assert!(go(&consumer, &["mod", "tidy"], &env).status.success());
    assert!(!std::fs::read_to_string(consumer.join("go.sum"))
        .unwrap()
        .contains(UMOD));
    let (code, so, se) = run_socket(
        &consumer,
        &["rollback", "--offline", "--ecosystems", "golang"],
        &modcache,
    );
    assert_eq!(code, 0, "{so} {se}");
    assert_eq!(
        std::fs::read_to_string(consumer.join("go.sum")).unwrap(),
        original_sums
    );
    env.push(("GOFLAGS", "-mod=readonly"));
    let built = go(&consumer, &["run", "."], &env);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    assert!(String::from_utf8_lossy(&built.stdout).contains("OUT: PRISTINE"));
    chmod_writable(tmp.path());
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_get_preserves_native_vendor_warning() {
    use base64::Engine as _;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    if !golang_e2e_matrix::toolchain_ready("agent get warning") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, cache, proxy) = stage(tmp.path());
    let env = go_env(cache.to_str().unwrap(), &proxy);
    assert!(go(&consumer, &["mod", "vendor"], &env).status.success());
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/test/patches/view/{UUID}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "uuid": UUID, "purl": UPURL, "publishedAt": "2026-10-23T00:00:00Z",
            "files": {"lib.go": {"beforeHash": git_sha256(PRISTINE_LIB.as_bytes()),
                "afterHash": git_sha256(PATCHED_LIB.as_bytes()),
                "blobContent": base64::engine::general_purpose::STANDARD.encode(PATCHED_LIB)}},
            "vulnerabilities": {}, "description": "fixture", "license": "MIT", "tier": "free"
        })))
        .mount(&server)
        .await;
    let (code, so, se) = common::run_with_env(
        &consumer,
        &[
            "get",
            UUID,
            "--mode",
            "agent",
            "--json",
            "--yes",
            "--ecosystems",
            "golang",
            "--api-url",
            &server.uri(),
            "--org",
            "test",
            "--api-token",
            "fake",
        ],
        &[("GOMODCACHE", cache.to_str().unwrap())],
    );
    assert_eq!(code, 0, "{so} {se}");
    assert!(
        warnings_of(&so).contains(&"go_vendor_modules_txt_out_of_sync".into()),
        "{so}"
    );
    chmod_writable(tmp.path());
}

/// #2413: with a go.work in effect a scan asks the patch API about the
/// modules the workspace builds, as a plain module's scan does. A module
/// another project left in the machine's module cache is the machine's,
/// not the project's: it is not named to the API, and it is not offered a
/// patch whose `replace` the build would ignore.
#[tokio::test(flavor = "multi_thread")]
async fn agent_scan_in_a_workspace_asks_only_about_the_modules_it_builds() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    if !golang_e2e_matrix::toolchain_ready("agent workspace scan") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, cache, _proxy) = stage(tmp.path());
    // What another project's build extracted into the same cache.
    let stranger = cache.join("example.com/stranger@v1.0.0");
    std::fs::create_dir_all(&stranger).unwrap();
    std::fs::write(stranger.join("go.mod"), "module example.com/stranger\n").unwrap();

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v0/orgs/test/patches/batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [], "canAccessPaidPatches": true
        })))
        .mount(&server)
        .await;
    let uri = server.uri();
    let asked = |label: &str| {
        let (code, so, se) = common::run_with_env(
            &consumer,
            &[
                "scan",
                "--mode",
                "agent",
                "--json",
                "--yes",
                "--ecosystems",
                "golang",
                "--api-url",
                &uri,
                "--org",
                "test",
                "--api-token",
                "fake",
            ],
            &[("GOMODCACHE", cache.to_str().unwrap())],
        );
        assert_eq!(code, 0, "{label}: {so} {se}");
        so
    };
    // The control: the module on its own.
    asked("module mode");
    // The same module as the one member of a workspace, then as a member
    // of a workspace rooted above it.
    std::fs::write(consumer.join("go.work"), "go 1.21\nuse .\n").unwrap();
    asked("go.work beside go.mod");
    std::fs::remove_file(consumer.join("go.work")).unwrap();
    let above = consumer.parent().unwrap().join("go.work");
    let member = consumer.file_name().unwrap().to_str().unwrap();
    std::fs::write(&above, format!("go 1.21\nuse ./{member}\n")).unwrap();
    asked("go.work above the member");
    std::fs::remove_file(&above).unwrap();

    let batches: Vec<Vec<String>> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| {
            let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            let mut purls: Vec<String> = body["components"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["purl"].as_str().unwrap().to_string())
                .collect();
            purls.sort();
            purls
        })
        .collect();
    assert_eq!(
        batches,
        vec![vec![UPURL.to_string()]; 3],
        "each scan names the one module the build links"
    );
    chmod_writable(tmp.path());
}

#[test]
fn native_vendor_projection_and_workspace_selection() {
    if !golang_e2e_matrix::toolchain_ready("native vendor projection") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy) = stage(tmp.path());
    write_patch(&consumer);
    let mut go_mod = std::fs::read_to_string(consumer.join("go.mod")).unwrap();
    go_mod.push_str(&format!("\nreplace {UMOD} v0.9.0 => ./unused\n"));
    std::fs::write(consumer.join("go.mod"), go_mod).unwrap();
    let manifest_path = consumer.join(".socket/manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    for (name, body) in [
        ("data/fix.txt", "fixed asset\n"),
        ("data/other.txt", "other asset\n"),
        ("embeds.go", "package upstream\nimport \"embed\"\n//go:embed \"data/*.txt\"\nvar assets embed.FS\nfunc AssetCount() int { entries, _ := assets.ReadDir(\"data\"); return len(entries) }\n"),
        ("unused/unused.go", "package unused\nconst Fixed = true\n"),
        ("testdata/case.txt", "patched test data\n"),
        (
            "generate.go",
            "//go:build ignore && (linux || windows)\n\npackage main\nfunc main() {}\n",
        ),
        ("extra.go", "package upstream\nconst Fixed = true\n"),
    ] {
        let hash = git_sha256(body.as_bytes());
        std::fs::write(consumer.join(".socket/blobs").join(&hash), body).unwrap();
        manifest["patches"][UPURL]["files"][name] =
            serde_json::json!({"beforeHash": "", "afterHash": hash});
    }
    std::fs::write(&manifest_path, manifest.to_string()).unwrap();
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_eq!(code, 0, "{so} {se}");
    std::fs::create_dir_all(consumer.join("embed-probe")).unwrap();
    std::fs::write(consumer.join("embed-probe/main.go"), format!("package main\nimport (\"fmt\"; \"{UMOD}\")\nfunc main() {{ fmt.Println(upstream.AssetCount()) }}\n")).unwrap();
    let env = workspace_env(modcache.to_str().unwrap(), &proxy);
    assert!(go(&consumer, &["mod", "vendor"], &env).status.success());
    let native = consumer.join("vendor").join(UMOD);
    for missing in ["unused/unused.go", "testdata/case.txt", "generate.go"] {
        assert!(!native.join(missing).exists(), "Go should omit {missing}");
    }
    let audit = |wanted| {
        let (code, so, se) = check(&consumer, &modcache);
        assert_eq!(code, wanted, "audit: {so} {se}");
        let (code, so, se) = run_socket(
            &consumer,
            &[
                "vex",
                "--offline",
                "--json",
                "--product",
                "pkg:golang/example.com/consumer@v1.0.0",
                "--output",
                "vex.json",
            ],
            &modcache,
        );
        assert_eq!(code, wanted, "vex: {so} {se}");
        if wanted == 0 {
            assert!(std::fs::read_to_string(consumer.join("vex.json"))
                .unwrap()
                .contains(GHSA));
        } else {
            assert!(so.contains("go_vendor_content_mismatch"), "{so}");
        }
    };
    assert!(go_out(&consumer, &env).contains("OUT: PATCHED"));
    audit(0);
    let count = go(&consumer, &["run", "./embed-probe"], &env);
    assert!(count.status.success());
    assert_eq!(String::from_utf8_lossy(&count.stdout).trim(), "2");
    std::fs::remove_file(native.join("data/fix.txt")).unwrap();
    let count = go(&consumer, &["run", "./embed-probe"], &env);
    assert!(count.status.success());
    assert_eq!(String::from_utf8_lossy(&count.stdout).trim(), "1");
    audit(1);
    assert!(go(&consumer, &["mod", "vendor"], &env).status.success());
    // A missing source in a selected package is drift, not an omitted package.
    std::fs::remove_file(native.join("extra.go")).unwrap();
    audit(1);
    assert!(go(&consumer, &["mod", "vendor"], &env).status.success());
    std::fs::write(native.join("lib.go"), PRISTINE_LIB).unwrap();
    for flags in [
        "--mod=mod",
        "--mod=readonly",
        "'--mod=readonly'",
        "\"-mod=mod\"",
    ] {
        // Go 1.18 splits GOFLAGS on whitespace; quoted arguments were added
        // later. The unquoted double-hyphen forms work throughout the matrix.
        if golang_e2e_matrix::go_minor() < 21 && flags.starts_with(['\"', '\'']) {
            continue;
        }
        let mut bypass = env.clone();
        bypass.push(("GOFLAGS", flags));
        assert!(
            go_out(&consumer, &bypass).contains("OUT: PATCHED"),
            "{flags}"
        );
        let (code, so, se) = common::run_with_env(
            &consumer,
            &["apply", "--check", "--offline", "--json"],
            &[
                ("GOMODCACHE", modcache.to_str().unwrap()),
                ("GOFLAGS", flags),
            ],
        );
        assert_eq!(code, 0, "{flags}: {so} {se}");
    }
    assert!(go(&consumer, &["mod", "vendor"], &env).status.success());
    if golang_e2e_matrix::go_minor() >= 22 {
        // Go 1.22+ selects workspace vendoring even with a go 1.21 directive.
        // It first ignores the pre-existing module-mode vendor tree.
        std::fs::write(native.join("lib.go"), PRISTINE_LIB).unwrap();
        std::fs::write(consumer.join("go.work"), "go 1.21\nuse .\n").unwrap();
        assert!(go_out(&consumer, &env).contains("OUT: PATCHED"));
        audit(0);
        let out = go(&consumer, &["work", "vendor"], &env);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(std::fs::read_to_string(consumer.join("go.work"))
            .unwrap()
            .starts_with("go 1.21\n"));
        audit(0);
        std::fs::write(native.join("lib.go"), PRISTINE_LIB).unwrap();
        assert!(go_out(&consumer, &env).contains("OUT: PRISTINE"));
        audit(1);
        // Conversely module mode ignores a workspace vendor tree.
        std::fs::remove_file(consumer.join("go.work")).unwrap();
        assert!(go_out(&consumer, &env).contains("OUT: PATCHED"));
        audit(0);
    }
    chmod_writable(tmp.path());
}

#[test]
fn checksum_conflict_preserves_orphan_redirect_and_reports_failure() {
    if !golang_e2e_matrix::toolchain_ready("checksum-conflict reconciliation") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy) = stage(tmp.path());
    write_patch(&consumer);
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_eq!(code, 0, "{so} {se}");
    let saved = std::fs::read_to_string(consumer.join("go.sum")).unwrap();
    let conflict = saved
        .lines()
        .map(|line| {
            let mut words: Vec<_> = line.split_whitespace().collect();
            words[2] = "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
            words.join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(consumer.join("go.sum"), &conflict).unwrap();
    std::fs::write(consumer.join(".socket/manifest.json"), "{\"patches\":{}}").unwrap();
    let go_mod = std::fs::read(consumer.join("go.mod")).unwrap();
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_eq!(code, 1, "{so} {se}");
    assert!(so.contains("conflicts"), "{so}");
    assert_eq!(std::fs::read(consumer.join("go.mod")).unwrap(), go_mod);
    assert_eq!(
        std::fs::read_to_string(consumer.join("go.sum")).unwrap(),
        conflict
    );
    let copy = consumer
        .join(".socket/go-patches")
        .join(format!("{UMOD}@{UVER}"));
    assert!(copy.join("lib.go").is_file());
    let env = workspace_env(modcache.to_str().unwrap(), &proxy);
    assert!(go_out(&consumer, &env).contains("OUT: PATCHED"));
    // Resolving the conflict permits reconciliation and removes the backup.
    std::fs::write(consumer.join("go.sum"), saved).unwrap();
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_eq!(code, 0, "{so} {se}");
    assert!(!consumer.join(".socket/go-patches").exists());
    assert!(go_out(&consumer, &env).contains("OUT: PRISTINE"));
    chmod_writable(tmp.path());
}

#[test]
fn agent_reapply_after_cache_clear_validates_the_saved_copy() {
    if !golang_e2e_matrix::toolchain_ready("agent reuse after reinstall") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy) = stage(tmp.path());
    write_patch(&consumer);
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_eq!(code, 0, "{so} {se}");
    let env = workspace_env(modcache.to_str().unwrap(), &proxy);
    assert!(go(&consumer, &["clean", "-modcache"], &env)
        .status
        .success());
    assert!(go_out(&consumer, &env).contains("OUT: PATCHED"));
    let go_mod = std::fs::read(consumer.join("go.mod")).unwrap();
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_eq!(
        code, 0,
        "valid committed redirect needs no module cache: {so} {se}"
    );
    let (code, so, se) = run_socket(
        &consumer,
        &["apply", "--offline", "--dry-run", "--json"],
        &modcache,
    );
    assert_eq!(
        code, 0,
        "preview must also recognize the installed patch: {so} {se}"
    );
    assert_eq!(std::fs::read(consumer.join("go.mod")).unwrap(), go_mod);
    let lib = consumer
        .join(".socket/go-patches")
        .join(format!("{UMOD}@{UVER}/lib.go"));
    assert_eq!(std::fs::read_to_string(&lib).unwrap(), PATCHED_LIB);
    std::fs::write(&lib, PRISTINE_LIB).unwrap();
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_eq!(
        code, 1,
        "a corrupt saved copy must fail without an upstream source: {so} {se}"
    );
    assert!(so.contains("out of sync"), "{so}");
    assert_eq!(std::fs::read_to_string(&lib).unwrap(), PRISTINE_LIB);
    assert_eq!(std::fs::read(consumer.join("go.mod")).unwrap(), go_mod);
    chmod_writable(tmp.path());
}

/// #1751: a go.work build list spans every `use` member's requirements, so
/// when member b requires a newer upstream than a, the workspace builds a
/// with b's version and a replace pinned to a's is inert. apply in a must
/// refuse, and a replace written before the go.work appeared fails
/// `apply --check` and is left out of VEX (`go_version_not_selected`).
#[test]
fn go_work_member_requiring_a_newer_version_makes_the_replace_inert() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(go-work-newer-member)") {
        return;
    }
    const NEWER: &str = "v1.1.0";
    let tmp = tempfile::tempdir().unwrap();
    let (_consumer, modcache, proxy_url) = stage(tmp.path());
    let mc = modcache.to_str().unwrap();
    publish(
        tmp.path(),
        UMOD,
        NEWER,
        &[
            ("go.mod", &format!("module {UMOD}\n\ngo 1.21\n")),
            (
                "lib.go",
                "package upstream\n\nfunc Greeting() string { return \"PRISTINE-v1.1.0\" }\n",
            ),
        ],
    );
    let ws = tmp.path().join("ws");
    let (a, b) = (ws.join("a"), ws.join("b"));
    consumer_module(&a, "example.com/a", mc, &proxy_url);
    consumer_module(&b, "example.com/b", mc, &proxy_url);
    let go_mod = std::fs::read_to_string(b.join("go.mod")).unwrap();
    std::fs::write(
        b.join("go.mod"),
        go_mod.replace(&format!("{UMOD} {UVER}"), &format!("{UMOD} {NEWER}")),
    )
    .unwrap();
    let mut tidy_env = go_env(mc, &proxy_url);
    tidy_env.push(("GOWORK", "off"));
    let tidy = go(&b, &["mod", "tidy"], &tidy_env);
    assert!(
        tidy.status.success(),
        "go mod tidy: {}",
        String::from_utf8_lossy(&tidy.stderr)
    );
    write_patch(&a);
    let go_work = "go 1.21\n\nuse (\n\t./a\n\t./b\n)\n";
    std::fs::write(ws.join("go.work"), go_work).unwrap();
    let env = workspace_env(mc, &proxy_url);
    assert!(go_out(&a, &env).contains("OUT: PRISTINE-v1.1.0"));

    let (code, so, se) = apply_json(&a, &modcache);
    assert_ne!(code, 0, "apply must refuse an inert replace:\n{so}\n{se}");
    assert!(
        so.contains(&format!("the build selects {UMOD} {NEWER}")),
        "{so}"
    );
    assert!(replace_lines(&a.join("go.mod")).is_empty());
    assert!(go_out(&a, &env).contains("OUT: PRISTINE-v1.1.0"));

    // Applied before the go.work existed: the replace is inert.
    std::fs::remove_file(ws.join("go.work")).unwrap();
    let (code, so, se) = apply_json(&a, &modcache);
    assert_eq!(code, 0, "apply without go.work:\n{so}\n{se}");
    assert!(go_out(&a, &tidy_env).contains("OUT: PATCHED"));
    std::fs::write(ws.join("go.work"), go_work).unwrap();
    assert!(go_out(&a, &env).contains("OUT: PRISTINE-v1.1.0"));
    let (code, so, se) = check(&a, &modcache);
    assert_eq!(
        code, 1,
        "apply --check must flag the inert replace:\n{so}\n{se}"
    );
    let r = VexRun {
        offline: true,
        product: Some("pkg:golang/example.com/a@v0.0.1".into()),
        ..VexRun::default()
    }
    .env("GOMODCACHE", &modcache)
    .env("GOFLAGS", "");
    let out = run_vex(&vex_e2e_common::binary(), &a, &r);
    assert_absent(out.doc.as_ref(), UPURL);
    vex_e2e_common::assert_not_attested(&out.envelope, UPURL, "go_version_not_selected");

    // Positive control: once b is back on a's version, the replace patches
    // the whole workspace and nothing is flagged.
    std::fs::write(b.join("go.mod"), &go_mod).unwrap();
    let tidy = go(&b, &["mod", "tidy"], &tidy_env);
    assert!(tidy.status.success());
    assert!(go_out(&b, &env).contains("OUT: PATCHED"));
    let (code, so, se) = check(&a, &modcache);
    assert_eq!(code, 0, "{so}\n{se}");
    chmod_writable(tmp.path());
}

// ── a module built only as another module's replacement (#1823) ──

const FORK: &str = "other.com/fork";

/// Point the consumer at `FORK`, replaced by the upstream module
/// (`replace_line`), and tidy it: go.sum then holds the upstream's lines
/// under the upstream's own path, but the build list holds only `FORK`.
fn fork_consumer(consumer: &Path, go_directive: &str, replace_line: &str, env: &[(&str, &str)]) {
    std::fs::write(
        consumer.join("go.mod"),
        format!(
            "module example.com/consumer\n\n{go_directive}\n\nrequire {FORK} {UVER}\n\n{replace_line}\n"
        ),
    )
    .unwrap();
    std::fs::write(
        consumer.join("main.go"),
        format!(
            "package main\n\nimport (\n\t\"fmt\"\n\tu \"{FORK}\"\n)\n\nfunc main() {{ fmt.Println(\"OUT:\", u.Greeting()) }}\n"
        ),
    )
    .unwrap();
    let tidy = go(consumer, &["mod", "tidy"], env);
    assert!(
        tidy.status.success(),
        "go mod tidy: {}",
        String::from_utf8_lossy(&tidy.stderr)
    );
}

/// #1823: `replace other.com/fork => example.com/upstream v1.0.0` makes go
/// download the upstream and record its go.sum lines under its own path,
/// but go doesn't chain replaces, so a replace of the upstream is inert.
/// apply must refuse instead of reporting the patch applied, and a replace
/// written before the fork replace appeared must fail `apply --check` and
/// be left out of VEX. Covers the versioned and versionless fork replace in
/// a pruned (go 1.21) and an unpruned (go 1.16) graph.
#[test]
fn module_built_only_as_a_replace_target_is_not_patched() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(replace-target)") {
        return;
    }
    for (go_directive, replace_line) in [
        ("go 1.21", format!("replace {FORK} {UVER} => {UMOD} {UVER}")),
        ("go 1.16", format!("replace {FORK} => {UMOD} {UVER}")),
    ] {
        let case = format!("{go_directive} / {replace_line}");
        let tmp = tempfile::tempdir().unwrap();
        let (consumer, modcache, proxy_url) = stage(tmp.path());
        let env = go_env(modcache.to_str().unwrap(), &proxy_url);
        let readonly = readonly_env(&env);

        // Applied while the consumer still required the upstream directly.
        write_patch(&consumer);
        let (code, so, se) = apply_json(&consumer, &modcache);
        assert_eq!(code, 0, "{case}: direct apply:\n{so}\n{se}");
        assert!(
            go_out(&consumer, &readonly).contains("OUT: PATCHED"),
            "{case}"
        );

        // Now the upstream is only the fork's replacement: the Socket
        // replace (kept from the earlier apply) is inert.
        let socket_replace = replace_lines(&consumer.join("go.mod"));
        assert_eq!(socket_replace.len(), 1, "{case}: {socket_replace:?}");
        fork_consumer(
            &consumer,
            go_directive,
            &format!("{replace_line}\n\n{}", socket_replace[0]),
            &env,
        );
        let sum = std::fs::read_to_string(consumer.join("go.sum")).unwrap();
        assert!(sum.contains(&format!("{UMOD} {UVER} h1:")), "{case}: {sum}");
        assert!(
            go_out(&consumer, &readonly).contains("OUT: PRISTINE"),
            "{case}"
        );
        let (code, so, se) = check(&consumer, &modcache);
        assert_eq!(
            code, 1,
            "{case}: apply --check must flag the inert replace:\n{so}\n{se}"
        );
        assert!(
            so.contains(&format!("only as the replacement of {FORK}"))
                || se.contains(&format!("only as the replacement of {FORK}")),
            "{case}:\n{so}\n{se}"
        );
        let r = VexRun {
            offline: true,
            product: Some("pkg:golang/example.com/consumer".into()),
            ..VexRun::default()
        }
        .env("GOMODCACHE", &modcache)
        .env("GOFLAGS", "");
        let out = run_vex(&vex_e2e_common::binary(), &consumer, &r);
        assert_absent(out.doc.as_ref(), UPURL);
        vex_e2e_common::assert_not_attested(&out.envelope, UPURL, "go_version_not_selected");

        // A fresh apply over the fork shape refuses and writes nothing.
        fork_consumer(&consumer, go_directive, &replace_line, &env);
        let (code, so, se) = apply_json(&consumer, &modcache);
        assert_ne!(
            code, 0,
            "{case}: apply must refuse an inert replace:\n{so}\n{se}"
        );
        assert!(
            so.contains(&format!("only as the replacement of {FORK}")),
            "{case}:\n{so}\n{se}"
        );
        assert_eq!(
            replace_lines(&consumer.join("go.mod")),
            vec![replace_line.clone()],
            "{case}"
        );
        assert!(
            go_out(&consumer, &readonly).contains("OUT: PRISTINE"),
            "{case}"
        );

        chmod_writable(tmp.path());
    }
}

/// Point the consumer at `example.com/mid`, which requires `FORK`, with the
/// root go.mod replacing `FORK` by the upstream (`replace_line`). In an
/// unpruned (go 1.16) graph tidy doesn't list `FORK` in the root go.mod,
/// but the root's replace still applies to it.
fn mid_fork_consumer(consumer: &Path, extra: &str, env: &[(&str, &str)]) {
    std::fs::write(
        consumer.join("go.mod"),
        format!("module example.com/consumer\n\ngo 1.16\n\nrequire {MID} {UVER}\n\n{extra}\n"),
    )
    .unwrap();
    std::fs::write(
        consumer.join("main.go"),
        format!(
            "package main\n\nimport (\n\t\"fmt\"\n\t\"{MID}\"\n)\n\nfunc main() {{ fmt.Println(\"OUT:\", mid.Hello()) }}\n"
        ),
    )
    .unwrap();
    let tidy = go(consumer, &["mod", "tidy"], env);
    assert!(
        tidy.status.success(),
        "go mod tidy: {}",
        String::from_utf8_lossy(&tidy.stderr)
    );
}

const MID: &str = "example.com/mid";

/// #1840: the #1823 shape where only a dependency requires the fork. In a
/// go 1.16 graph the root go.mod never lists the fork, yet its `replace`
/// still sends the build to the upstream under the fork's path, so a
/// replace of the upstream itself is inert. apply must refuse, and a
/// Socket replace left from before must fail `apply --check` and be left
/// out of VEX. Covers the versioned and versionless fork replace.
#[test]
fn fork_required_only_by_a_dependency_is_a_replace_target() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(transitive-replace-target)") {
        return;
    }
    for replace_line in [
        format!("replace {FORK} => {UMOD} {UVER}"),
        format!("replace {FORK} {UVER} => {UMOD} {UVER}"),
    ] {
        let case = replace_line.clone();
        let tmp = tempfile::tempdir().unwrap();
        let (consumer, modcache, proxy_url) = stage_with(tmp.path(), "1.16");
        publish(
            tmp.path(),
            MID,
            UVER,
            &[
                (
                    "go.mod",
                    &format!("module {MID}\n\ngo 1.16\n\nrequire {FORK} {UVER}\n"),
                ),
                (
                    "mid.go",
                    &format!(
                        "package mid\n\nimport u \"{FORK}\"\n\nfunc Hello() string {{ return u.Greeting() }}\n"
                    ),
                ),
            ],
        );
        let env = go_env(modcache.to_str().unwrap(), &proxy_url);
        let readonly = readonly_env(&env);

        // Applied while the consumer still required the upstream directly.
        write_patch(&consumer);
        let (code, so, se) = apply_json(&consumer, &modcache);
        assert_eq!(code, 0, "{case}: direct apply:\n{so}\n{se}");
        assert!(
            go_out(&consumer, &readonly).contains("OUT: PATCHED"),
            "{case}"
        );
        let socket_replace = replace_lines(&consumer.join("go.mod"));
        assert_eq!(socket_replace.len(), 1, "{case}: {socket_replace:?}");

        // Now the upstream is only the fork's replacement, and the fork is
        // only the dependency's requirement: the Socket replace is inert.
        mid_fork_consumer(
            &consumer,
            &format!("{replace_line}\n\n{}", socket_replace[0]),
            &env,
        );
        let go_mod = std::fs::read_to_string(consumer.join("go.mod")).unwrap();
        assert!(
            !go_mod.contains(&format!("require {FORK}")) && !go_mod.contains(&format!("\t{FORK} ")),
            "{case}: the root go.mod must not require the fork:\n{go_mod}"
        );
        let sum = std::fs::read_to_string(consumer.join("go.sum")).unwrap();
        assert!(sum.contains(&format!("{UMOD} {UVER} h1:")), "{case}: {sum}");
        assert!(
            go_out(&consumer, &readonly).contains("OUT: PRISTINE"),
            "{case}"
        );
        let (code, so, se) = check(&consumer, &modcache);
        assert_eq!(
            code, 1,
            "{case}: apply --check must flag the inert replace:\n{so}\n{se}"
        );
        assert!(
            so.contains(&format!("only as the replacement of {FORK}"))
                || se.contains(&format!("only as the replacement of {FORK}")),
            "{case}:\n{so}\n{se}"
        );
        let r = VexRun {
            offline: true,
            product: Some("pkg:golang/example.com/consumer".into()),
            ..VexRun::default()
        }
        .env("GOMODCACHE", &modcache)
        .env("GOFLAGS", "");
        let out = run_vex(&vex_e2e_common::binary(), &consumer, &r);
        assert_absent(out.doc.as_ref(), UPURL);
        vex_e2e_common::assert_not_attested(&out.envelope, UPURL, "go_version_not_selected");

        // A fresh apply over the transitive fork shape refuses and writes
        // nothing.
        mid_fork_consumer(&consumer, &replace_line, &env);
        let (code, so, se) = apply_json(&consumer, &modcache);
        assert_ne!(
            code, 0,
            "{case}: apply must refuse an inert replace:\n{so}\n{se}"
        );
        assert!(
            so.contains(&format!("only as the replacement of {FORK}")),
            "{case}:\n{so}\n{se}"
        );
        assert_eq!(
            replace_lines(&consumer.join("go.mod")),
            vec![replace_line.clone()],
            "{case}"
        );
        assert!(
            go_out(&consumer, &readonly).contains("OUT: PRISTINE"),
            "{case}"
        );

        chmod_writable(tmp.path());
    }
}

/// #1840 positive control: `go mod tidy` keeps a fork replace nothing
/// requires. With the dependency requiring the upstream itself, the build
/// links it under its own path, so the patch applies, builds and checks
/// in sync: the module graph read from the module cache shows the fork is
/// not in the build.
#[test]
fn stale_fork_replace_keeps_a_transitive_patch() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(stale-fork-replace)") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy_url) = stage_with(tmp.path(), "1.16");
    publish(
        tmp.path(),
        MID,
        UVER,
        &[
            (
                "go.mod",
                &format!("module {MID}\n\ngo 1.16\n\nrequire {UMOD} {UVER}\n"),
            ),
            (
                "mid.go",
                &format!(
                    "package mid\n\nimport u \"{UMOD}\"\n\nfunc Hello() string {{ return u.Greeting() }}\n"
                ),
            ),
        ],
    );
    let env = go_env(modcache.to_str().unwrap(), &proxy_url);
    let readonly = readonly_env(&env);
    mid_fork_consumer(&consumer, &format!("replace {FORK} => {UMOD} {UVER}"), &env);
    assert!(go_out(&consumer, &readonly).contains("OUT: PRISTINE"));
    write_patch(&consumer);
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_eq!(code, 0, "apply:\n{so}\n{se}");
    assert!(go_out(&consumer, &readonly).contains("OUT: PATCHED"));
    let (code, so, se) = check(&consumer, &modcache);
    assert_eq!(code, 0, "apply --check:\n{so}\n{se}");

    chmod_writable(tmp.path());
}

// ── global mode: tools already built with `go install` (#422) ──

const TOOL: &str = "example.com/tool";
const TOOL_PURL: &str = "pkg:golang/example.com/tool@v1.0.0";

/// Run the `go install`ed tool and return its trimmed output.
fn run_tool(gobin: &Path) -> String {
    let out = Command::new(gobin.join("tool")).output().expect("run tool");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// `go install example.com/tool@v1.0.0` into `gobin`, from the file proxy.
fn install_tool(tmp: &Path, modcache: &str, proxy_url: &str, gobin: &Path) {
    let mut env = go_env(modcache, proxy_url);
    // `go install pkg@version` refuses `-mod=mod`.
    env.retain(|(k, _)| *k != "GOFLAGS");
    env.push(("GOBIN", gobin.to_str().unwrap()));
    let out = go(tmp, &["install", &format!("{TOOL}@{UVER}")], &env);
    assert!(
        out.status.success(),
        "go install: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `vex -g --json` over `dir` for the installed tool's product.
fn global_vex(dir: &Path, modcache: &Path, gobin: &Path) -> vex_e2e_common::VexOutcome {
    let r = VexRun {
        offline: true,
        product: Some(TOOL_PURL.into()),
        extra_args: vec!["--global".into()],
        ..VexRun::default()
    }
    .env("GOMODCACHE", modcache)
    .env("GOBIN", gobin)
    .env("GOFLAGS", "");
    run_vex(&vex_e2e_common::binary(), dir, &r)
}

/// #422: a global apply patches the module cache in place, which a tool
/// already built from it with `go install` never sees. apply names the
/// tool and its `go install` remedy, and `vex -g` refuses to attest until
/// the tool is rebuilt — after which it runs the patched code and attests.
#[test]
fn global_apply_flags_tools_built_from_the_unpatched_module() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(global-go-install)") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (_consumer, modcache, proxy_url) = stage(tmp.path());
    let mc = modcache.to_str().unwrap();
    publish(
        tmp.path(),
        TOOL,
        UVER,
        &[
            (
                "go.mod",
                &format!("module {TOOL}\n\ngo 1.21\n\nrequire {UMOD} {UVER}\n"),
            ),
            (
                "main.go",
                &format!(
                    "package main\n\nimport (\n\t\"fmt\"\n\t\"{UMOD}\"\n)\n\nfunc main() {{ fmt.Println(\"TOOL:\", upstream.Greeting()) }}\n"
                ),
            ),
        ],
    );
    let gobin = tmp.path().join("gobin");
    install_tool(tmp.path(), mc, &proxy_url, &gobin);
    assert_eq!(run_tool(&gobin), "TOOL: PRISTINE");

    // Outside any Go project: the manifest is the only project state.
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    write_patch(&outside);
    let apply_with = |extra: &[&str]| {
        let mut args = vec![
            "apply",
            "--global",
            "--offline",
            "--ecosystems",
            "golang",
            "--json",
            "--cwd",
            outside.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        let (code, stdout, stderr) = common::run_with_env(
            &outside,
            &args,
            &[("GOMODCACHE", mc), ("GOBIN", gobin.to_str().unwrap())],
        );
        assert_eq!(code, 0, "apply -g: {stdout}\n{stderr}");
        let env = common::envelope::parse_json_envelope(&stdout);
        let stale: Vec<String> = env["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|w| w["code"] == "go_installed_tool_stale")
            .map(|w| w["detail"].as_str().unwrap().to_string())
            .collect();
        stale
    };
    let apply = || apply_with(&[]);
    // The preview names the tool the real run will leave stale.
    let preview = apply_with(&["--dry-run"]);
    let lib = modcache.join(format!("{UMOD}@{UVER}")).join("lib.go");
    assert_eq!(std::fs::read_to_string(&lib).unwrap(), PRISTINE_LIB);
    let stale = apply();
    assert_eq!(preview, stale);
    assert_eq!(std::fs::read_to_string(&lib).unwrap(), PATCHED_LIB);
    // The cache is patched; the installed binary is not.
    assert_eq!(run_tool(&gobin), "TOOL: PRISTINE");
    assert_eq!(stale.len(), 1, "{stale:?}");
    assert!(
        stale[0].contains(&format!("go install {TOOL}@{UVER}"))
            && stale[0].contains(&format!("{UMOD}@{UVER}")),
        "{stale:?}"
    );
    // A re-run over the already-patched cache still names the tool, a
    // dry run included (the check is read-only).
    assert_eq!(apply(), stale);
    assert_eq!(apply_with(&["--dry-run"]), stale);

    let out = global_vex(&outside, &modcache, &gobin);
    assert_absent(out.doc.as_ref(), UPURL);
    vex_e2e_common::assert_not_attested(&out.envelope, UPURL, "go_installed_tool_stale");
    assert!(
        warnings_of(&out.stdout).contains(&"go_installed_tool_stale".to_string()),
        "{out}"
    );

    // The remedy the warning names rebuilds the tool from the patched cache.
    install_tool(tmp.path(), mc, &proxy_url, &gobin);
    assert_eq!(run_tool(&gobin), "TOOL: PATCHED");
    let out = global_vex(&outside, &modcache, &gobin);
    assert!(
        !warnings_of(&out.stdout).contains(&"go_installed_tool_stale".to_string()),
        "{out}"
    );
    assert_eq!(out.code, Some(0), "{out}");
    assert_attested(out.doc(), UPURL, UUID, Marker::Applied, &[(GHSA, &[CVE])]);

    chmod_writable(&modcache);
}

// ── GOFLAGS=-modfile (#1799) ─────────────────────────────────────────

/// `socket-patch <args>` in `dir` with `GOFLAGS` (and `GOENV`) set.
fn run_goflags(
    dir: &Path,
    args: &[&str],
    modcache: &Path,
    goflags: &str,
    goenv: &str,
) -> (i32, String, String) {
    let mut full = args.to_vec();
    full.extend(["--cwd", dir.to_str().unwrap()]);
    common::run_with_env(
        dir,
        &full,
        &[
            ("GOMODCACHE", modcache.to_str().unwrap()),
            ("GOFLAGS", goflags),
            ("GOENV", goenv),
        ],
    )
}

/// #1799: with `-modfile` in `GOFLAGS` go builds from another go.mod, so a
/// replace in go.mod never reaches the build. apply must refuse instead of
/// reporting the patch applied; one written before `-modfile` was set fails
/// `apply --check` and is left out of VEX, whether `-modfile` comes from
/// the environment or the `go env -w` file.
#[test]
fn goflags_modfile_keeps_the_go_mod_replace_from_the_build() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(goflags-modfile)") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy_url) = stage(tmp.path());
    let mc = modcache.to_str().unwrap();
    let env = go_env(mc, &proxy_url);
    assert!(go(&consumer, &["mod", "tidy"], &env).status.success());
    std::fs::copy(consumer.join("go.mod"), consumer.join("go.alt.mod")).unwrap();
    std::fs::copy(consumer.join("go.sum"), consumer.join("go.alt.sum")).unwrap();
    let alt_env: Vec<(&str, &str)> = env
        .iter()
        .map(|&(k, v)| match k {
            "GOFLAGS" => (k, "-mod=mod -modfile=go.alt.mod"),
            _ => (k, v),
        })
        .collect();
    assert!(go_out(&consumer, &alt_env).contains("OUT: PRISTINE"));
    write_patch(&consumer);
    let modfile = "-modfile=go.alt.mod";
    let no_goenv = "off";

    // The dry run predicts the refusal; the real run writes nothing.
    for dry in [true, false] {
        let mut args = vec!["apply", "--offline", "--ecosystems", "golang", "--json"];
        if dry {
            args.push("--dry-run");
        }
        let (code, so, se) = run_goflags(&consumer, &args, &modcache, modfile, no_goenv);
        assert_ne!(code, 0, "apply (dry run {dry}) must refuse:\n{so}\n{se}");
        assert!(so.contains("-modfile=go.alt.mod"), "{so}");
        assert!(replace_lines(&consumer.join("go.mod")).is_empty());
        assert!(
            !consumer.join(".socket/go-patches").exists(),
            "a refused apply leaves no copy behind"
        );
    }
    assert!(go_out(&consumer, &alt_env).contains("OUT: PRISTINE"));

    // Applied without -modfile: the replace patches the default build...
    let (code, so, se) = run_goflags(
        &consumer,
        &["apply", "--offline", "--ecosystems", "golang", "--json"],
        &modcache,
        "",
        no_goenv,
    );
    assert_eq!(code, 0, "apply without -modfile:\n{so}\n{se}");
    assert!(go_out(&consumer, &env).contains("OUT: PATCHED"));
    // ...but not the -modfile one, which neither --check nor vex may pass.
    assert!(go_out(&consumer, &alt_env).contains("OUT: PRISTINE"));
    let goenv_file = tmp.path().join("goenv");
    std::fs::write(&goenv_file, format!("GOFLAGS={modfile}\n")).unwrap();
    for (goflags, goenv) in [(modfile, no_goenv), ("", goenv_file.to_str().unwrap())] {
        let (code, so, se) = run_goflags(
            &consumer,
            &["apply", "--check", "--ecosystems", "golang"],
            &modcache,
            goflags,
            goenv,
        );
        assert_eq!(code, 1, "apply --check must flag the replace:\n{so}\n{se}");
        assert!(se.contains("-modfile=go.alt.mod"), "{se}");

        let r = VexRun {
            offline: true,
            product: Some("pkg:golang/example.com/consumer@v0.0.1".into()),
            ..VexRun::default()
        }
        .env("GOMODCACHE", &modcache)
        .env("GOFLAGS", goflags)
        .env("GOENV", goenv);
        let out = run_vex(&vex_e2e_common::binary(), &consumer, &r);
        assert_absent(out.doc.as_ref(), UPURL);
        vex_e2e_common::assert_not_attested(&out.envelope, UPURL, "go_workspace_override");
    }

    // -modfile naming the project's own go.mod is go's default.
    let (code, so, se) = run_goflags(
        &consumer,
        &["apply", "--check", "--ecosystems", "golang"],
        &modcache,
        "-modfile=go.mod",
        no_goenv,
    );
    assert_eq!(code, 0, "-modfile=go.mod is in sync:\n{so}\n{se}");

    chmod_writable(tmp.path());
}

// ── a go.sum line a downgrade left behind (#1862) ──

/// A go 1.16 consumer of the upstream at `from`, downgraded to `to` by
/// `go get`, which lowers the require but keeps `from`'s go.sum lines
/// until `go mod tidy`.
fn downgraded_consumer(consumer: &Path, from: &str, to: &str, env: &[(&str, &str)]) {
    std::fs::write(
        consumer.join("go.mod"),
        format!("module example.com/consumer\n\ngo 1.16\n\nrequire {UMOD} {from}\n"),
    )
    .unwrap();
    for args in [vec!["mod", "tidy"], vec!["get", &format!("{UMOD}@{to}")]] {
        let out = go(consumer, &args, env);
        assert!(
            out.status.success(),
            "go {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let go_mod = std::fs::read_to_string(consumer.join("go.mod")).unwrap();
    assert!(go_mod.contains(&format!("{UMOD} {to}")), "{go_mod}");
    let sum = std::fs::read_to_string(consumer.join("go.sum")).unwrap();
    assert!(
        sum.contains(&format!("{UMOD} {from} h1:")),
        "go get must keep the stale zip line:\n{sum}"
    );
}

/// Publish the upstream at `version` with a greeting of `greeting`.
fn publish_upstream(tmp: &Path, version: &str, greeting: &str) {
    publish(
        tmp,
        UMOD,
        version,
        &[
            ("go.mod", &format!("module {UMOD}\n\ngo 1.16\n")),
            (
                "lib.go",
                &format!(
                    "package upstream\n\nfunc Greeting() string {{ return \"{greeting}\" }}\n"
                ),
            ),
        ],
    );
}

/// #1862 case 1: downgraded below the patched version, the build links
/// the older module. The stale zip line at the patched version must not
/// pass for proof it is built: apply refuses, and a replace written
/// before the downgrade fails `apply --check` (with or without the module
/// cache to read the graph from) and is left out of VEX.
#[test]
fn downgrade_below_the_patch_leaves_its_replace_unattested() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(downgrade-below)") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy_url) = stage_with(tmp.path(), "1.16");
    publish_upstream(tmp.path(), "v0.9.0", "OLDER");
    let env = go_env(modcache.to_str().unwrap(), &proxy_url);
    let readonly = readonly_env(&env);
    let empty_cache = tmp.path().join("empty-modcache");
    std::fs::create_dir_all(&empty_cache).unwrap();

    // A fresh apply after the downgrade refuses and writes nothing.
    downgraded_consumer(&consumer, UVER, "v0.9.0", &env);
    write_patch(&consumer);
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_ne!(code, 0, "apply must refuse the inert replace:\n{so}\n{se}");
    assert!(
        so.contains(&format!("the build selects {UMOD} v0.9.0")),
        "{so}\n{se}"
    );
    assert!(replace_lines(&consumer.join("go.mod")).is_empty());
    // Applied before the downgrade: the replace is inert afterwards.
    std::fs::write(
        consumer.join("go.mod"),
        format!("module example.com/consumer\n\ngo 1.16\n\nrequire {UMOD} {UVER}\n"),
    )
    .unwrap();
    let tidy = go(&consumer, &["mod", "tidy"], &env);
    assert!(tidy.status.success());
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_eq!(code, 0, "apply at the required version:\n{so}\n{se}");
    assert!(go_out(&consumer, &readonly).contains("OUT: PATCHED"));
    let socket_replace = replace_lines(&consumer.join("go.mod"));
    assert_eq!(socket_replace.len(), 1, "{socket_replace:?}");
    let get = go(&consumer, &["get", &format!("{UMOD}@v0.9.0")], &env);
    assert!(
        get.status.success(),
        "{}",
        String::from_utf8_lossy(&get.stderr)
    );
    // The directory replace dropped the original's go.sum lines; an
    // untidied go.sum from before the apply still carries them.
    let mut sum = std::fs::read_to_string(consumer.join("go.sum")).unwrap();
    if !sum.contains(&format!("{UMOD} {UVER} h1:")) {
        let pristine = tmp.path().join("pristine");
        consumer_module(
            &pristine,
            "example.com/pristine",
            modcache.to_str().unwrap(),
            &proxy_url,
        );
        sum.push_str(&std::fs::read_to_string(pristine.join("go.sum")).unwrap());
        std::fs::write(consumer.join("go.sum"), sum).unwrap();
    }
    assert_eq!(replace_lines(&consumer.join("go.mod")), socket_replace);
    assert!(go_out(&consumer, &readonly).contains("OUT: OLDER"));

    let (code, so, se) = check(&consumer, &modcache);
    assert_eq!(
        code, 1,
        "apply --check must flag the inert replace:\n{so}\n{se}"
    );
    assert!(
        format!("{so}{se}").contains("is not the version the build selects (v0.9.0)"),
        "{so}\n{se}"
    );
    let (code, so, se) = check(&consumer, &empty_cache);
    assert_eq!(code, 1, "without the cache too:\n{so}\n{se}");
    assert!(
        format!("{so}{se}").contains("nothing shows the build selects the patched version"),
        "{so}\n{se}"
    );
    let r = VexRun {
        offline: true,
        product: Some("pkg:golang/example.com/consumer".into()),
        ..VexRun::default()
    }
    .env("GOMODCACHE", &modcache)
    .env("GOFLAGS", "");
    let out = run_vex(&vex_e2e_common::binary(), &consumer, &r);
    assert_absent(out.doc.as_ref(), UPURL);
    vex_e2e_common::assert_not_attested(&out.envelope, UPURL, "go_version_not_selected");

    chmod_writable(tmp.path());
}

/// #1862 case 2: downgraded to the patched version, the build links it.
/// The stale zip line above it must not refuse the patch.
#[test]
fn downgrade_to_the_patch_applies_and_checks_in_sync() {
    if !golang_e2e_matrix::toolchain_ready("e2e_golang_build(downgrade-to)") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (consumer, modcache, proxy_url) = stage_with(tmp.path(), "1.16");
    publish_upstream(tmp.path(), "v1.1.0", "NEWER");
    let env = go_env(modcache.to_str().unwrap(), &proxy_url);
    let readonly = readonly_env(&env);

    downgraded_consumer(&consumer, "v1.1.0", UVER, &env);
    assert!(go_out(&consumer, &readonly).contains("OUT: PRISTINE"));
    write_patch(&consumer);
    let (code, so, se) = apply_json(&consumer, &modcache);
    assert_eq!(
        code, 0,
        "apply must patch the selected version:\n{so}\n{se}"
    );
    assert!(go_out(&consumer, &readonly).contains("OUT: PATCHED"));
    let (code, so, se) = check(&consumer, &modcache);
    assert_eq!(code, 0, "apply --check:\n{so}\n{se}");

    chmod_writable(tmp.path());
}

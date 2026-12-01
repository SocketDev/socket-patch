//! Agent-mode NuGet advisories (#2198): the copies of a patched assembly a
//! project's build output still holds, and the signatures the patch
//! invalidated.
//!
//! Each test drives the `socket-patch` binary against a hand-built .NET
//! project: a project file, the `obj/project.assets.json` of a restore
//! into a package folder inside the project, the package with one
//! strong-name and Authenticode signed assembly, and `bin/` trees holding
//! copies of it. No network and no .NET SDK.
//!
//! * `nuget_stale_output_copies` is a run warning (`warnings[]`, a
//!   `Warning:` line for a person) of `apply` and `rollback`, and of an
//!   agent-mode `scan` that replaces a recorded patch (driven here against
//!   a stand-in for the patch API). It never changes a status or an exit
//!   code, and a global run does not raise it.
//! * `nuget_assembly_signature_invalidated` is a `sidecars[]` record of its
//!   own beside the package's (a `Note:` line naming the package for a
//!   person), on the run that writes the assembly.

use std::path::{Path, PathBuf};

use socket_patch_core::patch::sidecars::nuget_signing::fixtures::{assembly, Assembly};
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common::{
    git_sha256, parse_json_envelope, run_with_env, write_blob, write_minimal_manifest, PatchEntry,
};

const PURL: &str = "pkg:nuget/Newtonsoft.Json@13.0.3";
const STALE: &str = "nuget_stale_output_copies";
const SIGNATURE: &str = "nuget_assembly_signature_invalidated";

/// A signed assembly around `body`: the strong-name flag over a signature
/// blob, and a certificate table.
fn signed_assembly(body: &[u8]) -> Vec<u8> {
    assembly(&Assembly {
        flags: 0x9,
        strong_name: Some(&[0xAB; 128]),
        certificate: Some(&[0xCD; 64]),
        body,
        ..Assembly::default()
    })
}

/// A restored .NET project with a patch for its one package.
struct Project {
    _tmp: tempfile::TempDir,
    cwd: PathBuf,
    original: Vec<u8>,
    patched: Vec<u8>,
}

impl Project {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cwd = tmp.path().join("app");
        let project = Self {
            _tmp: tmp,
            cwd,
            original: signed_assembly(b"the vulnerable code"),
            patched: signed_assembly(b"the patched code!!!"),
        };
        project.write("app.csproj", b"<Project Sdk=\"Microsoft.NET.Sdk\" />");
        let packages = project.packages();
        project.write(
            "obj/project.assets.json",
            serde_json::to_string_pretty(&serde_json::json!({
                "version": 3,
                "targets": {},
                "libraries": {
                    "Newtonsoft.Json/13.0.3": {
                        "type": "package",
                        "path": "newtonsoft.json/13.0.3"
                    }
                },
                "packageFolders": { packages.to_str().unwrap(): {} }
            }))
            .unwrap()
            .as_bytes(),
        );
        project.write(
            "pkgs/newtonsoft.json/13.0.3/newtonsoft.json.nuspec",
            b"<package/>",
        );
        project.write(
            "pkgs/newtonsoft.json/13.0.3/.nupkg.metadata",
            br#"{"contentHash":"deadbeef"}"#,
        );
        std::fs::write(project.assembly(), &project.original).unwrap();

        let socket_dir = project.cwd.join(".socket");
        let (before, after) = (git_sha256(&project.original), git_sha256(&project.patched));
        write_minimal_manifest(
            &socket_dir,
            PURL,
            "20000008-0000-4008-8008-000000000008",
            &[PatchEntry {
                file_name: "package/lib/net6.0/Newtonsoft.Json.dll",
                before_hash: &before,
                after_hash: &after,
            }],
        );
        // Both sides: apply reads the patched blob, rollback the original.
        write_blob(&socket_dir, &after, &project.patched);
        write_blob(&socket_dir, &before, &project.original);
        project
    }

    /// `rel` (written with `/`) under the project, in the host's spelling.
    fn path(&self, rel: &str) -> PathBuf {
        rel.split('/')
            .fold(self.cwd.clone(), |p, part| p.join(part))
    }

    fn write(&self, rel: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// The package folder the restore used, inside the project.
    fn packages(&self) -> PathBuf {
        self.path("pkgs")
    }

    /// The package's assembly, where the patch lands.
    fn assembly(&self) -> PathBuf {
        let path = self.path("pkgs/newtonsoft.json/13.0.3/lib/net6.0/Newtonsoft.Json.dll");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        path
    }

    /// Run `socket-patch <args> --cwd <project> --offline` with the
    /// project's package folder as NuGet's.
    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let mut all: Vec<&str> = args.to_vec();
        all.extend(["--cwd", self.cwd.to_str().unwrap(), "--offline"]);
        let packages = self.packages();
        run_with_env(
            &self.cwd,
            &all,
            &[("NUGET_PACKAGES", packages.to_str().unwrap())],
        )
    }

    /// [`Self::run`] under `--json`, exit 0 and `success` expected.
    fn run_json(&self, args: &[&str]) -> serde_json::Value {
        let mut all: Vec<&str> = args.to_vec();
        all.push("--json");
        let (code, stdout, stderr) = self.run(&all);
        assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
        let env = parse_json_envelope(&stdout);
        assert_eq!(env["status"], "success", "{env}");
        env
    }
}

/// `rel` (written with `/`) as the warning spells it on this host.
fn shown(rel: &str) -> String {
    rel.split('/')
        .collect::<PathBuf>()
        .as_path()
        .display()
        .to_string()
}

/// The details of the run's `nuget_stale_output_copies` warnings.
fn stale_details(env: &serde_json::Value) -> Vec<String> {
    env["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|w| w["code"] == STALE)
        .map(|w| w["detail"].as_str().unwrap().to_string())
        .collect()
}

fn sidecars(env: &serde_json::Value) -> Vec<serde_json::Value> {
    env["sidecars"].as_array().cloned().unwrap_or_default()
}

/// The issue's case: a project built before the apply. The stale copy is
/// named and left alone, the signature record stands beside the package's
/// own, the run stays a success, and a later run still names what was not
/// rebuilt.
#[test]
fn apply_names_stale_output_copies_and_invalidated_signatures() {
    let project = Project::new();
    let stale = project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", &project.original);
    // A configuration built after an earlier patch, and an output whose
    // copy was rewritten by the build (trimmed): neither is stale.
    project.write("bin/Release/net8.0/Newtonsoft.Json.dll", &project.patched);
    project.write(
        "bin/Release/net8.0/publish/Newtonsoft.Json.dll",
        b"a trimmed copy",
    );

    let env = project.run_json(&["apply"]);
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    assert_eq!(std::fs::read(project.assembly()).unwrap(), project.patched);
    assert_eq!(
        std::fs::read(&stale).unwrap(),
        project.original,
        "the advisory reports a copy, it never writes one"
    );

    assert_eq!(
        stale_details(&env),
        [format!(
            "{PURL}: 1 copy of Newtonsoft.Json.dll under this project's bin and publish \
             directories still holds the unpatched file: {}. An application run from that \
             output loads the unpatched code. `dotnet build` (or `dotnet publish`) copies the \
             package's file into the output it writes, one configuration per run: rebuild or \
             republish each output listed, or delete it. Output written to another directory \
             was not searched. 1 more file with that name holds other bytes (another version, \
             a file an earlier run replaced, or a trimmed or ReadyToRun-compiled output) and \
             was not judged.",
            shown("bin/Debug/net8.0/Newtonsoft.Json.dll")
        )]
    );

    // The package's own record keeps its shape; the signature advisory is
    // a second record of the same purl, with no files.
    let records = sidecars(&env);
    assert_eq!(records.len(), 2, "{env}");
    let (package, signature) = (&records[0], &records[1]);
    assert_eq!(package["ecosystem"], "nuget");
    assert_eq!(package["files"][0]["path"], ".nupkg.metadata");
    assert_eq!(package["files"][0]["action"], "deleted");
    assert!(package.get("advisory").is_none(), "{package}");
    assert_eq!(signature["purl"], package["purl"]);
    assert_eq!(signature["ecosystem"], "nuget");
    assert_eq!(signature["files"], serde_json::json!([]));
    assert_eq!(signature["advisory"]["code"], SIGNATURE);
    assert_eq!(signature["advisory"]["severity"], "info");
    let message = signature["advisory"]["message"].as_str().unwrap();
    assert!(
        message.starts_with(
            "NuGet: the patch replaced lib/net6.0/Newtonsoft.Json.dll, which was strong-name \
             and Authenticode signed; the patched file carries no valid signature of either \
             kind"
        ),
        "{message}"
    );
    assert!(
        env["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| { e["purl"] == signature["purl"] && e["action"] == "applied" }),
        "both records join the applied event: {env}"
    );

    // Already patched: the copy is still stale and still named; nothing
    // was written, so there is no signature to report again.
    let again = project.run_json(&["apply"]);
    assert_eq!(again["summary"]["applied"], 0, "{again}");
    assert_eq!(stale_details(&again).len(), 1, "{again}");
    assert_eq!(sidecars(&again), Vec::<serde_json::Value>::new());

    // The rebuild copies the patched file over the stale one.
    std::fs::write(&stale, &project.patched).unwrap();
    let rebuilt = project.run_json(&["apply"]);
    assert_eq!(stale_details(&rebuilt), Vec::<String>::new(), "{rebuilt}");
}

/// Without `--json` the stale copies are a `Warning:` line and the
/// signature advisory a `Note:` line, both on stderr; `--silent` mutes
/// them, and the exit code is 0 either way.
#[test]
fn a_person_reads_both_advisories_on_stderr() {
    let project = Project::new();
    project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", &project.original);
    let warning = format!(
        "Warning: {PURL}: 1 copy of Newtonsoft.Json.dll under this project's bin and publish \
         directories still holds the unpatched file: {}.",
        shown("bin/Debug/net8.0/Newtonsoft.Json.dll")
    );
    let note = format!(
        "Note: {PURL}: the patch replaced lib/net6.0/Newtonsoft.Json.dll, which was strong-name \
         and Authenticode signed"
    );

    let (code, stdout, stderr) = project.run(&["apply"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(stderr.matches(&warning).count(), 1, "stderr:\n{stderr}");
    assert_eq!(stderr.matches(&note).count(), 1, "stderr:\n{stderr}");

    std::fs::write(project.assembly(), &project.original).unwrap();
    let (code, _, stderr) = project.run(&["apply", "--silent"]);
    assert_eq!(code, 0, "stderr:\n{stderr}");
    assert!(
        !stderr.contains("bin and publish directories") && !stderr.contains("the patch replaced"),
        "--silent mutes both:\n{stderr}"
    );
    assert_eq!(std::fs::read(project.assembly()).unwrap(), project.patched);
}

/// A dry run writes nothing: the package is not patched yet, so no copy is
/// stale and no signature was invalidated.
#[test]
fn a_dry_run_raises_neither_advisory() {
    let project = Project::new();
    project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", &project.original);
    let env = project.run_json(&["apply", "--dry-run"]);
    assert_eq!(env["dryRun"], true);
    assert_eq!(std::fs::read(project.assembly()).unwrap(), project.original);
    assert_eq!(stale_details(&env), Vec::<String>::new(), "{env}");
    assert_eq!(sidecars(&env), Vec::<serde_json::Value>::new(), "{env}");
}

/// A global run patches the package folder and has no project: its output
/// directories are not searched, even with the run started inside one. The
/// signature advisory is about the package itself and is still reported.
#[test]
fn a_global_run_searches_no_output_directories() {
    let project = Project::new();
    project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", &project.original);
    let packages = project.packages();
    let env = project.run_json(&["apply", "--global-prefix", packages.to_str().unwrap()]);
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    assert_eq!(stale_details(&env), Vec::<String>::new(), "{env}");
    let codes: Vec<String> = sidecars(&env)
        .iter()
        .filter_map(|record| record["advisory"]["code"].as_str().map(str::to_string))
        .collect();
    assert_eq!(codes, [SIGNATURE], "{env}");
}

/// The mirror after a rollback: a copy built from the patched package
/// still holds the patched file. Same code, same exit 0.
#[test]
fn rollback_names_output_copies_that_still_hold_the_patch() {
    let project = Project::new();
    let env = project.run_json(&["apply"]);
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    // Built after the apply, and one configuration built before it.
    project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", &project.patched);
    project.write("bin/Release/net8.0/Newtonsoft.Json.dll", &project.original);

    let (code, stdout, stderr) = project.run(&["rollback", "--json", "--yes"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    let env = parse_json_envelope(&stdout);
    assert_eq!(env["status"], "success", "{env}");
    assert_eq!(std::fs::read(project.assembly()).unwrap(), project.original);
    assert_eq!(
        stale_details(&env),
        [format!(
            "{PURL}: 1 copy of Newtonsoft.Json.dll under this project's bin and publish \
             directories still holds the patched file: {}. The package was restored, not what \
             was built from it. `dotnet build` (or `dotnet publish`) copies the \
             package's file into the output it writes, one configuration per run: rebuild or \
             republish each output listed, or delete it. Output written to another directory \
             was not searched.",
            shown("bin/Debug/net8.0/Newtonsoft.Json.dll")
        )]
    );
}

/// A symbolic link to a directory is never entered, so output outside the
/// project is not read through one.
#[cfg(unix)]
#[test]
fn output_behind_a_symbolic_link_is_not_read() {
    let project = Project::new();
    let outside: &Path = project.cwd.parent().unwrap();
    let real = outside.join("elsewhere").join("Debug");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("Newtonsoft.Json.dll"), &project.original).unwrap();
    std::os::unix::fs::symlink(outside.join("elsewhere"), project.path("bin")).unwrap();
    let env = project.run_json(&["apply"]);
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    assert_eq!(stale_details(&env), Vec::<String>::new(), "{env}");
}

/// A patch that replaces another one changing the same files is written
/// over the earlier patch's file (the default policy overwrites content an
/// earlier Socket patch wrote). Output built from the earlier patch is
/// named as holding a file the run replaced, beside the output that still
/// holds the unpatched file: each copy once, by what it holds.
#[test]
fn apply_over_an_earlier_patch_names_output_that_still_holds_it() {
    let project = Project::new();
    let earlier = signed_assembly(b"an earlier patch's!");
    // The package holds the earlier patch's file, whose blob is stored.
    std::fs::write(project.assembly(), &earlier).unwrap();
    write_blob(
        &project.cwd.join(".socket"),
        &git_sha256(&earlier),
        &earlier,
    );
    project.write("bin/Debug/net8.0/Newtonsoft.Json.dll", &earlier);
    project.write("bin/Release/net8.0/Newtonsoft.Json.dll", &project.original);

    let env = project.run_json(&["apply"]);
    assert_eq!(env["summary"]["applied"], 1, "{env}");
    assert_eq!(std::fs::read(project.assembly()).unwrap(), project.patched);
    let remedy = "`dotnet build` (or `dotnet publish`) copies the package's file into the \
                  output it writes, one configuration per run: rebuild or republish each output \
                  listed, or delete it. Output written to another directory was not searched.";
    assert_eq!(
        stale_details(&env),
        [
            format!(
                "{PURL}: 1 copy of Newtonsoft.Json.dll under this project's bin and publish \
                 directories still holds the unpatched file: {}. An application run from that \
                 output loads the unpatched code. {remedy}",
                shown("bin/Release/net8.0/Newtonsoft.Json.dll")
            ),
            format!(
                "{PURL}: 1 copy of Newtonsoft.Json.dll under this project's bin and publish \
                 directories still holds the file this run replaced in the package: {}. The \
                 package's file was replaced, not what was built from it. {remedy}",
                shown("bin/Debug/net8.0/Newtonsoft.Json.dll")
            ),
        ],
        "{env}"
    );
}

/// Two packages whose patched assemblies have the same package-relative
/// path get one `Note:` line each, naming its package: the message alone
/// does not say which package it is about.
#[test]
fn each_package_gets_its_own_signature_note() {
    let project = Project::new();
    const OTHER: &str = "pkg:nuget/Acme.Lib@2.0.0";
    project.write("pkgs/acme.lib/2.0.0/acme.lib.nuspec", b"<package/>");
    project.write(
        "pkgs/acme.lib/2.0.0/lib/net6.0/Newtonsoft.Json.dll",
        &project.original,
    );
    let packages = project.packages();
    project.write(
        "obj/project.assets.json",
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 3,
            "targets": {},
            "libraries": {
                "Newtonsoft.Json/13.0.3": { "type": "package", "path": "newtonsoft.json/13.0.3" },
                "Acme.Lib/2.0.0": { "type": "package", "path": "acme.lib/2.0.0" }
            },
            "packageFolders": { packages.to_str().unwrap(): {} }
        }))
        .unwrap()
        .as_bytes(),
    );
    let (before, after) = (git_sha256(&project.original), git_sha256(&project.patched));
    let record = |uuid: &str| {
        serde_json::json!({
            "uuid": uuid,
            "exportedAt": "2026-01-01T00:00:00Z",
            "files": {
                "package/lib/net6.0/Newtonsoft.Json.dll": {
                    "beforeHash": before, "afterHash": after
                }
            },
            "vulnerabilities": {},
            "description": "synthetic test patch",
            "license": "MIT",
            "tier": "free"
        })
    };
    project.write(
        ".socket/manifest.json",
        serde_json::to_string_pretty(&serde_json::json!({
            "patches": {
                PURL: record("20000008-0000-4008-8008-000000000008"),
                OTHER: record("20000009-0000-4009-8009-000000000009")
            }
        }))
        .unwrap()
        .as_bytes(),
    );

    let (code, stdout, stderr) = project.run(&["apply"]);
    assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    for purl in [PURL, OTHER] {
        let note = format!(
            "Note: {purl}: the patch replaced lib/net6.0/Newtonsoft.Json.dll, which was \
             strong-name and Authenticode signed"
        );
        assert_eq!(stderr.matches(&note).count(), 1, "stderr:\n{stderr}");
    }
}

/// The patch API stand-in of the replacement test: it serves exactly one
/// patch for the package, `uuid`, changing `files` (path in the package,
/// original bytes, patched bytes).
async fn serve_patch(server: &MockServer, purl: &str, uuid: &str, files: &[(&str, &[u8], &[u8])]) {
    use base64::Engine as _;
    const ORG: &str = "test-org";
    server.reset().await;
    Mock::given(method("POST"))
        .and(path(format!("/v0/orgs/{ORG}/patches/batch")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "packages": [{
                "purl": purl,
                "patches": [{
                    "uuid": uuid, "purl": purl,
                    "tier": "free", "cveIds": [], "ghsaIds": [],
                    "severity": "high", "title": "patch replacement fixture"
                }]
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(format!(
            "^/v0/orgs/{ORG}/patches/by-package/.+$"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "patches": [{
                "uuid": uuid, "purl": purl,
                "publishedAt": "2024-01-01T00:00:00Z",
                "description": "x", "license": "MIT", "tier": "free",
                "vulnerabilities": {}
            }],
            "canAccessPaidPatches": false,
        })))
        .mount(server)
        .await;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let files: serde_json::Map<String, serde_json::Value> = files
        .iter()
        .map(|(file, before, after)| {
            (
                format!("package/{file}"),
                serde_json::json!({
                    "beforeHash": git_sha256(before),
                    "afterHash": git_sha256(after),
                    "blobContent": b64(after),
                    "beforeBlobContent": b64(before),
                }),
            )
        })
        .collect();
    Mock::given(method("GET"))
        .and(path(format!("/v0/orgs/{ORG}/patches/view/{uuid}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "uuid": uuid,
            "purl": purl,
            "publishedAt": "2024-01-01T00:00:00Z",
            "files": files,
            "vulnerabilities": {},
            "description": "x", "license": "MIT", "tier": "free",
        })))
        .mount(server)
        .await;
}

/// An agent-mode `scan` that replaces a recorded patch with one that
/// changes fewer files rolls the recorded patch back and applies the new
/// one. Output built from the replaced patch is named once, as holding
/// files the run replaced in the package: the package is patched again by
/// the same run, so they are neither "the unpatched file" nor "the patched
/// file" of a rollback.
#[tokio::test]
async fn a_replaced_patch_left_in_build_output_is_named_once() {
    const PURL: &str = "pkg:nuget/acme.lib@1.0.0";
    const LIB: &str = "lib/net6.0/Acme.Lib.dll";
    const EXTRA: &str = "lib/net6.0/Acme.Extra.dll";
    let lib = signed_assembly(b"lib: the vulnerable code");
    let lib_a = signed_assembly(b"lib: patch A's code!!!!!");
    let lib_b = signed_assembly(b"lib: patch B's code!!!!!");
    let extra = signed_assembly(b"extra: vulnerable code");
    let extra_a = signed_assembly(b"extra: patch A's code!");

    let tmp = tempfile::tempdir().expect("tempdir");
    let cwd = tmp.path().join("app");
    let at = |rel: &str| rel.split('/').fold(cwd.clone(), |p, part| p.join(part));
    let write = |rel: &str, bytes: &[u8]| {
        let path = at(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
    };
    write("app.csproj", b"<Project Sdk=\"Microsoft.NET.Sdk\" />");
    let packages = at("pkgs");
    write(
        "obj/project.assets.json",
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 3,
            "targets": {},
            "libraries": { "acme.lib/1.0.0": { "type": "package", "path": "acme.lib/1.0.0" } },
            "packageFolders": { packages.to_str().unwrap(): {} }
        }))
        .unwrap()
        .as_bytes(),
    );
    write("pkgs/acme.lib/1.0.0/acme.lib.nuspec", b"<package/>");
    write(&format!("pkgs/acme.lib/1.0.0/{LIB}"), &lib);
    write(&format!("pkgs/acme.lib/1.0.0/{EXTRA}"), &extra);

    let server = MockServer::start().await;
    let scan = || {
        let (code, stdout, stderr) = run_with_env(
            &cwd,
            &[
                "scan",
                "--json",
                "--yes",
                "--mode",
                "agent",
                "--ecosystems",
                "nuget",
                "--cwd",
                cwd.to_str().unwrap(),
            ],
            &[
                ("NUGET_PACKAGES", packages.to_str().unwrap()),
                ("SOCKET_API_URL", &server.uri()),
                ("SOCKET_API_TOKEN", "fake-token-for-test"),
                ("SOCKET_ORG_SLUG", "test-org"),
            ],
        );
        assert_eq!(code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
        parse_json_envelope(&stdout)
    };

    // Patch A changes both assemblies; the project is then built from it.
    serve_patch(
        &server,
        PURL,
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        &[(LIB, &lib, &lib_a), (EXTRA, &extra, &extra_a)],
    )
    .await;
    let first = scan();
    assert_eq!(
        std::fs::read(at(&format!("pkgs/acme.lib/1.0.0/{LIB}"))).unwrap(),
        lib_a
    );
    assert_eq!(stale_details(&first), Vec::<String>::new(), "{first}");
    write("bin/Debug/net8.0/Acme.Lib.dll", &lib_a);
    write("bin/Debug/net8.0/Acme.Extra.dll", &extra_a);

    // Patch B changes one of them: the scan rolls A back and applies B.
    serve_patch(
        &server,
        PURL,
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        &[(LIB, &lib, &lib_b)],
    )
    .await;
    let second = scan();
    assert_eq!(
        std::fs::read(at(&format!("pkgs/acme.lib/1.0.0/{LIB}"))).unwrap(),
        lib_b
    );
    assert_eq!(
        std::fs::read(at(&format!("pkgs/acme.lib/1.0.0/{EXTRA}"))).unwrap(),
        extra
    );
    assert_eq!(
        stale_details(&second),
        [format!(
            "{PURL}: 2 copies of Acme.Extra.dll and Acme.Lib.dll under this project's bin and \
             publish directories still hold the file this run replaced in the package: {}, {}. \
             The package's file was replaced, not what was built from it. `dotnet build` (or \
             `dotnet publish`) copies the package's file into the output it writes, one \
             configuration per run: rebuild or republish each output listed, or delete it. \
             Output written to another directory was not searched.",
            shown("bin/Debug/net8.0/Acme.Extra.dll"),
            shown("bin/Debug/net8.0/Acme.Lib.dll")
        )],
        "{second}"
    );
}

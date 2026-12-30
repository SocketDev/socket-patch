
// SCRATCH (not for main): #2773's two histories with the real Bundler. The
// pair renamed to gems.rb / gems.locked, or copied beside the Gemfile pair,
// after `vendor`; then each undo command, and a `bundle install`.
#[test]
#[ignore = "scratch row"]
fn gem_vendor_scratch_gems_rb_undo() {
    let undos: [&[&str]; 3] = [&["vendor", "--revert"], &["rollback", "--yes"], &["remove", "--yes"]];
    for history in ["renamed", "twin"] {
        for undo in undos {
            let Some((_tmp, proj, _bundler, purl)) = staged_rack_project("scratch gems.rb") else {
                return;
            };
            let cwd = proj.to_str().unwrap();
            let (vcode, _stdout, _stderr) =
                run_socket(&proj, &["vendor", "--json", "--offline", "--cwd", cwd]);
            for (from, to) in [("Gemfile", "gems.rb"), ("Gemfile.lock", "gems.locked")] {
                if history == "renamed" {
                    std::fs::rename(proj.join(from), proj.join(to)).unwrap();
                } else {
                    std::fs::copy(proj.join(from), proj.join(to)).unwrap();
                }
            }
            let mid = bundle(&proj, &["install"], false);
            let probe = bundle(
                &proj,
                &[
                    "exec",
                    "ruby",
                    "-e",
                    "require 'rack'; puts File.read($LOADED_FEATURES.grep(/rack\\.rb$/).first).include?('SOCKET-PATCH-VENDOR-E2E-MARKER')",
                ],
                false,
            );
            let loaded_before = String::from_utf8_lossy(&probe.stdout).trim().to_string();
            let mut args: Vec<&str> = undo.to_vec();
            if undo[0] != "vendor" {
                args.push(&purl);
            }
            args.extend(["--json", "--cwd", cwd]);
            let (code, stdout, _stderr) = run_socket(&proj, &args);
            let env: serde_json::Value =
                serde_json::from_str(&stdout).unwrap_or(serde_json::Value::Null);
            let mut codes: Vec<String> = stdout
                .split("\"errorCode\":")
                .skip(1)
                .filter_map(|s| s.split('"').nth(1).map(str::to_string))
                .chain(
                    stdout
                        .split("\"code\":")
                        .skip(1)
                        .filter_map(|s| s.split('"').nth(1).map(str::to_string)),
                )
                .collect();
            codes.sort();
            codes.dedup();
            if history == "twin" {
                let texts: Vec<String> = stdout
                    .split("\"reason\":")
                    .skip(1)
                    .chain(stdout.split("\"detail\":").skip(1))
                    .chain(stdout.split("\"message\":").skip(1))
                    .filter_map(|s| s.split('"').nth(1).map(str::to_string))
                    .collect();
                println!("SCRATCHTEXT twin `{}`: {texts:?}", undo.join(" "));
            }
            let naming: Vec<&str> = ["Gemfile", "Gemfile.lock", "gems.rb", "gems.locked"]
                .into_iter()
                .filter(|f| {
                    std::fs::read_to_string(proj.join(f))
                        .is_ok_and(|t| t.contains(".socket/vendor/gem"))
                })
                .collect();
            let copy = proj.join(".socket/vendor/gem").join(UUID).exists();
            let after = bundle(&proj, &["install"], false);
            let probe = bundle(
                &proj,
                &[
                    "exec",
                    "ruby",
                    "-e",
                    "require 'rack'; puts File.read($LOADED_FEATURES.grep(/rack\\.rb$/).first).include?('SOCKET-PATCH-VENDOR-E2E-MARKER')",
                ],
                false,
            );
            let loaded_after = String::from_utf8_lossy(&probe.stdout).trim().to_string();
            let err = String::from_utf8_lossy(&after.stderr);
            println!(
                "SCRATCHROW {history} | vendor exit {vcode}; bundle install after the {history} pair: {}; patched loaded: {loaded_before} | `{}`: exit {code} status={} codes={codes:?} | files still naming the copy: {naming:?}; copy exists: {copy} | bundle install: {} {}; patched loaded: {loaded_after}",
                mid.status.code().unwrap_or(-1),
                undo.join(" "),
                env["status"],
                after.status.code().unwrap_or(-1),
                err.lines().find(|l| l.contains("does not exist") || l.contains("rror")).unwrap_or("").chars().take(120).collect::<String>(),
            );
        }
    }
}

//! Probe (ledger `tools/rows/unitmut`): a pnpm-written `pylock.toml` and its
//! `requirements.txt`, with and without a `Pipfile` beside them.

use super::*;

const UUID: &str = "41041041-0410-4410-8410-410410410410";
const PATCHED: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const WHEEL: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const PIPFILE: &str = "[[source]]\nurl = \"https://pypi.org/simple\"\nverify_ssl = true\nname = \"pypi\"\n\n[packages]\nsix = \"==1.16.0\"\n";

fn url() -> String {
    format!(
        "https://patch.socket.dev/patch-registry/pypi/11111111-1111-1111-1111-111111111111/{UUID}/six-1.16.0-py2.py3-none-any.whl"
    )
}

fn pnpm_lock() -> String {
    format!(
        r#"lock-version = "1.0"
created-by = "pnpm"
environments = ["python_version == '3.14'"]
requires-python = ">=3.10"

[[packages]]
name = "six"
version = "1.16.0"

[[packages.wheels]]
name = "six-1.16.0-py2.py3-none-any.whl"
url = "https://files.pythonhosted.org/six-1.16.0-py2.py3-none-any.whl"

[packages.wheels.hashes]
sha256 = "{WHEEL}"

[tool.pnpm]
requirements = ["six==1.16.0"]
tags = ["py3-none-any"]
index = "https://pypi.org/simple/"

[tool.pnpm.environment]
python_version = "3.14"
"#
    )
}

fn pipfile_lock() -> String {
    format!(
        "{{\n    \"_meta\": {{\n        \"hash\": {{\n            \"sha256\": \"unchanged\"\n        }},\n        \"pipfile-spec\": 6,\n        \"sources\": [\n            {{\n                \"name\": \"pypi\",\n                \"url\": \"https://pypi.org/simple\",\n                \"verify_ssl\": true\n            }}\n        ]\n    }},\n    \"default\": {{\n        \"six\": {{\n            \"hashes\": [\n                \"sha256:{WHEEL}\"\n            ],\n            \"index\": \"pypi\",\n            \"version\": \"==1.16.0\"\n        }}\n    }},\n    \"develop\": {{}}\n}}\n"
    )
}

fn row(label: &str, extra: &[(&str, String)]) {
    let mut files = BTreeMap::from([
        ("pylock.toml".to_string(), pnpm_lock()),
        ("requirements.txt".to_string(), "six==1.16.0\n".to_string()),
    ]);
    for (name, text) in extra {
        files.insert(name.to_string(), text.clone());
    }
    let deps = [DepOverride {
        ecosystem: "pypi".into(),
        name: "six".into(),
        version: "1.16.0".into(),
        patch_uuid: UUID.into(),
        namespace: None,
        token: String::new(),
        artifact_url: url(),
        npm_registry_url: None,
        registry_override: None,
        integrity: Integrity {
            sha256: Some(PATCHED.to_string()),
            ..Default::default()
        },
    }];
    let result = rewrite_registry_redirect(&files, &deps);
    println!("ROW {label}");
    for (path, text) in &result.files {
        let pinned = text.contains(&url());
        println!("  wrote {path}: names the patch wheel: {pinned}");
        if path == "requirements.txt" {
            println!("    {}", text.trim_end());
        }
        if path == "pylock.toml" {
            for line in text.lines().filter(|l| l.starts_with("requirements") || l.starts_with("url")) {
                println!("    {line}");
            }
        }
    }
    if result.files.is_empty() {
        println!("  wrote nothing");
    }
    for w in &result.warnings {
        println!("  warning {}: {}", w.code, w.detail);
    }
    println!(
        "  confirmed: python_lock={} requirements={} pipenv={}; refused python_lock={}",
        result.confirmed_python_lock_uuids.contains(UUID),
        result.confirmed_requirements_uuids.contains(UUID),
        result.confirmed_pipenv_uuids.contains(UUID),
        result.refused_python_lock_uuids.contains(UUID),
    );
}

#[test]
fn zz_probe_pnpm_pylock_beside_a_pipfile() {
    row("control: pylock.toml (pnpm) + requirements.txt", &[]);
    row("+ Pipfile", &[("Pipfile", PIPFILE.to_string())]);
    row(
        "+ Pipfile + Pipfile.lock",
        &[("Pipfile", PIPFILE.to_string()), ("Pipfile.lock", pipfile_lock())],
    );
}

//! The catch-all mapping `vendor` writes names the sources the project
//! inherits from the configs above it (#354), whichever way the project's
//! directory is spelled.

use crate::fx::Fixture;

/// The sources whose mapping in `config` holds the `*` pattern.
fn catch_all_sources(config: &str) -> Vec<String> {
    config
        .split("<packageSource key=\"")
        .skip(1)
        .filter_map(|block| {
            let (key, rest) = block.split_once('"')?;
            let patterns = rest.split("</packageSource>").next()?;
            patterns
                .contains("<package pattern=\"*\" />")
                .then(|| key.to_string())
        })
        .collect()
}

/// #2859: the repository's `nuget.config`, one directory above the
/// project, adds a private feed. Run in the project directory with no
/// `--cwd` (the default `.`), `vendor` never read that config, so the
/// catch-all left the feed out and the packages that live only on it
/// stopped restoring.
#[test]
fn nuget_catch_all_names_the_repositorys_feed_under_every_cwd() {
    // Per spelling: the exit code and the sources the catch-all names.
    let mut rows = Vec::new();
    for spelling in ["absolute", "default", "dot"] {
        let f = Fixture::new("nuget");
        let repo = f.root.parent().unwrap();
        std::fs::create_dir(repo.join(".git")).unwrap();
        std::fs::write(
            repo.join("nuget.config"),
            r#"<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="team" value="https://team.example/v3/index.json" />
  </packageSources>
</configuration>
"#,
        )
        .unwrap();
        // The fixture starts the binary in the project directory.
        let absolute = f.root.to_str().unwrap();
        let cwd: &[&str] = match spelling {
            "absolute" => &["--cwd", absolute],
            "default" => &[],
            _ => &["--cwd", "."],
        };
        let (code, stdout, stderr) = f.vendor(cwd, &[]);
        assert_eq!(code, 0, "{spelling}: {stdout}\n{stderr}");
        let config = std::fs::read_to_string(f.root.join("nuget.config")).unwrap();
        rows.push((spelling, catch_all_sources(&config)));
    }
    let want = |spelling| (spelling, vec!["nuget.org".to_string(), "team".to_string()]);
    assert_eq!(rows, ["absolute", "default", "dot"].map(want));
}

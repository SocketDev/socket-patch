use std::collections::BTreeMap;
use serde::Deserialize;
use serde_json::Value;

type Table = BTreeMap<String, Option<String>>;

#[derive(Deserialize, Default, Debug, PartialEq)]
struct Catalogs {
    #[serde(default)]
    catalog: Option<Table>,
    #[serde(default)]
    catalogs: Option<BTreeMap<String, Option<Table>>>,
}
#[derive(Deserialize, Default, Debug, PartialEq)]
struct Extension { #[serde(default)] dependencies: Option<Table> }
#[derive(Deserialize, Default, Debug, PartialEq)]
struct Ext {
    #[serde(default, rename = "packageExtensions")]
    package_extensions: Option<BTreeMap<String, Option<Extension>>>,
}
#[derive(Deserialize, Debug, PartialEq)]
struct Workspace { packages: Option<Vec<String>> }
#[derive(Deserialize, Debug, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
struct Layout {
    layout_version: Option<u64>,
    node_linker: Option<String>,
    shamefully_hoist: Option<bool>,
    public_hoist_pattern: Option<Vec<String>>,
    virtual_store_dir: Option<String>,
}

fn show<T: std::fmt::Debug, E: std::fmt::Display>(r: Result<T, E>) -> String {
    match r { Ok(v) => format!("OK  {:?}", v), Err(e) => format!("ERR {}", e.to_string().lines().next().unwrap_or("").chars().take(110).collect::<String>()) }
}
fn kind(s: &str) -> &str { &s[..3] }

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let all = args.iter().any(|a| a == "--all");
    let dir = &args[1];
    let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
    names.sort();
    for path in names {
        let text = std::fs::read_to_string(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let rows: Vec<(&str, String, String)> = vec![
            ("value", show(saphyr1::from_str::<Value>(&text)), show(saphyr3::from_str::<Value>(&text))),
            ("catalogs", show(saphyr1::from_str::<Option<Catalogs>>(&text)), show(saphyr3::from_str::<Option<Catalogs>>(&text))),
            ("ext", show(saphyr1::from_str::<Option<Ext>>(&text)), show(saphyr3::from_str::<Option<Ext>>(&text))),
            ("workspace", show(saphyr1::from_str::<Option<Workspace>>(&text)), show(saphyr3::from_str::<Option<Workspace>>(&text))),
            ("layout", show(saphyr1::from_str::<Layout>(&text)), show(saphyr3::from_str::<Layout>(&text))),
        ];
        for (target, old, new) in rows {
            if all || old != new {
                let tag = if kind(&old) != kind(&new) { "FLIP" } else if old != new { "DIFF" } else { "same" };
                println!("{tag} {name} [{target}]\n   1.3.0: {}\n   3.1.0: {}", old.chars().take(260).collect::<String>(), new.chars().take(260).collect::<String>());
            }
        }
    }
}

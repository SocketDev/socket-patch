// Appended to crates/socket-patch-core/src/crawlers/maven_crawler/settings_mirrors.rs (never committed):
// ZZ_SHAPES=<dir of mk.py> cargo test -p socket-patch-core --lib zz_probe_settings_shapes -- --nocapture
#[cfg(test)]
mod zz_probe {
    use super::*;

    #[test]
    fn zz_probe_settings_shapes() {
        let dir = std::env::var("ZZ_SHAPES").expect("ZZ_SHAPES");
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "xml"))
            .collect();
        files.sort();
        let lookup = |name: &str| match name {
            "user.home" => Some("/home/probe".to_string()),
            "env.PROBE_MIRROR_OF" => Some("*".to_string()),
            _ => None,
        };
        for file in files {
            let name = file.file_stem().unwrap().to_string_lossy().to_string();
            let line = match crate::utils::fs::read_regular_to_string_sync(&file) {
                Err(e) => format!("UNREAD {e}"),
                Ok(raw) => {
                    let found = parse_mirrors(&raw, "f", &lookup);
                    if found.is_empty() {
                        "none".to_string()
                    } else {
                        found
                            .iter()
                            .map(|m| {
                                format!(
                                    "{}|{}|{}",
                                    m.id,
                                    m.mirror_of,
                                    m.layouts.clone().unwrap_or_default()
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(" ; ")
                    }
                }
            };
            println!("ZZ\t{name}\t{line}");
        }
    }
}

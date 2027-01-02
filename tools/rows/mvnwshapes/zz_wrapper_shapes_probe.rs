// A scratch probe for the end of `crawlers/maven_selection/tests.rs` (never
// committed): the two readers of the Maven Wrapper's `distributionUrl`,
// `gradle_cache::wrapper_distribution_version(.., "maven")` and
// `declared_maven::wrapper_maven_version`, on every file under the directory
// `WRAPPER_SHAPES` names (one `<shape>.properties` each, as `shapes.sh`
// writes them). Run it with `--nocapture zz_probe_wrapper_shapes`.
#[test]
fn zz_probe_wrapper_shapes() {
    use crate::formats::maven::declared_maven::wrapper_maven_version;
    let Ok(dir) = std::env::var("WRAPPER_SHAPES") else {
        return;
    };
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "properties"))
        .collect();
    files.sort();
    for file in files {
        let bytes = std::fs::read(&file).unwrap();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let regex = crate::crawlers::gradle_cache::wrapper_distribution_version(&bytes, "maven");
        let lines = wrapper_maven_version(&text);
        let same = match (&regex, &lines) {
            (None, None) => true,
            (Some((a, b, c)), Some(v)) => {
                crate::formats::maven::declared_maven::release(v) == [*a, *b, *c]
            }
            _ => false,
        };
        println!(
            "SHAPE {} {:<28} properties-reader={:<20} line-reader={}",
            if same { "==" } else { "!=" },
            file.file_stem().unwrap().to_string_lossy(),
            format!("{regex:?}"),
            format!("{lines:?}")
        );
    }
}

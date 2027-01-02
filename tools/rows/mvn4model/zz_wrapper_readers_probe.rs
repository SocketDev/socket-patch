// A scratch probe for the end of `crawlers/maven_selection/tests.rs` (never
// committed): the two readers of the Maven Wrapper's `distributionUrl`,
// `gradle_cache::wrapper_distribution_version(.., "maven")` and
// `declared_maven::wrapper_maven_version`, on the same files. Run it with
// `--nocapture zz_probe_wrapper_readers`.
#[test]
fn zz_probe_wrapper_readers() {
    use crate::formats::maven::declared_maven::{release, wrapper_maven_version};
    let central = "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven";
    let rows: Vec<(&str, String)> = vec![
        ("the default line, 4.0.0", format!("distributionUrl={central}/4.0.0/apache-maven-4.0.0-bin.zip\n")),
        ("the default line, 3.9.11", format!("distributionUrl={central}/3.9.11/apache-maven-3.9.11-bin.zip\n")),
        ("a release candidate", format!("distributionUrl={central}/4.0.0-rc-7/apache-maven-4.0.0-rc-7-bin.zip\n")),
        ("an escaped colon", "distributionUrl=https\\://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/4.0.0/apache-maven-4.0.0-bin.zip\n".to_string()),
        ("spaces around =", format!("distributionUrl = {central}/4.0.0/apache-maven-4.0.0-bin.zip\n")),
        ("a colon separator", format!("distributionUrl: {central}/4.0.0/apache-maven-4.0.0-bin.zip\n")),
        ("CRLF", format!("wrapperVersion=3.3.2\r\ndistributionUrl={central}/4.0.0/apache-maven-4.0.0-bin.zip\r\n")),
        ("a tar.gz", format!("distributionUrl={central}/4.0.0/apache-maven-4.0.0-bin.tar.gz\n")),
        ("a continuation line", format!("distributionUrl=\\\n  {central}/4.0.0/apache-maven-4.0.0-bin.zip\n")),
        ("the key twice, 3 then 4", format!("distributionUrl={central}/3.9.11/apache-maven-3.9.11-bin.zip\ndistributionUrl={central}/4.0.0/apache-maven-4.0.0-bin.zip\n")),
        ("the key twice, 4 then 3", format!("distributionUrl={central}/4.0.0/apache-maven-4.0.0-bin.zip\ndistributionUrl={central}/3.9.11/apache-maven-3.9.11-bin.zip\n")),
        ("a mirror's own file name", "distributionUrl=https://nexus.example/dist/maven-4.0.0.zip\n".to_string()),
        ("no -bin", "distributionUrl=https://nexus.example/dist/apache-maven-4.0.0.zip\n".to_string()),
        ("a query string", format!("distributionUrl={central}/4.0.0/apache-maven-4.0.0-bin.zip?token=x\n")),
        ("mvnd 2 (a Maven 4)", "distributionUrl=https://dlcdn.apache.org/maven/mvnd/2.0.0-rc-3/maven-mvnd-2.0.0-rc-3-linux-amd64.zip\n".to_string()),
        ("a trailing space", format!("distributionUrl={central}/4.0.0/apache-maven-4.0.0-bin.zip \n")),
        ("a BOM", format!("\u{feff}distributionUrl={central}/4.0.0/apache-maven-4.0.0-bin.zip\n")),
    ];
    for (row, props) in rows {
        let regex = crate::crawlers::gradle_cache::wrapper_distribution_version(props.as_bytes(), "maven");
        let lines = wrapper_maven_version(&props);
        let (a, b) = (
            regex.is_some_and(|(major, _, _)| major >= 4),
            lines.as_deref().is_some_and(|v| release(v)[0] >= 4),
        );
        println!(
            "{} {row:<26} properties reader: {:<18} line reader: {:<14}",
            if a == b { "  " } else { "!=" },
            format!("{regex:?}"),
            format!("{lines:?}")
        );
    }
}

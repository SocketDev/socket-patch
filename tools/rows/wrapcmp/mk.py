#!/usr/bin/env python3
"""mk.py <repository> <new-dir>: a scratch cargo project that holds, copied
verbatim from the repository, the two readers of the Maven release a
`maven-wrapper.properties` pins: `declared_maven::wrapper_maven_version`
(with `release`) and `gradle_cache::wrapper_distribution_version` (with
`parse_properties`), and runs both over 24 `distributionUrl` spellings.
`cargo run -q` in <new-dir> prints one line per spelling and `DIFFER`
where the two disagree. Needs crates.io for `regex`."""
import os, re, sys
repo, out = sys.argv[1], sys.argv[2]
core = os.path.join(repo, "crates/socket-patch-core/src")
def fn(path, name):
    text = open(os.path.join(core, path)).read()
    m = re.search(r"^pub(?:\(crate\))? fn %s\b.*?^}\n" % name, text, re.S | re.M)
    assert m, name
    return m.group(0).replace("pub(crate) fn", "pub fn").replace("crate::formats::text::strip_bom_bytes", "strip_bom_bytes")
os.makedirs(os.path.join(out, "src"))
open(os.path.join(out, "Cargo.toml"), "w").write('[package]\nname = "wrapcmp"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\nregex = "1"\n\n[workspace]\n')
STD = "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven"
CASES = [
    ("the wrapper's default line", f"distributionUrl={STD}/3.9.9/apache-maven-3.9.9-bin.zip\n"),
    ("an escaped colon", "distributionUrl=https\\://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip\n"),
    ("a .tar.gz", f"distributionUrl={STD}/3.8.8/apache-maven-3.8.8-bin.tar.gz\n"),
    ("Maven 4 rc", f"distributionUrl={STD}/4.0.0-rc-5/apache-maven-4.0.0-rc-5-bin.zip\n"),
    ("Maven 4 beta", f"distributionUrl={STD}/4.0.0-beta-5/apache-maven-4.0.0-beta-5-bin.zip\n"),
    ("a snapshot", "distributionUrl=https://repository.apache.org/snapshots/apache-maven-4.1.0-SNAPSHOT-bin.zip\n"),
    ("two parts", f"distributionUrl={STD}/3.0/apache-maven-3.0-bin.zip\n"),
    ("spaces and a colon", f"distributionUrl : {STD}/3.9.2/apache-maven-3.9.2-bin.zip\r\n"),
    ("whitespace alone", f"distributionUrl {STD}/3.6.3/apache-maven-3.6.3-bin.zip\n"),
    ("a tab", f"distributionUrl\t{STD}/3.6.3/apache-maven-3.6.3-bin.zip\n"),
    ("leading spaces", f"   distributionUrl={STD}/3.9.9/apache-maven-3.9.9-bin.zip\n"),
    ("comments and other keys first", f"# Licensed\nwrapperVersion=3.3.2\ndistributionType=only-script\ndistributionUrl={STD}/3.9.9/apache-maven-3.9.9-bin.zip\n"),
    ("a BOM, then a comment", f"\ufeff# Licensed\ndistributionUrl={STD}/3.9.9/apache-maven-3.9.9-bin.zip\n"),
    ("a BOM on the key's line", f"\ufeffdistributionUrl={STD}/3.9.9/apache-maven-3.9.9-bin.zip\n"),
    ("the key twice", f"distributionUrl={STD}/3.8.8/apache-maven-3.8.8-bin.zip\ndistributionUrl={STD}/4.0.0/apache-maven-4.0.0-bin.zip\n"),
    ("a continuation line", f"distributionUrl={STD}/4.0.0/\\\n    apache-maven-4.0.0-bin.zip\n"),
    ("mvnd 1", "distributionUrl=https://archive.apache.org/dist/maven/mvnd/1.0.2/maven-mvnd-1.0.2-bin.zip\n"),
    ("mvnd 2", "distributionUrl=https://archive.apache.org/dist/maven/mvnd/2.0.0-rc-3/maven-mvnd-2.0.0-rc-3-bin.zip\n"),
    ("a mirror's own file name", "distributionUrl=https://nexus.corp.example/repository/tools/maven-3.9.9-bin.zip\n"),
    ("a mirror's renamed archive", "distributionUrl=https://nexus.corp.example/tools/apache-maven-4.0.0.zip\n"),
    ("a query string", f"distributionUrl={STD}/3.9.9/apache-maven-3.9.9-bin.zip?token=x\n"),
    ("trailing spaces", f"distributionUrl={STD}/3.9.9/apache-maven-3.9.9-bin.zip   \n"),
    ("the old takari URL", "distributionUrl=https://repo1.maven.org/maven2/org/apache/maven/apache-maven/3.5.0/apache-maven-3.5.0-bin.zip\n"),
    ("no key", "wrapperVersion=3.3.2\n"),
]
def lit(s): return '"' + "".join("\\u{%x}" % ord(c) if c in '"\\' or ord(c) < 32 or ord(c) > 126 else c for c in s) + '"'
main = "fn main() {\n    let cases: Vec<(&str, &str)> = vec![\n" + "".join(f"        ({lit(a)}, {lit(b)}),\n" for a, b in CASES) + """    ];
    let mut differ = 0;
    for (label, props) in &cases {
        let a = wrapper_maven_version(props).map(|v| release(&v));
        let b = wrapper_distribution_version(props.as_bytes(), "maven").map(|(x, y, z)| [x, y, z]);
        if a != b { differ += 1; }
        println!("{:<32} declared_maven: {:<18} gradle_cache: {:<18} {}", label, format!("{a:?}"), format!("{b:?}"), if a == b { "" } else { "DIFFER" });
    }
    println!("{} of {} differ", differ, cases.len());
}
"""
src = "use std::collections::HashMap;\npub fn strip_bom_bytes(bytes: &[u8]) -> &[u8] { bytes.strip_prefix(b\"\\xef\\xbb\\xbf\").unwrap_or(bytes) }\n"
src += fn("crawlers/gradle_cache.rs", "parse_properties") + fn("crawlers/gradle_cache.rs", "wrapper_distribution_version")
src += fn("formats/maven/declared_maven.rs", "wrapper_maven_version") + fn("formats/maven/declared_maven.rs", "release") + main
open(os.path.join(out, "src/main.rs"), "w").write(src)
print("cd", out, "&& cargo run -q")

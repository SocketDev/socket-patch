//! zz_purl.rs: copy to crates/socket-patch-cli/examples/ (never committed), then
//! `cargo build -p socket-patch-cli --example zz_purl`. Reads tab-separated lines on stdin and
//! answers each on stdout with what socket-patch's own purl handling says:
//!   match <spec> <purl>   policy::package_spec_matches (socket.yml, the selection filter, --package)
//!   key <a> <b>           PurlKey::new(a) == PurlKey::new(b)
//!   canon <purl>          purl_key::canonical_base_purl (the VEX product spelling)
//!   build <eco> <name> <version>   the crawlers' builders (maven: name is group:artifact)
use socket_patch_core::policy::package_spec_matches;
use socket_patch_core::utils::purl::{composer_purl, golang_purl, maven_purl, npm_purl, pypi_purl, simple_purl};
use socket_patch_core::utils::purl_key::{canonical_base_purl, PurlKey};
use std::io::{BufRead, Write};

fn main() {
    let stdin = std::io::stdin();
    let out = std::io::stdout();
    let mut out = out.lock();
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let f: Vec<&str> = line.split('\t').collect();
        let answer = match f.as_slice() {
            ["match", spec, purl] => package_spec_matches(spec, purl).to_string(),
            ["key", a, b] => (PurlKey::new(a) == PurlKey::new(b)).to_string(),
            ["canon", purl] => canonical_base_purl(purl),
            ["build", eco, name, version] => match *eco {
                "npm" => npm_purl(name, version),
                "pypi" => pypi_purl(name, version),
                "golang" => golang_purl(name, version),
                "composer" => composer_purl(name, version),
                "maven" => name.split_once(':').and_then(|(g, a)| maven_purl(g, a, version)),
                other => simple_purl(other, name, version),
            }
            .unwrap_or_else(|| "NONE".to_string()),
            _ => "BAD-LINE".to_string(),
        };
        writeln!(out, "{answer}").unwrap();
    }
}

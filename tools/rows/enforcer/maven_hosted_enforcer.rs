
    // ── scratch (never committed): Enforcer rules over a hosted pin ─────────
    /// One row per shape: `mvn validate` with `<dependencyConvergence/>`
    /// before the scan, the hosted scan, `mvn validate` after it, the
    /// rollback, `mvn validate` again. `ENFORCER_RULES` adds rules for a
    /// command-line `enforcer:enforce` (comma separated).
    #[test]
    #[ignore = "scratch: real Maven + Maven Central (enforcer plugin)"]
    fn scratch_enforcer_over_a_hosted_pin() {
        let Some(mvn) = Mvn::detect(SUITE) else {
            return;
        };
        let b = Bench::new();
        const ENFORCER: &str = "org.apache.maven.plugins:maven-enforcer-plugin:3.5.0";
        let rules = std::env::var("ENFORCER_CONFIG")
            .unwrap_or_else(|_| "<dependencyConvergence/>".to_string());
        let plugin = "  <build>\n    <plugins>\n      <plugin>\n        \
            <groupId>org.apache.maven.plugins</groupId>\n        \
            <artifactId>maven-enforcer-plugin</artifactId>\n        <version>3.5.0</version>\n        \
            <executions>\n          <execution>\n            <id>enforce</id>\n            \
            <goals><goal>enforce</goal></goals>\n            \
            <configuration><rules><dependencyConvergence/></rules></configuration>\n          \
            </execution>\n        </executions>\n      </plugin>\n    </plugins>\n  </build>\n"
            .replace("<dependencyConvergence/>", &rules);
        let plugin = plugin.as_str();
        let management = format!(
            "  <dependencyManagement>\n    <dependencies>\n{}    </dependencies>\n  \
             </dependencyManagement>\n",
            fixture::dependency(fixture::VICTIM, fixture::BASE, "")
        );
        let shapes: [(&str, Vec<(&str, &str)>, &str); 10] = [
            ("direct-alone", vec![(fixture::VICTIM, fixture::BASE)], ""),
            (
                "direct-then-path",
                vec![(fixture::VICTIM, fixture::BASE), ("lib-base", "1.0")],
                "",
            ),
            (
                "path-then-direct",
                vec![("lib-base", "1.0"), (fixture::VICTIM, fixture::BASE)],
                "",
            ),
            (
                "direct-and-deep-path",
                vec![(fixture::VICTIM, fixture::BASE), ("lib-deep", "1.0")],
                "",
            ),
            (
                "two-paths-no-direct",
                vec![("lib-base", "1.0"), ("lib-deep", "1.0")],
                "",
            ),
            (
                "managed-direct-and-path",
                vec![(fixture::VICTIM, ""), ("lib-base", "1.0")],
                management.as_str(),
            ),
            (
                "property-direct-and-path",
                vec![(fixture::VICTIM, "${victim.version}"), ("lib-base", "1.0")],
                "  <properties>\n    <victim.version>1.10.0</victim.version>\n  </properties>\n",
            ),
            (
                "reactor-module-direct-and-path",
                vec![(fixture::VICTIM, fixture::BASE), ("lib-base", "1.0")],
                "",
            ),
            (
                "direct-and-sibling",
                vec![(fixture::VICTIM, fixture::BASE), (fixture::SIBLING, fixture::BASE)],
                "",
            ),
            (
                "reactor-module-two-paths-no-direct",
                vec![("lib-base", "1.0"), ("lib-deep", "1.0")],
                "",
            ),
        ];
        let only = std::env::var("ENFORCER_SHAPES").unwrap_or_default();
        let extra_rules = std::env::var("ENFORCER_RULES").unwrap_or_default();
        let brief = |out: &std::process::Output| -> String {
            let text = dump(out);
            let lines: Vec<&str> = text
                .lines()
                .filter(|l| {
                    l.contains("BUILD ")
                        || l.contains("convergence")
                        || l.contains("Rule ")
                        || l.contains("victim")
                        || l.contains("Could not") || l.contains("RequireSameVersions") || l.contains("Entries with") || l.contains("Found entries")
                        || l.contains("upper bound")
                        || l.contains("Require upper")
                })
                .take(24)
                .collect();
            format!("exit {:?}\n      {}", out.status.code(), lines.join("\n      "))
        };
        for (name, deps, managed) in shapes {
            if !only.is_empty() && !only.split(',').any(|s| s == name) {
                continue;
            }
            let proj = b.root.join(name);
            std::fs::create_dir_all(&proj).unwrap();
            let deps: String = deps
                .iter()
                .map(|(a, v)| {
                    let d = fixture::dependency(a, if v.is_empty() { "0" } else { v }, "");
                    if v.is_empty() {
                        d.replace("      <version>0</version>\n", "")
                    } else {
                        d
                    }
                })
                .collect();
            let reactor = name.starts_with("reactor");
            // The pom that holds the declarations (and that the rows print).
            let wired = if reactor { proj.join("m").join("pom.xml") } else { proj.join("pom.xml") };
            if reactor {
                let root = fixture::reactor_root_pom(&["m"], &b.server)
                    .replace("</project>\n", &format!("{plugin}</project>\n"));
                std::fs::write(proj.join("pom.xml"), root).unwrap();
                std::fs::create_dir_all(proj.join("m")).unwrap();
                let module = fixture::module_pom("m", "lib-base", "1.0");
                let start = module.find("  <dependencies>").unwrap();
                std::fs::write(
                    &wired,
                    format!("{}  <dependencies>\n{deps}  </dependencies>\n</project>\n", &module[..start]),
                )
                .unwrap();
            } else {
                let pom = fixture::project_pom(Shape::Selected, &b.server);
                let start = pom.find("  <dependencies>").unwrap();
                let pom = format!(
                    "{}{managed}  <dependencies>\n{deps}  </dependencies>\n{plugin}</project>\n",
                    &pom[..start]
                );
                std::fs::write(&wired, &pom).unwrap();
            }
            let tree = |proj: &Path| -> String {
                let mut out = std::fs::read_to_string(proj.join("pom.xml")).unwrap();
                if reactor {
                    out.push_str(&std::fs::read_to_string(proj.join("m").join("pom.xml")).unwrap());
                }
                out
            };
            println!("\n=== {name}\n{}", deps.replace('\n', " ").split_whitespace().collect::<Vec<_>>().join(" "));

            // Warm the plugins and resolve what the scan reads.
            let goal = format!("{DEPENDENCY_PLUGIN}:copy-dependencies");
            let copy = |settings: &Path, out_rel: &str, extra: &[&str]| {
                let out_dir = format!("-DoutputDirectory={out_rel}");
                let mut args = vec![goal.as_str(), out_dir.as_str()];
                args.extend_from_slice(extra);
                mvn.run(&proj, &b.m2, settings, &args)
            };
            let warm = with_central_fallback(SUITE, "warm", &b.plain, |s, extra| copy(s, "target/before", extra));
            if !ok(&warm) {
                println!("  (the project does not resolve)\n{}", dump(&warm));
                return;
            }
            let validate = |settings: &Path, what: &str| {
                let out = with_central_fallback(SUITE, what, &b.plain, |s, extra| {
                    let s = if settings == b.plain.as_path() { s } else { settings };
                    let mut args = vec!["validate"];
                    args.extend_from_slice(extra);
                    mvn.run(&proj, &b.m2, s, &args)
                });
                println!("  {what}: mvn validate: {}", brief(&out));
                if !extra_rules.is_empty() {
                    let goal = format!("{ENFORCER}:enforce");
                    let rules = format!("-Denforcer.rules={extra_rules}");
                    let out = mvn.run(&proj, &b.m2, settings, &[&goal, &rules]);
                    println!("  {what}: enforce {extra_rules}: {}", brief(&out));
                }
            };
            validate(&b.plain, "before");

            let before_pom = tree(&proj);
            let (code, env, stderr) = b.scan(&proj);
            let codes: Vec<String> = env["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|w| w["code"].as_str().unwrap_or("?").to_string())
                .collect();
            println!(
                "  scan --mode hosted: exit {code:?}, summary {}, warnings {codes:?}{}",
                env["summary"],
                if code == Some(0) { String::new() } else { format!("\n{stderr}") }
            );
            let after_pom = tree(&proj);
            for line in after_pom.lines() {
                if !before_pom.lines().any(|l| l == line)
                    && (line.contains("version") || line.contains("dependencyManagement"))
                {
                    println!("    + {}", line.trim());
                }
            }
            validate(&b.mirrored, "after");
            let out = copy(&b.mirrored, "target/after", &[]);
            let jar_dir = wired.parent().unwrap().join("target/after");
            let mut jars: Vec<String> = std::fs::read_dir(&jar_dir)
                .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
                .unwrap_or_default();
            jars.sort();
            println!("  after: copy-dependencies exit {:?}, the build's jars: {jars:?}", out.status.code());

            if let Ok(keep) = std::env::var("PROBE_DIR") {
                let dst = PathBuf::from(keep).join(name);
                let _ = std::fs::remove_dir_all(&dst);
                std::fs::create_dir_all(&dst).unwrap();
                std::fs::write(dst.join("pom.before.xml"), &before_pom).unwrap();
                std::fs::write(dst.join("pom.after.xml"), &after_pom).unwrap();
                std::fs::write(dst.join("scan.json"), env.to_string()).unwrap();
            }

            if env["summary"]["applied"] == 1 {
                b.rollback(&proj);
                validate(&b.plain, "after rollback");
            }
        }
    }
}

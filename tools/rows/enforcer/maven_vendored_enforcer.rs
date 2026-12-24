
    // ── scratch (never committed): Enforcer rules over a vendored pin ───────
    /// The vendored twin of the hosted probe: `mvn validate` with
    /// `<dependencyConvergence/>` before `vendor`, after it and after the
    /// revert, for the shapes `ENFORCER_SHAPES` names (all when unset).
    #[test]
    #[ignore = "scratch: real Maven + Maven Central (enforcer plugin)"]
    fn scratch_enforcer_over_a_vendored_pin() {
        let Some(mvn) = Mvn::detect(SUITE) else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let root: PathBuf = tmp.path().canonicalize().unwrap();
        let m2 = root.join("m2");
        let settings = root.join("settings.xml");
        write_settings(&settings, &[]);
        let server = Server::start();
        fixture::publish(&server);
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
        let shapes: [(&str, Vec<(&str, &str)>); 6] = [
            ("direct-alone", vec![(fixture::VICTIM, fixture::BASE)]),
            (
                "direct-then-path",
                vec![(fixture::VICTIM, fixture::BASE), ("lib-base", "1.0")],
            ),
            (
                "two-paths-no-direct",
                vec![("lib-base", "1.0"), ("lib-deep", "1.0")],
            ),
            (
                "property-direct-and-path",
                vec![(fixture::VICTIM, "${victim.version}"), ("lib-base", "1.0")],
            ),
            (
                "direct-and-sibling",
                vec![(fixture::VICTIM, fixture::BASE), (fixture::SIBLING, fixture::BASE)],
            ),
            (
                "reactor-module-direct-and-path",
                vec![(fixture::VICTIM, fixture::BASE), ("lib-base", "1.0")],
            ),
        ];
        let only = std::env::var("ENFORCER_SHAPES").unwrap_or_default();
        let brief = |out: &std::process::Output| -> String {
            let text = dump(out);
            let lines: Vec<&str> = text
                .lines()
                .filter(|l| {
                    l.contains("BUILD ")
                        || l.contains("convergence")
                        || l.contains("Rule ")
                        || (l.contains("victim") && l.contains("ERROR"))
                        || l.contains("Could not") || l.contains("RequireSameVersions") || l.contains("Entries with") || l.contains("Found entries")
                })
                .take(16)
                .collect();
            format!("exit {:?}\n      {}", out.status.code(), lines.join("\n      "))
        };
        for (name, deps) in shapes {
            if !only.is_empty() && !only.split(',').any(|s| s == name) {
                continue;
            }
            let proj = root.join(name);
            std::fs::create_dir_all(&proj).unwrap();
            let deps: String = deps
                .iter()
                .map(|(a, v)| fixture::dependency(a, v, ""))
                .collect();
            let reactor = name.starts_with("reactor");
            let wired = if reactor { proj.join("m").join("pom.xml") } else { proj.join("pom.xml") };
            if reactor {
                let root_pom = fixture::reactor_root_pom(&["m"], &server)
                    .replace("</project>\n", &format!("{plugin}</project>\n"));
                std::fs::write(proj.join("pom.xml"), root_pom).unwrap();
                std::fs::create_dir_all(proj.join("m")).unwrap();
                let module = fixture::module_pom("m", "lib-base", "1.0");
                let start = module.find("  <dependencies>").unwrap();
                std::fs::write(
                    &wired,
                    format!("{}  <dependencies>\n{deps}  </dependencies>\n</project>\n", &module[..start]),
                )
                .unwrap();
            } else {
                let pom = fixture::project_pom(Shape::Selected, &server);
                let start = pom.find("  <dependencies>").unwrap();
                let properties = if name.starts_with("property") {
                    "  <properties>\n    <victim.version>1.10.0</victim.version>\n  </properties>\n"
                } else {
                    ""
                };
                std::fs::write(
                    &wired,
                    format!(
                        "{}{properties}  <dependencies>\n{deps}  </dependencies>\n{plugin}</project>\n",
                        &pom[..start]
                    ),
                )
                .unwrap();
            }
            let tree = |proj: &Path| -> String {
                let mut out = std::fs::read_to_string(proj.join("pom.xml")).unwrap();
                if reactor {
                    out.push_str(&std::fs::read_to_string(proj.join("m").join("pom.xml")).unwrap());
                }
                out
            };
            println!("\n=== {name}");
            let goal = format!("{DEPENDENCY_PLUGIN}:copy-dependencies");
            let copy = |out_rel: &str, s: &Path, extra: &[&str]| {
                let out_dir = format!("-DoutputDirectory={out_rel}");
                let mut args = vec![goal.as_str(), out_dir.as_str()];
                args.extend_from_slice(extra);
                mvn.run(&proj, &m2, s, &args)
            };
            let warm = with_central_fallback(SUITE, "warm", &settings, |s, extra| copy("target/before", s, extra));
            if !ok(&warm) {
                println!("  (the project does not resolve)\n{}", dump(&warm));
                return;
            }
            let validate = |what: &str| {
                let out = with_central_fallback(SUITE, what, &settings, |s, extra| {
                    let mut args = vec!["validate"];
                    args.extend_from_slice(extra);
                    mvn.run(&proj, &m2, s, &args)
                });
                println!("  {what}: mvn validate: {}", brief(&out));
            };
            validate("before");
            stage(&proj);
            let before_pom = tree(&proj);
            let (code, env, stderr) = socket(
                &proj,
                &m2,
                &["vendor", "--json", "--offline", "--cwd", proj.to_str().unwrap()],
            );
            let codes: Vec<String> = env["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|w| w["code"].as_str().unwrap_or("?").to_string())
                .collect();
            println!(
                "  vendor --offline: exit {code:?}, applied {}, skipped {}, failed {}, warnings {codes:?}{}",
                env["summary"]["applied"],
                env["summary"]["skipped"],
                env["summary"]["failed"],
                if code == Some(0) { String::new() } else { format!("\n{env}\n{stderr}") }
            );
            let after_pom = tree(&proj);
            for line in after_pom.lines() {
                if !before_pom.lines().any(|l| l == line)
                    && (line.contains("version") || line.contains("dependencyManagement"))
                {
                    println!("    + {}", line.trim());
                }
            }
            validate("after");
            let out = copy("target/after", &settings, &[]);
            let mut jars: Vec<String> = std::fs::read_dir(wired.parent().unwrap().join("target/after"))
                .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
                .unwrap_or_default();
            jars.sort();
            println!("  after: copy-dependencies exit {:?}, the build's jars: {jars:?}", out.status.code());
            let (code, _env, _stderr) = socket(
                &proj,
                &m2,
                &["vendor", "--revert", "--json", "--cwd", proj.to_str().unwrap()],
            );
            println!("  vendor --revert: exit {code:?}");
            validate("after the revert");
        }
    }

// SCRATCH (never committed): what an sbt build publishes after `vendor`, and what `rollback` says.
// For the end of crates/socket-patch-cli/tests/e2e_sbt_vendor_build.rs. SCRATCH_VARIANT: unset (the
// declared dependency), transitive, remedy (pomPostProcess in build.sbt), rollback (#3045's note).

fn scratch_pom_summary(pom: &str) -> String {
    let mut out = String::new();
    for block in ["dependencies", "repositories"] {
        let (open, close) = (format!("<{block}>"), format!("</{block}>"));
        match (pom.find(&open), pom.find(&close)) {
            (Some(a), Some(b)) => {
                let text: String = pom[a..b + close.len()]
                    .lines()
                    .map(str::trim)
                    .collect::<Vec<_>>()
                    .join("");
                out.push_str(&format!("    {text}\n"));
            }
            _ => out.push_str(&format!("    (no <{block}>)\n")),
        }
    }
    out
}

fn scratch_find(dir: &Path, suffix: &str, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            scratch_find(&p, suffix, out);
        } else if p.to_string_lossy().ends_with(suffix) {
            out.push(p);
        }
    }
}

fn scratch_run(ctx: &Ctx, dir: &Path, extra: &[&str], cmds: &[&str]) -> std::process::Output {
    let out = ctx.sbt.run(dir, &ctx.home, extra, cmds);
    println!("  $ sbt {} (in {}) -> exit {:?}", cmds.join(" "), dir.file_name().unwrap().to_string_lossy(), out.status.code());
    if !ok(&out) {
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        for l in text.lines().filter(|l| l.contains("[error]") || l.contains("socket-patch")).take(14) {
            println!("    {l}");
        }
    }
    out
}

fn scratch_publication(ctx: &Ctx, label: &str) {
    println!("== {label}");
    let _ = std::fs::remove_dir_all(ctx.proj.join("target"));
    let _ = std::fs::remove_dir_all(ctx.home.root.join(".m2/repository/com/example"));
    let _ = std::fs::remove_dir_all(ctx.home.ivy_home().join("local"));
    scratch_run(ctx, &ctx.proj, &[], &["makePom"]);
    let mut poms = Vec::new();
    scratch_find(&ctx.proj.join("target"), ".pom", &mut poms);
    for p in &poms {
        println!("  makePom: {}", p.strip_prefix(&ctx.root).unwrap().display());
        print!("{}", scratch_pom_summary(&std::fs::read_to_string(p).unwrap()));
    }
    scratch_run(ctx, &ctx.proj, &[], &["publishM2"]);
    let mut m2 = Vec::new();
    scratch_find(&ctx.home.root.join(".m2/repository/com/example"), ".pom", &mut m2);
    for p in &m2 {
        println!("  publishM2: {}", p.strip_prefix(&ctx.root).unwrap().display());
        print!("{}", scratch_pom_summary(&std::fs::read_to_string(p).unwrap()));
    }
    scratch_run(ctx, &ctx.proj, &[], &["publishLocal"]);
    let mut ivys = Vec::new();
    scratch_find(&ctx.home.ivy_home().join("local"), "ivy.xml", &mut ivys);
    for p in &ivys {
        println!("  publishLocal: {}", p.strip_prefix(&ctx.root).unwrap().display());
        for l in std::fs::read_to_string(p).unwrap().lines().filter(|l| l.contains("<dependency ") || l.contains("<override ")) {
            println!("    {}", l.trim());
        }
    }
}

fn scratch_consumer(ctx: &Ctx, label: &str) {
    // A second build that takes com.example:lib:1.0.0 from mavenLocal, with the
    // library's checkout moved away (another machine has no such directory).
    let consumer = ctx.root.join("consumer");
    let _ = std::fs::remove_dir_all(&consumer);
    write_build(&consumer, &ctx.sbt.version, &["\"com.example\" % \"lib\" % \"1.0.0\""], &[]);
    let mut b = std::fs::read_to_string(consumer.join("build.sbt")).unwrap();
    b.push_str("resolvers += Resolver.mavenLocal\n");
    std::fs::write(consumer.join("build.sbt"), b).unwrap();
    let gone = ctx.root.join("proj-moved-away");
    std::fs::rename(&ctx.proj, &gone).unwrap();
    // ivy-local precedes mavenLocal and publishLocal's ivy.xml keeps the declared version:
    // the consumer reads the Maven publication alone.
    let _ = std::fs::remove_dir_all(ctx.home.ivy_home().join("local"));
    println!("== consumer, {label}");
    let out = scratch_run(ctx, &consumer, &[], &["update", &ctx.sbt.classpath_command(None)]);
    if ok(&out) {
        let cp = Sbt::classpath(&out, &consumer, &ctx.home);
        let names: Vec<String> = cp.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        println!("    classpath: {names:?}");
    }
    std::fs::rename(&gone, &ctx.proj).unwrap();
}

#[test]
#[ignore = "scratch"]
fn sbt_vendor_scratch_publish() {
    let variant = std::env::var("SCRATCH_VARIANT").unwrap_or_default();
    let patch = if variant == "transitive" { (LANG3, LANG3_UUID) } else { (TEXT, TEXT_UUID) };
    let Some(ctx) = setup("sbt_vendor_scratch_publish", "", &[], &[patch]) else {
        return;
    };
    let mut b = std::fs::read_to_string(ctx.proj.join("build.sbt")).unwrap();
    b.push_str("organization := \"com.example\"\nname := \"lib\"\nversion := \"1.0.0\"\n");
    if variant == "norepo" {
        b.push_str("pomIncludeRepository := { _ => false }\n");
    }
    std::fs::write(ctx.proj.join("build.sbt"), b).unwrap();
    println!("sbt {} variant={variant:?}", ctx.sbt.version);
    scratch_publication(&ctx, "before the scan");
    scratch_consumer(&ctx, "the library published before the scan");
    let env = ctx.ok(&["vendor"]);
    println!("== vendor: applied={} warnings={}", env["summary"]["applied"], env["warnings"]);
    let codes: Vec<String> = env["warnings"].as_array().map(|a| a.iter().map(|w| w["code"].to_string()).collect()).unwrap_or_default();
    println!("   warning codes: {codes:?}");
    scratch_publication(&ctx, "after the scan");
    scratch_consumer(&ctx, "the library published after the scan");
    if variant == "rollback" {
        // #3045's question on sbt: what `rollback` says about installed trees, and what the
        // next build resolves with no install in between.
        let (code, env) = ctx.socket(&ctx.proj, &["rollback"]);
        println!("== rollback: exit {code:?}");
        for w in env["warnings"].as_array().into_iter().flatten() {
            println!("   warning: {} | {}", w["code"], w["message"].as_str().or(w["detail"].as_str()).unwrap_or(""));
        }
        println!("   envelope: {}", env.to_string().chars().take(1500).collect::<String>());
        println!("   socket-patch-vendor.sbt exists: {}", ctx.proj.join(VENDORED_FILE).exists());
        let cp = ctx.classpath(&ctx.proj, true);
        let names: Vec<String> = cp.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        println!("   the next `sbt update` (offline): {names:?}");
        ctx.assert_resolves(&cp, TEXT, None);
        let mut hits = Vec::new();
        scratch_find(&ctx.home.root, &format!("-socket.{}.jar", hex8(TEXT_UUID)), &mut hits);
        scratch_find(&ctx.proj, &format!("-socket.{}.jar", hex8(TEXT_UUID)), &mut hits);
        println!("   suffixed jars left under the home or the project: {}", hits.len());
    }
    if variant == "remedy" {
        // A build-side remedy: write the upstream version back into the pom sbt generates.
        let mut b = std::fs::read_to_string(ctx.proj.join("build.sbt")).unwrap();
        b.push_str(SCRATCH_REMEDY);
        std::fs::write(ctx.proj.join("build.sbt"), b).unwrap();
        scratch_publication(&ctx, "after the scan, with pomPostProcess in build.sbt");
        scratch_consumer(&ctx, "the library published after the scan, with pomPostProcess");
        let cp = ctx.classpath(&ctx.proj, false);
        ctx.assert_resolves(&cp, TEXT, Some(TEXT_UUID));
        println!("   the library's own build still resolves the patched jar");
        let (code, env) = ctx.socket(&ctx.proj, &["vendor", "--check"]);
        println!("   vendor --check: exit {code:?} status={}", env["status"]);
    }
}

const SCRATCH_REMEDY: &str = r#"
pomPostProcess := { (node: scala.xml.Node) =>
  new scala.xml.transform.RuleTransformer(new scala.xml.transform.RewriteRule {
    override def transform(n: scala.xml.Node): Seq[scala.xml.Node] = n match {
      case e: scala.xml.Elem if e.label == "version" && e.text.contains("-socket.") =>
        e.copy(child = Seq(scala.xml.Text(e.text.substring(0, e.text.lastIndexOf("-socket.")))))
      case other => other
    }
  }).transform(node).head
}
"#;

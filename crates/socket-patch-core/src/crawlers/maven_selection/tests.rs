use super::*;

const G: &str = "org.x";
const A: &str = "victim";

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

fn dep(g: &str, a: &str, v: Option<&str>, extra: &str) -> String {
    let v = v.map_or(String::new(), |v| format!("<version>{v}</version>"));
    format!("<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId>{v}{extra}</dependency>")
}

/// `org.x:<a>:<v>`.
fn x(a: &str, v: &str) -> String {
    dep(G, a, Some(v), "")
}

fn pom(g: &str, a: &str, v: &str, body: &str) -> String {
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>{g}</groupId>\
         <artifactId>{a}</artifactId><version>{v}</version>{body}</project>"
    )
}

fn deps(list: &[String]) -> String {
    format!("<dependencies>{}</dependencies>", list.concat())
}

fn managed(list: &[String]) -> String {
    format!(
        "<dependencyManagement><dependencies>{}</dependencies></dependencyManagement>",
        list.concat()
    )
}

/// Cache `org.x:<a>:<v>` in `repo` with `body` as its pom's extra content.
fn cache(repo: &Path, a: &str, v: &str, body: &str) {
    write(
        repo,
        &format!("org/x/{a}/{v}/{a}-{v}.pom"),
        &pom(G, a, v, body),
    );
}

/// The versions the repository's metadata lists for `org.x:<a>`.
fn list(repo: &Path, a: &str, versions: &[&str]) {
    write(
        repo,
        &format!("org/x/{a}/maven-metadata-central.xml"),
        &metadata(a, versions),
    );
}

fn metadata(a: &str, versions: &[&str]) -> String {
    let versions: String = versions
        .iter()
        .map(|v| format!("<version>{v}</version>"))
        .collect();
    format!(
        "<metadata><groupId>{G}</groupId><artifactId>{a}</artifactId><versioning>\
         <versions>{versions}</versions></versioning></metadata>"
    )
}

struct Fixture {
    _dir: tempfile::TempDir,
    cwd: PathBuf,
    repo: PathBuf,
    /// This fixture's own kept answer, which no other test's selection
    /// replaces: every [`Fixture::select`] but the first is one a stale
    /// answer would fail.
    kept: std::cell::RefCell<Option<Kept>>,
}

impl Fixture {
    fn new() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let (cwd, repo) = (dir.path().join("p"), dir.path().join("m2"));
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&repo).unwrap();
        Fixture {
            _dir: dir,
            cwd,
            repo,
            kept: Default::default(),
        }
    }

    /// The single-module project `com.example:app:1` with `body`.
    fn app(&self, body: &str) -> &Fixture {
        write(&self.cwd, "pom.xml", &pom("com.example", "app", "1", body));
        self
    }

    fn cache(&self, a: &str, v: &str, list: &[String]) -> &Fixture {
        cache(&self.repo, a, v, &deps(list));
        self
    }

    fn select(&self) -> MavenSelection {
        Kept::or_read(&mut self.kept.borrow_mut(), &self.cwd, &self.repo)
    }

    /// The verdict of the root module on the victim at `base`.
    fn verdict(&self, base: &str) -> Verdict {
        self.select().verdict("pom.xml", G, A, base)
    }
}

fn other(version: &str) -> Verdict {
    Verdict::Other(version.to_string())
}

fn undetermined(verdict: &Verdict) -> &str {
    match verdict {
        Verdict::Undetermined(why) => why,
        other => panic!("expected an undetermined verdict, got {other:?}"),
    }
}

/// The table's V1 and V2: the nearer declaration wins, older or newer.
#[test]
fn the_nearest_declaration_wins_whatever_its_version() {
    for nearer in ["2.9.10", "2.6.0"] {
        let f = Fixture::new();
        f.app(&deps(&[x("lib-x", "1.0"), x("lib-y", "1.0")]))
            .cache("lib-x", "1.0", &[x(A, nearer)])
            .cache("lib-y", "1.0", &[x("lib-a", "1.0")])
            .cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
            .cache(A, nearer, &[])
            .cache(A, "2.7.9.2", &[]);
        assert_eq!(f.verdict("2.7.9.2"), other(nearer));
        assert_eq!(f.verdict(nearer), Verdict::Selected);
        assert_eq!(
            f.select().standing(G, A, "2.7.9.2"),
            Standing::NotSelected(vec![nearer.to_string()])
        );
    }
}

#[test]
fn the_first_declaration_wins_a_tie() {
    for (first, second, wins) in [("lib-x", "lib-a", "2.9.10"), ("lib-a", "lib-x", "2.7.9.2")] {
        let f = Fixture::new();
        f.app(&deps(&[x(first, "1.0"), x(second, "1.0")]))
            .cache("lib-x", "1.0", &[x(A, "2.9.10")])
            .cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
            .cache(A, "2.9.10", &[])
            .cache(A, "2.7.9.2", &[]);
        assert_eq!(f.verdict(wins), Verdict::Selected, "{first} first");
    }
}

/// The table's V4: a direct declaration is the nearest there is, and
/// management does not override it.
#[test]
fn a_direct_declaration_beats_management_and_transitives() {
    let f = Fixture::new();
    f.app(&format!(
        "{}{}",
        managed(&[x(A, "2.8.0")]),
        deps(&[x("lib-a", "1.0"), x(A, "2.9.10")])
    ))
    .cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
    .cache(A, "2.9.10", &[])
    .cache(A, "2.7.9.2", &[]);
    assert_eq!(f.verdict("2.9.10"), Verdict::Selected);
    assert_eq!(f.verdict("2.7.9.2"), other("2.9.10"));
}

#[test]
fn management_sets_a_versionless_declaration_and_every_transitive() {
    // The module's own management.
    let f = Fixture::new();
    f.app(&format!(
        "{}{}",
        managed(&[x(A, "2.9.10")]),
        deps(&[x("lib-a", "1.0")])
    ))
    .cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
    .cache(A, "2.9.10", &[]);
    assert_eq!(f.verdict("2.7.9.2"), other("2.9.10"));

    // A version-less direct declaration.
    let f = Fixture::new();
    f.app(&format!(
        "{}{}",
        managed(&[x(A, "2.7.9.2")]),
        deps(&[dep(G, A, None, "")])
    ))
    .cache(A, "2.7.9.2", &[]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);

    // An imported BOM, and a parent from the repository; the parent's own
    // entry beats the import.
    let f = Fixture::new();
    write(
        &f.cwd,
        "pom.xml",
        &format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>{G}</groupId>\
             <artifactId>corp-parent</artifactId><version>3</version><relativePath/></parent>\
             <artifactId>app</artifactId>{}{}</project>",
            managed(&[dep(
                G,
                "bom",
                Some("1"),
                "<type>pom</type><scope>import</scope>"
            )]),
            deps(&[x("lib-a", "1.0"), x("lib-b", "1.0")])
        ),
    );
    cache(&f.repo, "corp-parent", "3", &managed(&[x(A, "2.9.10")]));
    cache(
        &f.repo,
        "bom",
        "1",
        &managed(&[x(A, "2.8.0"), x("other", "5")]),
    );
    f.cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
        .cache("lib-b", "1.0", &[x("other", "4")])
        .cache(A, "2.9.10", &[])
        .cache("other", "5", &[]);
    let selection = f.select();
    assert_eq!(
        selection.verdict("pom.xml", G, A, "2.7.9.2"),
        other("2.9.10")
    );
    assert_eq!(
        selection.verdict("pom.xml", G, "other", "5"),
        Verdict::Selected
    );
}

/// The table's V6: what an `<exclusion>` removes is not a declaration.
#[test]
fn an_excluded_declaration_does_not_count() {
    for exclusion in [
        format!("<exclusion><groupId>{G}</groupId><artifactId>{A}</artifactId></exclusion>"),
        "<exclusion><groupId>*</groupId><artifactId>*</artifactId></exclusion>".to_string(),
    ] {
        let excluded = dep(
            G,
            "lib-y",
            Some("1.0"),
            &format!("<exclusions>{exclusion}</exclusions>"),
        );
        // Another path still brings the artifact in, deeper.
        let f = Fixture::new();
        f.app(&deps(&[excluded.clone(), x("lib-w", "1.0")]))
            .cache("lib-y", "1.0", &[x(A, "2.7.9.2")])
            .cache("lib-w", "1.0", &[x("lib-x", "1.0")])
            .cache("lib-x", "1.0", &[x(A, "2.9.10")])
            .cache(A, "2.9.10", &[])
            .cache(A, "2.7.9.2", &[]);
        assert_eq!(f.verdict("2.7.9.2"), other("2.9.10"));

        // No other path: the module does not resolve it at all.
        let f = Fixture::new();
        f.app(&deps(&[excluded]))
            .cache("lib-y", "1.0", &[x(A, "2.7.9.2")]);
        assert_eq!(f.verdict("2.7.9.2"), Verdict::Absent);
        assert_eq!(
            f.select().standing(G, A, "2.7.9.2"),
            Standing::NotSelected(Vec::new())
        );
    }
}

#[test]
fn an_exclusion_holds_for_everything_below_its_declaration() {
    let f = Fixture::new();
    f.app(&deps(&[dep(
        G,
        "lib-y",
        Some("1.0"),
        &format!(
            "<exclusions><exclusion><groupId>{G}</groupId><artifactId>{A}</artifactId>\
             </exclusion></exclusions>"
        ),
    )]))
    .cache("lib-y", "1.0", &[x("lib-a", "1.0")])
    .cache("lib-a", "1.0", &[x("lib-b", "1.0"), x(A, "2.7.9.2")])
    .cache("lib-b", "1.0", &[x(A, "2.7.9.2")]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Absent);
}

#[test]
fn optional_test_and_provided_transitives_are_not_followed() {
    for extra in [
        "<optional>true</optional>",
        "<scope>test</scope>",
        "<scope>provided</scope>",
    ] {
        let f = Fixture::new();
        f.app(&deps(&[x("lib-a", "1.0")])).cache(
            "lib-a",
            "1.0",
            &[dep(G, A, Some("2.7.9.2"), extra)],
        );
        assert_eq!(f.verdict("2.7.9.2"), Verdict::Absent, "{extra}");

        // The module's own declaration of any scope is resolved.
        let f = Fixture::new();
        f.app(&deps(&[dep(G, A, Some("2.7.9.2"), extra)]))
            .cache(A, "2.7.9.2", &[]);
        assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected, "{extra}");
    }
    // A scope the artifact's own management gives a version-less
    // declaration counts too.
    let f = Fixture::new();
    f.app(&deps(&[x("lib-a", "1.0")]));
    cache(
        &f.repo,
        "lib-a",
        "1.0",
        &format!(
            "{}{}",
            managed(&[dep(G, A, Some("2.7.9.2"), "<scope>test</scope>")]),
            deps(&[dep(G, A, None, "")])
        ),
    );
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Absent);
}

/// What a losing version depends on is not part of the graph: `lib-c`
/// 1.0 sits nearer, but under the `lib-b` version that lost.
#[test]
fn what_a_losing_version_depends_on_leaves_the_graph() {
    let f = Fixture::new();
    f.app(&deps(&[
        x("lib-a", "1.0"),
        x("lib-b", "2.0"),
        x("lib-e", "1.0"),
    ]))
    .cache("lib-a", "1.0", &[x("lib-b", "1.0")])
    .cache("lib-b", "1.0", &[x(A, "2.7.9.2")])
    .cache("lib-b", "2.0", &[])
    .cache("lib-e", "1.0", &[x("lib-f", "1.0")])
    .cache("lib-f", "1.0", &[x("lib-g", "1.0")])
    .cache("lib-g", "1.0", &[x(A, "2.9.10")])
    .cache(A, "2.9.10", &[])
    .cache(A, "2.7.9.2", &[]);
    assert_eq!(f.verdict("2.7.9.2"), other("2.9.10"));
    assert_eq!(f.verdict("2.9.10"), Verdict::Selected);
}

/// The table's V7: a range selects the highest version in it the cached
/// metadata lists, whatever else the local repository holds.
#[test]
fn a_range_selects_the_highest_listed_version_in_it() {
    let f = Fixture::new();
    f.app(&deps(&[x("lib-r", "1.0")]))
        .cache("lib-r", "1.0", &[x(A, "[2.9.0,2.9.10]")])
        .cache(A, "2.7.9.2", &[])
        .cache(A, "2.9.0", &[])
        .cache(A, "2.9.10", &[]);
    // No metadata: the range cannot be resolved.
    undetermined(&f.verdict("2.7.9.2"));
    list(&f.repo, A, &["2.7.9.2", "2.9.0", "2.9.10", "2.10.0"]);
    assert_eq!(f.verdict("2.7.9.2"), other("2.9.10"));
    assert_eq!(f.verdict("2.9.0"), other("2.9.10"));
    // A pin of the selected version would freeze the range: never certain.
    assert!(undetermined(&f.verdict("2.9.10")).contains("version range"));
}

#[test]
fn an_exact_requirement_is_one_version() {
    let f = Fixture::new();
    f.app(&deps(&[x("lib-r", "1.0")]))
        .cache("lib-r", "1.0", &[x(A, "[2.7.9.2]")])
        .cache(A, "2.7.9.2", &[]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);
}

/// A range is a hard requirement: the nearer plain version outside it
/// gives way to the nearest version every range admits.
#[test]
fn a_range_overrules_a_nearer_version_outside_it() {
    let f = Fixture::new();
    f.app(&deps(&[x("lib-a", "1.0"), x("lib-y", "1.0")]))
        .cache("lib-a", "1.0", &[x(A, "1.0")])
        .cache("lib-y", "1.0", &[x("lib-r", "1.0")])
        .cache("lib-r", "1.0", &[x(A, "[2.0,3.0)")])
        .cache(A, "1.0", &[])
        .cache(A, "2.5", &[]);
    list(&f.repo, A, &["1.0", "2.5", "3.0"]);
    assert_eq!(f.verdict("1.0"), other("2.5"));

    // Two ranges with nothing in common: Maven fails the build.
    let f = Fixture::new();
    f.app(&deps(&[x("lib-a", "1.0"), x("lib-r", "1.0")]))
        .cache("lib-a", "1.0", &[x(A, "[1.0]")])
        .cache("lib-r", "1.0", &[x(A, "[2.0,3.0)")])
        .cache(A, "1.0", &[])
        .cache(A, "2.5", &[]);
    list(&f.repo, A, &["1.0", "2.5"]);
    undetermined(&f.verdict("1.0"));
}

/// A range is a hard requirement at any depth, so one the model cannot
/// resolve (here its only version list is a mirror's) leaves a nearer plain
/// version undetermined: Maven may select a version inside the range.
#[test]
fn an_unresolved_deeper_range_leaves_a_nearer_version_undetermined() {
    let f = Fixture::new();
    f.app(&deps(&[x("lib-a", "1.0"), x("lib-y", "1.0")]))
        .cache("lib-a", "1.0", &[x(A, "1.0")])
        .cache("lib-y", "1.0", &[x("lib-r", "1.0")])
        .cache("lib-r", "1.0", &[x(A, "[2.0,3.0)")])
        .cache(A, "1.0", &[])
        .cache(A, "2.5", &[]);
    write(
        &f.repo,
        &format!("org/x/{A}/maven-metadata-nexus.xml"),
        &metadata(A, &["1.0", "2.5", "3.0"]),
    );
    let why = f.verdict("1.0");
    assert!(undetermined(&why).contains("[2.0,3.0)"), "{why:?}");

    // The same deeper declaration at a plain version loses to the nearer one.
    let f = Fixture::new();
    f.app(&deps(&[x("lib-a", "1.0"), x("lib-y", "1.0")]))
        .cache("lib-a", "1.0", &[x(A, "1.0")])
        .cache("lib-y", "1.0", &[x("lib-r", "1.0")])
        .cache("lib-r", "1.0", &[x(A, "2.5")])
        .cache(A, "1.0", &[])
        .cache(A, "2.5", &[]);
    assert_eq!(f.verdict("1.0"), Verdict::Selected);
}

/// The table's V5 for a project that was never resolved. A pom missing
/// from the local repository leaves everything at its depth or deeper
/// undetermined. Nearer than that the module still answers which other
/// version it selects, but never that it selects the base version: what
/// the missing pom depends on is not known, and a version range among it
/// would overrule a nearer version.
#[test]
fn a_missing_pom_leaves_no_base_version_selected() {
    let f = Fixture::new();
    f.app(&deps(&[
        x("lib-x", "1.0"),
        x("never-resolved", "1.0"),
        x("direct", "1.0"),
    ]))
    .cache("lib-x", "1.0", &[x(A, "2.9.10")])
    .cache(A, "2.9.10", &[])
    .cache("direct", "1.0", &[]);
    let names_the_pom = |verdict: Verdict| {
        assert!(
            undetermined(&verdict).contains("never-resolved"),
            "names the missing pom: {verdict:?}"
        );
    };
    names_the_pom(f.verdict("2.9.10"));
    let selection = f.select();
    // Declared by the module itself, nearer than the missing pom.
    names_the_pom(selection.verdict("pom.xml", G, "direct", "1.0"));
    assert_eq!(
        selection.verdict("pom.xml", G, "direct", "0.9"),
        other("1.0")
    );
    assert_eq!(
        selection.standing(G, "direct", "0.9"),
        Standing::NotSelected(vec!["1.0".to_string()])
    );
    names_the_pom(selection.verdict("pom.xml", G, "absent", "1.0"));
    assert!(matches!(
        selection.standing(G, A, "2.7.9.2"),
        Standing::Undetermined(_)
    ));
}

/// The downgrade a missing pom could hide. The nearest declaration of the
/// artifact is 1.0, two levels down. `lib-r`, three levels down, is not in
/// the local repository; were it to require `[2.0,3.0)`, Maven would
/// select 2.5 and a pin of 1.0 would move the build.
#[test]
fn a_pom_missing_below_the_winner_leaves_it_undetermined() {
    let graph = |f: &Fixture| {
        f.app(&deps(&[x("lib-a", "1.0"), x("lib-y", "1.0")]))
            .cache("lib-a", "1.0", &[x(A, "1.0")])
            .cache("lib-y", "1.0", &[x("lib-r", "1.0")])
            .cache(A, "1.0", &[]);
    };
    let f = Fixture::new();
    graph(&f);
    let why = f.verdict("1.0");
    assert!(
        undetermined(&why).contains("lib-r"),
        "names the missing pom: {why:?}"
    );
    assert!(
        undetermined_detail(G, A, "1.0", undetermined(&why)).contains("dependency:resolve"),
        "resolving the project is the remedy"
    );
    // A patch of another version still learns what the build selects.
    assert_eq!(f.verdict("0.9"), other("1.0"));

    // With the pom there the answer is certain, whichever way it goes.
    let f = Fixture::new();
    graph(&f);
    f.cache("lib-r", "1.0", &[]);
    assert_eq!(f.verdict("1.0"), Verdict::Selected);

    let f = Fixture::new();
    graph(&f);
    f.cache("lib-r", "1.0", &[x(A, "[2.0,3.0)")])
        .cache(A, "2.5", &[]);
    list(&f.repo, A, &["1.0", "2.5"]);
    assert_eq!(f.verdict("1.0"), other("2.5"));

    // A version that loses mediation takes what it depends on out of the
    // graph, so its missing pom casts no doubt.
    let f = Fixture::new();
    f.app(&deps(&[x(A, "1.0"), x("lib-a", "1.0")]))
        .cache("lib-a", "1.0", &[x(A, "2.5")])
        .cache(A, "1.0", &[]);
    assert_eq!(f.verdict("1.0"), Verdict::Selected);
}

/// Each other file a resolved project has in the local repository, missing
/// where it leaves unread only what is deeper than the victim's nearest
/// declaration: a parent pom, an imported BOM, the version list of a range.
#[test]
fn each_file_the_local_repository_lacks_holds_the_base_version_back() {
    // `lib-t` is two levels down, as the victim is, with `body` in its
    // pom: what it brings in is three levels down.
    let graph = |f: &Fixture, body: &str| {
        f.app(&deps(&[x("lib-a", "1.0"), x("lib-y", "1.0")]))
            .cache("lib-a", "1.0", &[x(A, "1.0")])
            .cache("lib-y", "1.0", &[x("lib-t", "1.0")])
            .cache(A, "1.0", &[])
            .cache("leaf", "1.0", &[]);
        cache(&f.repo, "lib-t", "1.0", body);
    };
    let held_back_by = |f: &Fixture, what: &str| {
        let why = f.verdict("1.0");
        assert!(undetermined(&why).contains(what), "{why:?}");
        assert!(
            undetermined_detail(G, A, "1.0", undetermined(&why)).contains("dependency:resolve"),
            "resolving the project is the remedy: {why:?}"
        );
        assert_eq!(f.verdict("0.9"), other("1.0"));
    };

    // A parent pom. A second cause in the same pom, a coordinate through
    // a property the parent would define, does not hide it.
    let parent = format!(
        "<parent><groupId>{G}</groupId><artifactId>t-parent</artifactId>\
         <version>1</version></parent>"
    );
    let with_parent = format!("{parent}{}", deps(&[x("leaf_${series}", "1.0")]));
    let f = Fixture::new();
    graph(&f, &with_parent);
    held_back_by(&f, "t-parent");
    // Every answer of the module names the missing parent, the remedy
    // that works, and not the undefined property it leaves behind.
    let absent = f.select().verdict("pom.xml", G, "absent", "1.0");
    assert!(undetermined(&absent).contains("t-parent"), "{absent:?}");
    let f = Fixture::new();
    graph(&f, &with_parent);
    cache(
        &f.repo,
        "t-parent",
        "1",
        "<packaging>pom</packaging><properties><series>2</series></properties>",
    );
    f.cache("leaf_2", "1.0", &[]);
    assert_eq!(f.verdict("1.0"), Verdict::Selected);

    // An imported BOM.
    let import = dep(
        G,
        "t-bom",
        Some("1"),
        "<type>pom</type><scope>import</scope>",
    );
    let with_bom = format!("{}{}", managed(&[import]), deps(&[x("leaf", "1.0")]));
    let f = Fixture::new();
    graph(&f, &with_bom);
    held_back_by(&f, "t-bom");
    let f = Fixture::new();
    graph(&f, &with_bom);
    cache(&f.repo, "t-bom", "1", "<packaging>pom</packaging>");
    assert_eq!(f.verdict("1.0"), Verdict::Selected);

    // The version list of a range on another artifact.
    let with_range = deps(&[x("leaf", "[1.0,2.0)")]);
    let f = Fixture::new();
    graph(&f, &with_range);
    held_back_by(&f, "[1.0,2.0)");
    let f = Fixture::new();
    graph(&f, &with_range);
    list(&f.repo, "leaf", &["1.0"]);
    assert_eq!(f.verdict("1.0"), Verdict::Selected);

    // A cause resolving the project does not change keeps its reach: a
    // relocation three levels down leaves the nearer version certain.
    let f = Fixture::new();
    graph(&f, &deps(&[x("lib-u", "1.0")]));
    cache(
        &f.repo,
        "lib-u",
        "1.0",
        "<distributionManagement><relocation><artifactId>lib-u-ng</artifactId></relocation>\
         </distributionManagement>",
    );
    assert_eq!(f.verdict("1.0"), Verdict::Selected);
}

/// A range on a module of the reactor that was never installed has no
/// version list in the local repository, and resolving the project
/// writes none: Maven lists the module from the build. That leaves the
/// module's own selection untold, as before, and holds nothing else back.
#[test]
fn a_range_on_a_module_of_the_reactor_is_no_gap_in_the_local_repository() {
    let f = Fixture::new();
    write(
        &f.cwd,
        "pom.xml",
        &pom(
            "com.example",
            "parent",
            "1",
            "<packaging>pom</packaging><modules><module>a</module><module>b</module></modules>",
        ),
    );
    let module = |name: &str, list: &[String]| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.example</groupId>\
             <artifactId>parent</artifactId><version>1</version></parent>\
             <artifactId>{name}</artifactId>{}</project>",
            deps(list)
        )
    };
    write(
        &f.cwd,
        "a/pom.xml",
        &module(
            "a",
            &[x(A, "1.0"), dep("com.example", "b", Some("[1,2)"), "")],
        ),
    );
    write(&f.cwd, "b/pom.xml", &module("b", &[]));
    f.cache(A, "1.0", &[]);
    let selection = f.select();
    assert_eq!(
        selection.verdict("a/pom.xml", G, A, "1.0"),
        Verdict::Selected
    );
    undetermined(&selection.verdict("a/pom.xml", "com.example", "b", "1"));
}

/// A build pinned to a patched copy fetches the copy's pom and never the
/// base version's, so a fresh machine holds only the copy. The model reads
/// the project without its pins, at the base version, and takes what that
/// version depends on from the copy: an earlier patch does not hold the
/// next one back.
#[test]
fn a_base_version_only_its_patched_copy_is_cached_for_reads_the_copy() {
    let f = Fixture::new();
    f.app(&format!(
        "<dependencyManagement><dependencies>\n\
         <!-- socket-patch 8e82692a-a5bd-40ac-97a7-4f1483449fd6: {G}:{A}:2.7.9.2 -->\n\
         {}</dependencies></dependencyManagement>{}",
        x(A, "2.7.9.2-socket.8e82692a"),
        deps(&[x("lib-a", "1.0"), x("lib-b", "1.0")])
    ))
    .cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
    .cache("lib-b", "1.0", &[x("next", "1")])
    .cache(A, "2.7.9.2-socket.8e82692a", &[x("below", "1")])
    .cache("below", "1", &[])
    .cache("next", "1", &[]);
    let selection = f.select();
    assert_eq!(
        selection.verdict("pom.xml", G, A, "2.7.9.2"),
        Verdict::Selected
    );
    // Read through the copy's pom.
    assert_eq!(
        selection.verdict("pom.xml", G, "below", "1"),
        Verdict::Selected
    );
    // The artifact the next patch is for.
    assert_eq!(
        selection.verdict("pom.xml", G, "next", "1"),
        Verdict::Selected
    );

    // A copy of another version is not this version's.
    let f = Fixture::new();
    f.app(&deps(&[x("lib-a", "1.0"), x("lib-b", "1.0")]))
        .cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
        .cache("lib-b", "1.0", &[x("next", "1")])
        .cache(A, "2.7.9.1-socket.8e82692a", &[])
        .cache("next", "1", &[]);
    assert!(undetermined(&f.select().verdict("pom.xml", G, "next", "1")).contains(A));
}

#[test]
fn a_version_the_poms_do_not_define_is_undetermined() {
    // The nearest declaration reads an undefined property.
    let f = Fixture::new();
    f.app(&deps(&[x("lib-a", "1.0")]))
        .cache("lib-a", "1.0", &[x(A, "${nowhere}")]);
    assert!(undetermined(&f.verdict("2.7.9.2")).contains("${nowhere}"));

    // A nearer declaration at a known version is certain all the same.
    let f = Fixture::new();
    f.app(&deps(&[x(A, "2.9.10"), x("lib-a", "1.0")]))
        .cache("lib-a", "1.0", &[x(A, "${nowhere}")])
        .cache(A, "2.9.10", &[]);
    assert_eq!(f.verdict("2.7.9.2"), other("2.9.10"));
}

#[test]
fn what_a_profile_may_change_is_undetermined() {
    // A profile redefines the property the version reads.
    let f = Fixture::new();
    f.app(&format!(
        "<properties><v>2.7.9.2</v></properties>{}<profiles><profile><id>p</id>\
         <properties><v>2.9.10</v></properties></profile></profiles>",
        deps(&[x(A, "${v}")])
    ))
    .cache(A, "2.7.9.2", &[]);
    assert!(undetermined(&f.verdict("2.7.9.2")).contains("profile"));

    // A profile declares dependencies of its own.
    let f = Fixture::new();
    f.app(&format!(
        "{}<profiles><profile><id>p</id>{}</profile></profiles>",
        deps(&[x("lib-a", "1.0")]),
        deps(&[x("lib-x", "1.0")])
    ))
    .cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
    .cache(A, "2.7.9.2", &[]);
    assert!(undetermined(&f.verdict("2.7.9.2")).contains("profile"));

    // A profile manages the artifact.
    let f = Fixture::new();
    f.app(&format!(
        "{}<profiles><profile><id>p</id>{}</profile></profiles>",
        deps(&[x("lib-a", "1.0"), x("lib-b", "1.0")]),
        managed(&[x(A, "2.9.10")])
    ))
    .cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
    .cache("lib-b", "1.0", &[x("other", "1")])
    .cache(A, "2.7.9.2", &[])
    .cache("other", "1", &[]);
    let selection = f.select();
    undetermined(&selection.verdict("pom.xml", G, A, "2.7.9.2"));
    assert_eq!(
        selection.verdict("pom.xml", G, "other", "1"),
        Verdict::Selected
    );
}

#[test]
fn only_the_main_jar_supplies_the_selected_version() {
    let f = Fixture::new();
    f.app(&deps(&[
        x(A, "1"),
        dep(G, A, Some("2"), "<classifier>sources</classifier>"),
        dep(G, A, Some("3"), "<type>pom</type>"),
        dep(G, "other", Some("1"), "<type>test-jar</type>"),
    ]))
    .cache(A, "1", &[])
    .cache(A, "2", &[])
    .cache(A, "3", &[])
    .cache("other", "1", &[]);
    let selection = f.select();
    assert_eq!(selection.verdict("pom.xml", G, A, "1"), Verdict::Selected);
    assert_eq!(
        selection.standing(G, A, "2"),
        Standing::NotSelected(vec!["1".into()])
    );
    assert_eq!(
        selection.verdict("pom.xml", G, "other", "1"),
        Verdict::Absent
    );
    assert_eq!(
        selection.verdict("pom.xml", "org.y", A, "1"),
        Verdict::Absent
    );
}

#[test]
fn changing_either_the_project_or_the_repository_replaces_the_kept_answer() {
    let first = Fixture::new();
    first
        .app(&deps(&[x("lib", "1")]))
        .cache("lib", "1", &[x(A, "1")])
        .cache(A, "1", &[])
        .cache(A, "2", &[]);
    let second = Fixture::new();
    second
        .app(&deps(&[x(A, "2")]))
        .cache("lib", "1", &[x(A, "2")])
        .cache(A, "2", &[]);
    let mut last = None;
    let mut check = |project: &Path, repo: &Path| {
        Kept::or_read(&mut last, project, repo).verdict("pom.xml", G, A, "1")
    };
    assert_eq!(check(&first.cwd, &first.repo), Verdict::Selected);
    assert_eq!(check(&second.cwd, &first.repo), other("2"));
    assert_eq!(check(&first.cwd, &first.repo), Verdict::Selected);
    assert_eq!(check(&first.cwd, &second.repo), other("2"));
}

#[test]
fn duplicate_pom_paths_keep_the_first_answer_in_all_queries() {
    let module = |pom: &str, unknown| Module {
        pom: pom.to_string(),
        picks: HashMap::new(),
        unknown,
        uncached: None,
    };
    let selection = MavenSelection::from_modules(
        vec![
            module("z/pom.xml", None),
            module("a/pom.xml", None),
            module("a/pom.xml", Some((0, "shadowed".to_string()))),
        ],
        None,
    );
    assert_eq!(
        selection.modules().collect::<Vec<_>>(),
        ["a/pom.xml", "a/pom.xml", "z/pom.xml"]
    );
    assert_eq!(selection.verdict("a/pom.xml", G, A, "1"), Verdict::Absent);
    assert_eq!(selection.undetermined_in(G, A, "1"), None);
    assert_eq!(selection.standing(G, A, "1"), Standing::NotSelected(vec![]));
    for missing in ["0", "m/pom.xml", "zz"] {
        assert_eq!(
            selection.verdict(missing, G, A, "1"),
            Verdict::Undetermined(format!("{missing} was not read as a module of the build"))
        );
    }
}

/// The table's V3: each module of a reactor has its own answer, and a
/// dependency on a sibling module reads the sibling's pom.
#[test]
fn each_module_of_a_reactor_has_its_own_selection() {
    let f = Fixture::new();
    write(
        &f.cwd,
        "pom.xml",
        &pom(
            "com.example",
            "parent",
            "1",
            "<packaging>pom</packaging><modules><module>a</module><module>b</module>\
             <module>c</module></modules>",
        ),
    );
    let module = |name: &str, list: &[String]| {
        format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.example</groupId>\
             <artifactId>parent</artifactId><version>1</version></parent>\
             <artifactId>{name}</artifactId>{}</project>",
            deps(list)
        )
    };
    write(&f.cwd, "a/pom.xml", &module("a", &[x(A, "2.7.9.2")]));
    write(&f.cwd, "b/pom.xml", &module("b", &[x("lib-x", "1.0")]));
    write(
        &f.cwd,
        "c/pom.xml",
        &module(
            "c",
            &[
                dep("com.example", "a", Some("${project.version}"), ""),
                x("lib-w", "1.0"),
            ],
        ),
    );
    f.cache("lib-x", "1.0", &[x(A, "2.9.10")])
        .cache("lib-w", "1.0", &[x("lib-x", "1.0")])
        .cache(A, "2.9.10", &[])
        .cache(A, "2.7.9.2", &[]);
    let selection = f.select();
    assert_eq!(
        selection.modules().collect::<Vec<_>>(),
        ["a/pom.xml", "b/pom.xml", "c/pom.xml", "pom.xml"]
    );
    assert_eq!(
        selection.verdict("a/pom.xml", G, A, "2.7.9.2"),
        Verdict::Selected
    );
    assert_eq!(
        selection.verdict("b/pom.xml", G, A, "2.7.9.2"),
        other("2.9.10")
    );
    // Through the sibling module, nearer than lib-w's path.
    assert_eq!(
        selection.verdict("c/pom.xml", G, A, "2.7.9.2"),
        Verdict::Selected
    );
    assert_eq!(
        selection.verdict("pom.xml", G, A, "2.7.9.2"),
        Verdict::Absent
    );
    assert_eq!(selection.standing(G, A, "2.7.9.2"), Standing::Selected);
    assert_eq!(selection.standing(G, A, "2.9.10"), Standing::Selected);
    undetermined(&selection.verdict("d/pom.xml", G, A, "2.7.9.2"));
}

/// `dir`, an absolute path, spelled from the working directory with
/// leading `..` components, as `--cwd ../app` hands it over. For a
/// serial test: the spelling holds while the working directory does.
#[cfg(unix)]
fn spelled_with_dotdot(dir: &Path) -> PathBuf {
    let depth = std::env::current_dir()
        .unwrap()
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .count();
    let mut spelled = PathBuf::new();
    for _ in 0..depth {
        spelled.push("..");
    }
    spelled.join(dir.strip_prefix("/").unwrap())
}

/// `scan --cwd ..` from a subdirectory of a reactor reads the same
/// modules as any other spelling of the directory, and each module's
/// local parent: the module takes the victim's version from the root
/// pom's management, through the default `relativePath`.
#[cfg(unix)]
#[test]
#[serial_test::serial]
fn a_cwd_that_starts_with_dotdot_models_the_same_modules() {
    let f = Fixture::new();
    f.app(&format!(
        "<packaging>pom</packaging><modules><module>a</module></modules>{}",
        managed(&[x(A, "1.0")])
    ))
    .cache(A, "1.0", &[]);
    write(
        &f.cwd,
        "a/pom.xml",
        &format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>com.example</groupId>\
             <artifactId>app</artifactId><version>1</version></parent>\
             <artifactId>a</artifactId>{}</project>",
            deps(&[dep(G, A, None, "")])
        ),
    );
    let spelled = spelled_with_dotdot(&f.cwd);
    assert!(spelled.join("a/pom.xml").is_file(), "{}", spelled.display());

    let absolute = Kept::or_read(&mut None, &f.cwd, &f.repo);
    assert_eq!(
        absolute.modules().collect::<Vec<_>>(),
        ["a/pom.xml", "pom.xml"]
    );
    assert_eq!(
        absolute.verdict("a/pom.xml", G, A, "1.0"),
        Verdict::Selected
    );

    let relative = Kept::or_read(&mut None, &spelled, &f.repo);
    assert_eq!(
        relative.modules().collect::<Vec<_>>(),
        ["a/pom.xml", "pom.xml"],
        "the modules modelled under {}",
        spelled.display()
    );
    assert_eq!(
        relative.verdict("a/pom.xml", G, A, "1.0"),
        Verdict::Selected
    );
    assert_eq!(relative.incomplete, None);
}

/// A `<module>` that names a pom outside the checkout is not read, and
/// the build is incomplete for it, under every spelling of `--cwd`: a
/// climb out (`../beside`) starts with the same `..` a `--cwd ..` does.
#[cfg(unix)]
#[test]
#[serial_test::serial]
fn a_module_outside_the_project_is_not_read_under_any_spelling() {
    let f = Fixture::new();
    let beside = f.cwd.with_file_name("beside");
    let outside = pom("com.example", "beside", "1", &deps(&[x("lib-x", "1.0")]));
    write(&beside, "pom.xml", &outside);
    f.cache(A, "1.0", &[]).cache("lib-x", "1.0", &[]);
    write(
        &f.cwd,
        "a/pom.xml",
        &pom("com.example", "a", "1", &deps(&[x(A, "1.0")])),
    );
    for module in ["../beside".to_string(), beside.display().to_string()] {
        f.app(&format!(
            "<packaging>pom</packaging><modules><module>a</module>\
             <module>{module}</module></modules>"
        ));
        for cwd in [f.cwd.clone(), spelled_with_dotdot(&f.cwd)] {
            let selection = Kept::or_read(&mut None, &cwd, &f.repo);
            assert_eq!(
                selection.modules().collect::<Vec<_>>(),
                ["a/pom.xml", "pom.xml"],
                "module {module} under {}",
                cwd.display()
            );
            assert_eq!(
                selection.incomplete,
                Some(format!("the module {module} is outside the project")),
                "under {}",
                cwd.display()
            );
            assert_eq!(
                selection.verdict("a/pom.xml", G, A, "1.0"),
                Verdict::Selected
            );
        }
    }
}

/// An earlier run's wiring reads as the version it replaced: a suffixed
/// literal is its base version (its pom is the base's), and a pin
/// vendoring wrote is not the project's management.
#[test]
fn earlier_wiring_reads_as_the_project_without_it() {
    let f = Fixture::new();
    f.app(&deps(&[x(A, "2.7.9.2-socket.8e82692a")]))
        .cache(A, "2.7.9.2", &[x("below", "1")])
        .cache("below", "1", &[]);
    let selection = f.select();
    assert_eq!(
        selection.verdict("pom.xml", G, A, "2.7.9.2"),
        Verdict::Selected
    );
    assert_eq!(
        selection.verdict("pom.xml", G, "below", "1"),
        Verdict::Selected
    );

    let f = Fixture::new();
    f.app(&format!(
        "<dependencyManagement><dependencies>\n\
         <!-- socket-patch 8e82692a-a5bd-40ac-97a7-4f1483449fd6: {G}:{A}:2.7.9.2 -->\n\
         {}</dependencies></dependencyManagement>{}",
        x(A, "2.7.9.2-socket.8e82692a"),
        deps(&[x("lib-x", "1.0"), x("lib-y", "1.0")])
    ))
    .cache("lib-x", "1.0", &[x(A, "2.9.10")])
    .cache("lib-y", "1.0", &[x("lib-a", "1.0")])
    .cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
    .cache(A, "2.9.10", &[])
    .cache(A, "2.7.9.2", &[]);
    assert_eq!(f.verdict("2.7.9.2"), other("2.9.10"));
}

#[test]
fn a_dependency_cycle_is_undetermined_and_only_below_it() {
    let f = Fixture::new();
    f.app(&deps(&[x("free", "1"), x("lib-a", "1.0")]))
        .cache("free", "1", &[])
        .cache("lib-a", "1.0", &[x("lib-b", "1.0")])
        .cache("lib-b", "1.0", &[x("lib-a", "2.0"), x(A, "2.7.9.2")])
        .cache("lib-a", "2.0", &[])
        .cache(A, "2.7.9.2", &[]);
    let selection = f.select();
    assert!(undetermined(&selection.verdict("pom.xml", G, A, "2.7.9.2")).contains("cycle"));
    assert_eq!(
        selection.verdict("pom.xml", G, "free", "1"),
        Verdict::Selected
    );
}

#[test]
fn a_relocated_artifact_is_undetermined() {
    let f = Fixture::new();
    f.app(&deps(&[x(A, "2.7.9.2")]));
    cache(
        &f.repo,
        A,
        "2.7.9.2",
        "<distributionManagement><relocation><artifactId>victim-ng</artifactId></relocation>\
         </distributionManagement>",
    );
    assert!(undetermined(&f.verdict("2.7.9.2")).contains("relocated"));
}

#[test]
fn command_line_properties_win_in_the_projects_own_poms() {
    let f = Fixture::new();
    f.app(&format!(
        "<properties><v>2.7.9.2</v></properties>{}",
        deps(&[x(A, "${v}")])
    ))
    .cache(A, "2.9.10", &[])
    .cache(A, "2.7.9.2", &[]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);
    write(&f.cwd, ".mvn/maven.config", "-Dv=2.9.10\n");
    assert_eq!(f.verdict("2.7.9.2"), other("2.9.10"));
}

#[test]
fn a_project_that_cannot_be_modelled_is_undetermined_everywhere() {
    // No readable root pom.
    let f = Fixture::new();
    undetermined(&f.verdict("2.7.9.2"));
    assert!(matches!(
        f.select().standing(G, A, "2.7.9.2"),
        Standing::Undetermined(_)
    ));

    // A Maven 4 build.
    let f = Fixture::new();
    f.app(&deps(&[x(A, "2.7.9.2")])).cache(A, "2.7.9.2", &[]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);
    write(
        &f.cwd,
        ".mvn/wrapper/maven-wrapper.properties",
        "distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/4.0.0/apache-maven-4.0.0-bin.zip\n",
    );
    assert!(undetermined(&f.verdict("2.7.9.2")).contains("Maven 4"));

    assert!(matches!(
        MavenSelection::unavailable("why").verdict("pom.xml", G, A, "1"),
        Verdict::Undetermined(why) if why == "why"
    ));
}

#[test]
fn the_lines_name_what_maven_selects() {
    assert_eq!(
        not_selected_detail(G, A, "2.7.9.2", &["2.9.10".to_string()]),
        "Maven selects org.x:victim 2.9.10 in this build, not 2.7.9.2, so the patch for 2.7.9.2 \
         has nothing to patch here"
    );
    assert!(not_selected_detail(G, A, "2.7.9.2", &[]).starts_with("no module of this build"));
    assert!(undetermined_detail(G, A, "2.7.9.2", "why").contains("cannot be told (why)"));
}

#[test]
fn metadata_lists_its_versions() {
    assert_eq!(
        metadata_versions(
            "<metadata><version>9</version><versioning><latest>2</latest><versions>\n\
             <version>1.0</version>\n<version> 2 </version></versions></versioning></metadata>"
        ),
        ["1.0", "2"]
    );
    assert!(metadata_versions("<metadata/>").is_empty());
}

/// A `system` dependency is a file on the machine: Maven reads no pom for
/// it, so its missing pom leaves nothing undetermined.
#[test]
fn a_system_dependency_has_nothing_below_it() {
    let f = Fixture::new();
    f.app(&deps(&[
        dep(
            "com.sun",
            "tools",
            Some("1.8"),
            "<scope>system</scope><systemPath>${java.home}/../lib/tools.jar</systemPath>",
        ),
        x("lib-a", "1.0"),
    ]))
    .cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
    .cache(A, "2.7.9.2", &[]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);
}

/// A declaration Maven follows only from the module that makes it (an
/// optional or test one) says nothing about a build that merely depends on
/// that artifact, even when its coordinates cannot be read.
#[test]
fn an_unreadable_optional_declaration_matters_only_to_its_own_module() {
    let unreadable = dep(
        G,
        "native",
        Some("1"),
        "<classifier>${os.detected.classifier}</classifier><optional>true</optional>",
    );
    let f = Fixture::new();
    f.app(&deps(&[x("lib-a", "1.0")]))
        .cache("lib-a", "1.0", &[unreadable.clone(), x(A, "2.7.9.2")])
        .cache(A, "2.7.9.2", &[]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);

    let f = Fixture::new();
    f.app(&deps(&[unreadable, x("lib-a", "1.0")]))
        .cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
        .cache(A, "2.7.9.2", &[]);
    undetermined(&f.verdict("2.7.9.2"));
}

/// A module the reactor names and that cannot be read is a part of the
/// build nothing is known about: the modules that were read keep their
/// answers, and no answer covers the whole build.
#[test]
fn a_module_that_cannot_be_read_leaves_the_build_undetermined() {
    let f = Fixture::new();
    write(
        &f.cwd,
        "pom.xml",
        &pom(
            "com.example",
            "parent",
            "1",
            "<packaging>pom</packaging><modules><module>a</module><module>gone</module></modules>",
        ),
    );
    write(
        &f.cwd,
        "a/pom.xml",
        &pom("com.example", "a", "1", &deps(&[x("lib-x", "1.0")])),
    );
    f.cache("lib-x", "1.0", &[x(A, "2.9.10")])
        .cache(A, "2.9.10", &[]);
    let selection = f.select();
    assert_eq!(
        selection.verdict("a/pom.xml", G, A, "2.7.9.2"),
        other("2.9.10")
    );
    assert_eq!(selection.standing(G, A, "2.9.10"), Standing::Selected);
    match selection.standing(G, A, "2.7.9.2") {
        Standing::Undetermined(why) => assert!(why.contains("gone"), "{why}"),
        other => panic!("{other:?}"),
    }
}

/// A pom that declares one dependency twice is read as its last
/// declaration (Maven warns and builds on); a parent's declaration never
/// replaces the module's own.
#[test]
fn a_dependency_declared_twice_reads_as_its_last_declaration() {
    let f = Fixture::new();
    f.app(&deps(&[x(A, "2.9.10"), x("lib-a", "1.0"), x(A, "2.7.9.2")]))
        .cache("lib-a", "1.0", &[])
        .cache(A, "2.9.10", &[])
        .cache(A, "2.7.9.2", &[]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);
    assert_eq!(f.verdict("2.9.10"), other("2.7.9.2"));

    let f = Fixture::new();
    write(
        &f.cwd,
        "pom.xml",
        &format!(
            "<project><modelVersion>4.0.0</modelVersion><parent><groupId>{G}</groupId>\
             <artifactId>corp-parent</artifactId><version>3</version><relativePath/></parent>\
             <artifactId>app</artifactId>{}</project>",
            deps(&[x(A, "2.7.9.2")])
        ),
    );
    cache(&f.repo, "corp-parent", "3", &deps(&[x(A, "2.9.10")]));
    f.cache(A, "2.7.9.2", &[]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);
}

/// Maven resolves a range against the repositories the build declares.
/// A version list cached for any other repository (another project's, or
/// a mirror from the user settings) may or may not count, so the range is
/// not resolved on it.
#[test]
fn a_version_list_of_a_repository_the_build_does_not_declare_resolves_no_range() {
    let corp = |f: &Fixture| {
        write(
            &f.repo,
            "org/x/victim/maven-metadata-corp.xml",
            "<metadata><versioning><versions><version>2.9.9</version></versions></versioning>\
             </metadata>",
        );
    };
    let f = Fixture::new();
    f.app(&deps(&[x("lib-r", "1.0")]))
        .cache("lib-r", "1.0", &[x(A, "[2.9.0,2.9.10]")])
        .cache(A, "2.9.10", &[]);
    list(&f.repo, A, &["2.9.0", "2.9.10"]);
    assert_eq!(f.verdict("2.7.9.2"), other("2.9.10"));
    corp(&f);
    let why = f.verdict("2.7.9.2");
    assert!(undetermined(&why).contains("(corp)"), "{why:?}");

    // The build declares that repository: its list counts.
    let f = Fixture::new();
    f.app(&format!(
        "<repositories><repository><id>corp</id><url>https://corp.example/repo</url>\
         </repository></repositories>{}",
        deps(&[x("lib-r", "1.0")])
    ))
    .cache("lib-r", "1.0", &[x(A, "[2.9.0,2.9.10]")])
    .cache(A, "2.9.9", &[])
    .cache(A, "2.9.10", &[]);
    list(&f.repo, A, &["2.9.0", "2.9.10"]);
    corp(&f);
    assert_eq!(f.verdict("2.7.9.2"), other("2.9.10"));
}

/// Resolving the project helps only when something is missing from the
/// local repository; for every other cause the line names the remedy that
/// can work, a declaration of the artifact at the base version.
#[test]
fn the_remedy_fits_the_cause() {
    let resolve = "mvn -q dependency:resolve";
    let declare = "declare org.x:victim 2.7.9.2 in the pom";
    // A pom the local repository lacks.
    let f = Fixture::new();
    f.app(&deps(&[x("never-resolved", "1.0")]));
    let line = undetermined_detail(G, A, "2.7.9.2", undetermined(&f.verdict("2.7.9.2")));
    assert!(line.contains(resolve) && line.contains(declare), "{line}");
    // A range no cached list resolves.
    let f = Fixture::new();
    f.app(&deps(&[x(A, "[2.0,3.0)")]));
    let line = undetermined_detail(G, A, "2.7.9.2", undetermined(&f.verdict("2.7.9.2")));
    assert!(line.contains(resolve), "{line}");

    // A profile that declares dependencies: no resolve changes that.
    let f = Fixture::new();
    f.app(&format!(
        "{}<profiles><profile><id>p</id>{}</profile></profiles>",
        deps(&[x("lib-a", "1.0")]),
        deps(&[x("lib-x", "1.0")])
    ))
    .cache("lib-a", "1.0", &[x(A, "2.7.9.2")])
    .cache(A, "2.7.9.2", &[]);
    let line = undetermined_detail(G, A, "2.7.9.2", undetermined(&f.verdict("2.7.9.2")));
    assert!(!line.contains(resolve) && line.contains(declare), "{line}");
    for why in [
        "the project builds with Maven 4, whose dependency management is not modelled",
        "org.x:victim is part of a dependency cycle",
        "a profile redefines ${v}",
        "pom.xml selects org.x:victim 2.7.9.2 as the highest version of a version range, which \
         a pin would freeze",
        "versions of org.x:victim are cached for repositories this build does not declare (corp)",
        "${nowhere} is not defined",
    ] {
        let line = undetermined_detail(G, A, "2.7.9.2", why);
        assert!(!line.contains(resolve) && line.contains(declare), "{line}");
    }
}

/// `${version}` is a property of that name before it is the project's own
/// version (Maven reads the bare model references last).
#[test]
fn a_bare_model_reference_reads_a_property_of_that_name_first() {
    let f = Fixture::new();
    f.app(&format!(
        "<properties><version>2.9.10</version></properties>{}",
        deps(&[x(A, "${version}")])
    ))
    .cache(A, "2.9.10", &[])
    .cache(A, "1", &[]);
    assert_eq!(f.verdict("2.9.10"), Verdict::Selected);

    let f = Fixture::new();
    f.app(&deps(&[
        x(A, "${version}"),
        x("lib-a", "${project.version}"),
    ]))
    .cache(A, "1", &[])
    .cache("lib-a", "1", &[]);
    let selection = f.select();
    assert_eq!(selection.verdict("pom.xml", G, A, "1"), Verdict::Selected);
    assert_eq!(
        selection.verdict("pom.xml", G, "lib-a", "1"),
        Verdict::Selected
    );
}

/// One run asks for the selection once per patch: the answer is kept
/// while the project's files are as they were, and read again once one of
/// them changes.
#[test]
fn the_selection_is_read_again_when_a_project_file_changes() {
    let f = Fixture::new();
    f.app(&deps(&[x(A, "2.7.9.2")])).cache(A, "2.7.9.2", &[]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);
    f.app(&deps(&[x(A, "2.9.10"), x("pad", "1")]));
    assert_eq!(f.verdict("2.7.9.2"), other("2.9.10"));
}

/// Write `text` over the file at `path` and leave its length and its
/// modification time what they were. That is what a rewrite within one
/// tick of the file system's clock (a few milliseconds on Linux) looks
/// like, made to happen on any machine: the hardest rewrite to notice,
/// not a way to help one be noticed.
fn rewrite_within_the_tick(path: &Path, text: &str) {
    let before = std::fs::metadata(path).unwrap();
    std::fs::write(path, text).unwrap();
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(before.modified().unwrap()).unwrap();
    drop(file);
    let after = std::fs::metadata(path).unwrap();
    assert_eq!(
        (after.len(), after.modified().unwrap()),
        (before.len(), before.modified().unwrap()),
        "the file's metadata must not show the rewrite"
    );
}

/// The kept answer is checked against what the files hold, never their
/// length or modification time: a file rewritten to the same length with
/// no delay (a version bumped by one digit) is a new project, the clock
/// having ticked in between or not.
#[test]
fn a_file_rewritten_to_the_same_length_is_read_again() {
    // The project's own pom.
    let f = Fixture::new();
    f.cache(A, "2.7.9.2", &[]).cache(A, "2.7.9.3", &[]);
    f.app(&deps(&[x(A, "2.7.9.2")]));
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);
    f.app(&deps(&[x(A, "2.7.9.3")]));
    let prior = f.select();
    assert_eq!(prior.verdict("pom.xml", G, A, "2.7.9.2"), other("2.7.9.3"));
    rewrite_within_the_tick(
        &f.cwd.join("pom.xml"),
        &pom("com.example", "app", "1", &deps(&[x(A, "2.7.9.2")])),
    );
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);
    assert_eq!(prior.verdict("pom.xml", G, A, "2.7.9.2"), other("2.7.9.3"));

    // A pom of the local repository.
    let f = Fixture::new();
    f.app(&deps(&[x("lib-a", "1.0")]))
        .cache(A, "2.7.9.2", &[])
        .cache(A, "2.7.9.3", &[]);
    f.cache("lib-a", "1.0", &[x(A, "2.7.9.2")]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);
    f.cache("lib-a", "1.0", &[x(A, "2.7.9.3")]);
    assert_eq!(f.verdict("2.7.9.2"), other("2.7.9.3"));
    rewrite_within_the_tick(
        &f.repo.join("org/x/lib-a/1.0/lib-a-1.0.pom"),
        &pom(G, "lib-a", "1.0", &deps(&[x(A, "2.7.9.2")])),
    );
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);

    // A cached version list.
    let f = Fixture::new();
    f.app(&deps(&[x(A, "[2.9.0,2.9.9]")]))
        .cache(A, "2.9.7", &[])
        .cache(A, "2.9.8", &[]);
    list(&f.repo, A, &["2.9.7"]);
    assert_eq!(f.verdict("2.9.6"), other("2.9.7"));
    list(&f.repo, A, &["2.9.8"]);
    assert_eq!(f.verdict("2.9.6"), other("2.9.8"));
    rewrite_within_the_tick(
        &f.repo.join("org/x/victim/maven-metadata-central.xml"),
        &metadata(A, &["2.9.7"]),
    );
    assert_eq!(f.verdict("2.9.6"), other("2.9.7"));
}

/// What was not there when the selection was read is part of what it was
/// read from: a pom Maven has cached since, a version list, a subproject
/// Maven 4 finds by listing the directory of a pom that names none.
#[test]
fn a_file_that_appears_is_read() {
    let f = Fixture::new();
    f.app(&deps(&[x("lib-a", "1.0")])).cache(A, "2.7.9.2", &[]);
    undetermined(&f.verdict("2.7.9.2"));
    f.cache("lib-a", "1.0", &[x(A, "2.7.9.2")]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);

    let f = Fixture::new();
    f.app(&deps(&[x(A, "[2.9.0,2.9.9]")]))
        .cache(A, "2.9.7", &[]);
    undetermined(&f.verdict("2.9.6"));
    list(&f.repo, A, &["2.9.7"]);
    assert_eq!(f.verdict("2.9.6"), other("2.9.7"));

    let f = Fixture::new();
    f.app("<packaging>pom</packaging><modules><module>a</module></modules>")
        .cache(A, "2.7.9.2", &[]);
    write(
        &f.cwd,
        "a/pom.xml",
        "<project xmlns=\"http://maven.apache.org/POM/4.1.0\"><modelVersion>4.1.0</modelVersion>\
         <groupId>com.example</groupId><artifactId>a</artifactId><version>1</version>\
         <packaging>pom</packaging></project>",
    );
    let sub = |name: &str| {
        write(
            &f.cwd,
            &format!("a/{name}/pom.xml"),
            &pom("com.example", name, "1", &deps(&[x(A, "2.7.9.2")])),
        );
    };
    sub("one");
    assert_eq!(
        f.select().modules().collect::<Vec<_>>(),
        ["a/one/pom.xml", "a/pom.xml", "pom.xml"]
    );
    sub("two");
    let selection = f.select();
    assert_eq!(
        selection.modules().collect::<Vec<_>>(),
        ["a/one/pom.xml", "a/pom.xml", "a/two/pom.xml", "pom.xml"]
    );
    assert_eq!(
        selection.verdict("a/two/pom.xml", G, A, "2.7.9.2"),
        Verdict::Selected
    );
}

/// A vendored run holds its writes to the project in memory until it
/// commits them ([`GroupCommit`](crate::utils::group_commit::GroupCommit)),
/// and its readers answer from them. The selection reads a pom as they
/// do, and a kept answer is checked the same way: a pom the run has
/// written is the pom, on disk yet or not.
#[test]
fn a_write_the_run_has_not_committed_is_read() {
    use crate::utils::group_commit::{capture_write, GroupCommit};
    let f = Fixture::new();
    f.app(&deps(&[x(A, "2.7.9.2")]))
        .cache(A, "2.7.9.2", &[])
        .cache(A, "2.7.9.3", &[]);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);

    let run = GroupCommit::begin(&f.cwd);
    let written = pom("com.example", "app", "1", &deps(&[x(A, "2.7.9.3")]));
    assert!(capture_write(
        &f.cwd.join("pom.xml"),
        written.as_bytes(),
        false
    ));
    assert_eq!(f.verdict("2.7.9.2"), other("2.7.9.3"));
    // Dropped uncommitted: the pom is the one on disk again.
    drop(run);
    assert_eq!(f.verdict("2.7.9.2"), Verdict::Selected);
}

/// A kept answer is as good as its record of what it was read from: the
/// selection reads the file system only through its walk, which notes
/// every read it makes.
#[test]
fn the_selection_reads_the_file_system_only_through_its_walk() {
    let source = include_str!("../maven_selection.rs");
    for direct in ["std::fs", "utils::fs"] {
        assert!(
            !source.contains(direct),
            "maven_selection.rs uses `{direct}`: read through `Walk::read` and `Walk::list`, \
             which note what they return"
        );
    }
}

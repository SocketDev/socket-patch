//! Scratch probe of the ledger's `tools/rows/unitmut` (never on `main`):
//! what each npm-family inventory route lists for a lock that names
//! packages by unsafe coordinates. Run it plain and with `SPMUT=<n>` (the
//! value guard of one route off, `mutate4.py`) to see that the guard is
//! what drops them on that route.
use super::view::ProjectView;
use super::MemoryProject;

const V9: &str = "lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      left-pad:
        specifier: 1.3.0
        version: 1.3.0

packages:

  left-pad@1.3.0:
    resolution: {integrity: sha512-XI5MPz==}

  '../evil@1.0.0':
    resolution: {integrity: sha512-evil1==}

  a/b@1.0.0:
    resolution: {integrity: sha512-evil2==}

  escape@../../up:
    resolution: {integrity: sha512-evil3==}

  '@scope/../x@1.0.0':
    resolution: {integrity: sha512-evil4==}
";

const V53: &str = "lockfileVersion: 5.3

packages:

  /left-pad/1.3.0:
    resolution: {integrity: sha512-XI5MPz==}

  /../evil/1.0.0:
    resolution: {integrity: sha512-evil1==}

  /a/b/c/1.0.0:
    resolution: {integrity: sha512-evil2==}

  /escape/..:
    resolution: {integrity: sha512-evil3==}
";

const SHRINKWRAP: &str = "dependencies:
  left-pad: 1.3.0
packages:
  /left-pad/1.3.0:
    dev: false
    resolution:
      integrity: sha512-XI5MPz==
  /../evil/1.0.0:
    dev: false
    resolution:
      integrity: sha512-evil1==
  /a/b/c/1.0.0:
    dev: false
    resolution:
      integrity: sha512-evil2==
  /escape/..:
    dev: false
    resolution:
      integrity: sha512-evil3==
registry: 'https://registry.npmjs.org/'
shrinkwrapMinorVersion: 9
shrinkwrapVersion: 3
specifiers:
  left-pad: 1.3.0
";

const PACKAGE_LOCK: &str = r#"{
  "name": "p", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": { "name": "p", "version": "1.0.0" },
    "node_modules/left-pad": { "version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", "integrity": "sha512-XI5MPz==" },
    "node_modules/evil": { "version": "../../escape", "resolved": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz", "integrity": "sha512-evil==" }
  }
}"#;

async fn list(what: &str, project: &MemoryProject) {
    let view = ProjectView::Memory(project);
    let listed = match super::npm_family::inventory_npm_trees_raw_in(&view).await {
        Ok(entries) => {
            let mut names: Vec<String> = entries
                .into_iter()
                .map(|e| format!("{}@{}", e.name, e.version))
                .collect();
            names.sort();
            format!("{names:?}")
        }
        Err(diagnosis) => format!("refused: {}", diagnosis.code),
    };
    println!("ROUTE {what:<44} | {listed}");
}

#[tokio::test]
async fn zz_probe_inventory_routes() {
    let mut p = MemoryProject::new();
    p.insert_text("package.json", "{}");
    p.insert_text("pnpm-lock.yaml", V9);
    list("the routed lock (pnpm-lock.yaml 9.0)", &p).await;

    let mut p = MemoryProject::new();
    p.insert_text("package.json", "{}");
    p.insert_text("package-lock.json", PACKAGE_LOCK);
    list("the routed lock (package-lock.json)", &p).await;

    let mut p = MemoryProject::new();
    p.insert_text("rush.json", r#"{"rushVersion":"5.0.0"}"#);
    p.insert_text("common/config/rush/pnpm-lock.yaml", V9);
    list("Rush's common lock", &p).await;

    let mut p = MemoryProject::new();
    p.insert_text("package.json", "{}");
    p.insert_text("pnpm-lock.yaml", V53);
    p.insert_text("package-lock.json", PACKAGE_LOCK);
    list("a refused pnpm lock beside a live npm lock", &p).await;

    let mut p = MemoryProject::new();
    p.insert_text("package.json", "{}");
    p.insert_text("pnpm-lock.yaml", V53);
    list("a refused pnpm lock alone (5.3)", &p).await;

    let mut p = MemoryProject::new();
    p.insert_text("package.json", "{}");
    p.insert_text("shrinkwrap.yaml", SHRINKWRAP);
    list("shrinkwrap.yaml (pnpm 1 and 2)", &p).await;

    let mut p = MemoryProject::new();
    p.insert_text("package.json", "{}");
    p.insert_text("pnpm-workspace.yaml", "packages:\n  - packages/*\n");
    p.insert_text(".npmrc", "shared-workspace-lockfile=false\n");
    p.insert_text("packages/a/package.json", "{}");
    p.insert_text("packages/a/pnpm-lock.yaml", V9);
    list("member locks only (no root lock)", &p).await;

    // The same members beside a root lock: the routed read, not a fallback.
    p.insert_text("pnpm-lock.yaml", "lockfileVersion: '9.0'\n\npackages:\n\n  root-only@1.0.0:\n    resolution: {integrity: sha512-root==}\n");
    list("member locks beside a root lock", &p).await;
}

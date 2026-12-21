# A record for a version the project moved off

`movedoff.sh <cli> <work>`: one hand-made agent-mode project each for NuGet,
Maven, Cargo and gem. The lock (for Maven, `pom.xml`) names the new version,
the package cache holds the new version only (a cold CI cache), and
`.socket/manifest.json` holds one record for the old version. It prints
`apply --offline` with and without `--json`, `apply --check`, and, for NuGet,
the same with a second record whose package is installed.

`nugetmoved.sh <cli> <work>`: the NuGet project in three shapes: a
`packages.lock.json`; no lock file and the restore's
`obj/project.assets.json`; the lock and a warm packages folder that still
holds the old version.

On 585a105: Cargo and gem say `patch_stale` and exit 0; NuGet and Maven say
`package_not_installed` and exit 1, with "Check that the packages are
installed and --cwd points to the right directory" (#3033). With the old
version still in the folder, `apply` patches that copy and exits 0.

`scan` and `scan --prune` need a patch API: `python3 ../emptyapi.py <port>
<log>`, then `--api-url http://127.0.0.1:<port> --api-token fake-token --org
test-org` with `NO_PROXY=127.0.0.1,localhost`.

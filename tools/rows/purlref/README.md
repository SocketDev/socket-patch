# purlref: socket-patch's purl handling beside a purl library

The version ports each have a run against their tool's library (node-semver, packaging,
composer/semver, NuGet.Versioning, Go's semver, RubyGems). The purl handling had none: no entry
names a purl library or the specification's test data.

- `zz_purl.rs`: a scratch example for `crates/socket-patch-cli/examples/` (never committed) over
  core's public purl functions: `policy::package_spec_matches`, `PurlKey`,
  `canonical_base_purl` and the crawlers' builders.
- `purlref.py <zz_purl binary>`: 59 real package names of eight ecosystems, each in up to 30
  spellings that packageurl-python (`pip install packageurl-python`) reads back as the same
  package, against the purl socket-patch builds for the installed package.

12-31 05Z on 585a105, packageurl-python from PyPI that day:

    check        rows     differ
    spec         1,412    200   every one a slash form: `pkg:/npm/x`, `pkg://npm/x`, `pkg:npm//x`, `pkg:golang/a//b`
    spec@v       1,412    200   the same spellings
    spec@other   1,408    0     another version never matches
    key          1,412    244   the 200, and npm names in another case: the library lowercases an npm
                                name (`JSONStream` -> `jsonstream`), `PurlKey` keeps it
    other        10,786   0     no spelling selects another package
    vex          59       12    `canonical_base_purl` against the library's name: a dotted PyPI name,
                                NuGet case, a Cargo `_` (#2494 and its comments hold each)

The slash forms are spellings the specification lets a parser accept and no tool writes;
`socket.yml` and the selection filter refuse the first two ("purl spec needs a type and a
name") and the others select nothing. The policy matcher compares names without case, so an
upper-case npm name is selected by either spelling. Not run: which case the patch service
answers for a legacy upper-case npm name (the service is not reachable here).

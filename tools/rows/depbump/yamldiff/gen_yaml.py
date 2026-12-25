import os, sys
out = sys.argv[1]
n = 0
def w(name, text):
    global n
    n += 1
    with open(os.path.join(out, f"{n:03d}-{name}.yml"), "w", newline="") as f:
        f.write(text)

# scalar values under a catalog (String-typed in .yarnrc.yml; untyped in pnpm-workspace.yaml)
vals = ["^18.2.0","5","5.6","1.10","18","1e3","1e999","123e4567","0x10","010","0o17","1_000","12:30:00",
        "true","false","yes","no","on","off","y","n","null","~","","Null","NULL","latest","*","'*'","\"*\"",
        "1.x","~1.2.3","^1",">=1.0.0 <2","'>=1.0.0'","workspace:*","npm:lodash@4","https://example.com/x.tgz",
        "2024-01-01","2024-01-01T00:00:00Z",".inf","-.inf",".nan",".NaN","+.inf","1.0.0","1.0","0.10","+1","-1",
        "99999999999999999999","123456789012345678901234567890","0b101","1e-400","'5'","\"5.6\"","!!str 5","!!int \"5\"",
        "!custom x","&a foo","${NPM_TOKEN}","\"${NPM_TOKEN}\"","${NPM_TOKEN:-}","$HOME/x","@scope/pkg","- x","[a, b]","{a: b}",
        "a: b","a #b","a#b","\"a\\tb\"","'it''s'","|\n    block\n","  ","0.0.0-20240101","v1.2.3","1.2.3-beta.1+build.5","1e5.0","0e0",
        "1.","1.e5",".5","5.","0x","0xZZ","08","09","1__0","_1","1_","١٢٣","Infinity","NaN","nan","inf","-0","+0","00","0.","1,000"]
for i, v in enumerate(vals):
    w(f"val-{i}", f"catalog:\n  pkg: {v}\n")
# keys
keys = ["react","n","y","yes","no","on","off","true","false","null","~","Null","1","1.5","0x10","010","1e3","1e999",".inf",".nan",
        "\"n\"","'true'","@scope/pkg","'@scope/pkg'","\"@scope/pkg\"","foo@*","foo@^1","'foo@npm:^1'","@babel/core@*","? complex","<<",
        "a b","2024-01-01","12:30","-","--","- x","!!str 1","&k foo","*","99999999999999999999","1_000","+1","-1","00","08","Infinity","NaN","~x","null-x","nulls","True","TRUE","Yes","ON","Off"]
for i, k in enumerate(keys):
    w(f"key-{i}", f"catalog:\n  {k}: ^1.0.0\n")
    w(f"extkey-{i}", f"packageExtensions:\n  {k}:\n    dependencies:\n      debug: \"*\"\n")
    w(f"topkey-{i}", f"{k}: 1\ncatalog:\n  react: ^18\n")
# ignored top-level values (deserialize_ignored_any path) next to a catalog
for i, v in enumerate(vals):
    w(f"ign-{i}", f"someSetting: {v}\ncatalog:\n  react: ^18.2.0\npackages:\n  - a/*\nlayoutVersion: 5\n")
# structure cases
w("empty", "")
w("comment-only", "# nothing\n")
w("doc-start-only", "---\n")
w("doc-end", "catalog:\n  a: 1\n...\n")
w("two-docs", "catalog:\n  a: 1\n---\ncatalog:\n  b: 2\n")
w("yaml-directive", "%YAML 1.1\n---\ncatalog:\n  a: 1\n")
w("yaml-directive12", "%YAML 1.2\n---\ncatalog:\n  a: 1\n")
w("tag-directive", "%TAG !e! tag:example.com,2000:\n---\ncatalog:\n  a: !e!x 1\n")
w("bom", "\ufeffcatalog:\n  a: 1\n")
w("crlf", "catalog:\r\n  a: 1\r\npackages:\r\n  - a\r\n")
w("tabs-indent", "catalog:\n\ta: 1\n")
w("tab-after-colon", "catalog:\n  a:\t1\n")
w("trailing-tab", "catalog:\n  a: 1\t\n")
w("dup-key-top", "catalog:\n  a: 1\ncatalog:\n  a: 2\n")
w("dup-key-nested", "catalog:\n  a: 1\n  a: 2\n")
w("dup-key-ignored", "npmScopes:\n  x:\n    a: 1\n    a: 2\ncatalog:\n  r: 1\n")
w("dup-key-ignored-top", "nodeLinker: a\nnodeLinker: b\ncatalog:\n  r: 1\n")
w("dup-quoted", "catalog:\n  a: 1\n  \"a\": 2\n")
w("dup-int-like", "catalog:\n  1: a\n  \"1\": b\n")
w("dup-int-like2", "x:\n  1: a\n  01: b\n  1.0: c\n")
w("merge", "base: &base\n  react: ^18\ncatalog:\n  <<: *base\n  vue: ^3\n")
w("merge-dup", "base: &base\n  react: ^18\ncatalog:\n  <<: *base\n  react: ^19\n")
w("merge-list", "a: &a {x: 1}\nb: &b {y: 2}\ncatalog:\n  <<: [*a, *b]\n")
w("anchor-alias", "v: &v ^18.2.0\ncatalog:\n  react: *v\n  react-dom: *v\n")
w("alias-unknown", "catalog:\n  react: *nope\n")
w("many-aliases", "v: &v ^1\ncatalog:\n" + "".join(f"  p{i}: *v\n" for i in range(3000)))
w("flow", "catalog: {react: ^18.2.0, vue: ^3}\npackages: [a/*, b/*]\n")
w("flow-multiline", "packages: [\n  a/*,\n  b/*\n]\n")
w("flow-trailing-comma", "packages: [a/*, b/*,]\n")
w("null-catalog", "catalog:\ncatalogs:\n")
w("null-named", "catalogs:\n  legacy:\n")
w("catalog-scalar", "catalog: nope\n")
w("catalog-list", "catalog:\n  - a\n")
w("packages-scalar", "packages: a/*\n")
w("packages-nested", "packages:\n  - [a, b]\n")
w("packages-int", "packages:\n  - 1\n  - true\n  - null\n  - ~\n")
w("packages-neg", "packages:\n  - packages/*\n  - '!**/test/**'\n  - !**/x\n")
w("packages-star", "packages:\n  - *\n")
w("packages-quoted-star", "packages:\n  - '*'\n  - \"**\"\n")
w("root-list", "- a\n- b\n")
w("root-scalar", "hello\n")
w("root-null", "~\n")
w("deep", "a:\n" + "".join("  " * (i + 1) + f"k{i}:\n" for i in range(300)) + "  " * 301 + "x: 1\n")
w("long-scalar", "catalog:\n  a: " + "x" * 200000 + "\n")
w("binary", "x: !!binary aGVsbG8=\ncatalog:\n  a: 1\n")
w("set", "x: !!set {a, b}\ncatalog:\n  a: 1\n")
w("timestamp-tag", "x: !!timestamp 2024-01-01\ncatalog:\n  a: 1\n")
w("local-tag-map", "x: !foo {a: 1}\ncatalog:\n  a: 1\n")
w("bare-bang", "x: ! 5\ncatalog:\n  a: 1\n")
w("multiline-plain", "catalog:\n  a: 1.0.0\n    || 2.0.0\n")
w("folded", "catalog:\n  a: >-\n    ^1.0.0\n")
w("literal-keep", "catalog:\n  a: |+\n    ^1.0.0\n\n")
w("quoted-multiline", "catalog:\n  a: \"^1.0.0\n    || ^2\"\n")
w("under-indented-quoted", "catalog:\n  a: \"x\ny\"\n")
w("escape", "catalog:\n  a: \"\\x41\\u0042\\U00000043\\/\"\n")
w("bad-escape", "catalog:\n  a: \"\\q\"\n")
w("single-quote-escape", "catalog:\n  a: 'a\\nb'\n")
w("unicode", "catalog:\n  \u00e9t\u00e9: ^1\n  \U0001F600: ^1\n")
w("nbsp", "catalog:\n  a:\u00a01\n")
w("control", "catalog:\n  a: x\x07y\n")
w("nul", "catalog:\n  a: x\x00y\n")
w("del", "catalog:\n  a: x\x7fy\n")
w("c1", "catalog:\n  a: x\u0085y\n")
w("ls", "catalog:\n  a: x\u2028y\n")
w("colon-in-plain", "catalog:\n  a: npm:foo@1\n  b: a:b:c\n  c: http://x\n")
w("hash-in-plain", "catalog:\n  a: github:u/r#semver:^1\n")
w("at-start", "catalog:\n  a: @scope/x\n")
w("backtick", "catalog:\n  a: `x`\n")
w("percent", "catalog:\n  a: %x\n")
w("pipe-start", "catalog:\n  a: |x\n")
w("gt-start", "catalog:\n  a: >=1.0.0\n")
w("gt-start2", "catalog:\n  a: >1\n")
w("amp-start", "catalog:\n  a: &x\n")
w("star-start", "catalog:\n  a: *\n")
w("bang-start", "catalog:\n  a: !x\n")
w("bracket-start", "catalog:\n  a: [1.0.0\n")
w("brace-start", "catalog:\n  a: {x\n")
w("dash-start", "catalog:\n  a: -1.0.0\n  b: - x\n")
w("q-start", "catalog:\n  a: ?x\n  b: ? x\n")
w("colon-start", "catalog:\n  a: :x\n")
w("comma", "catalog:\n  a: 1,2\n")
w("empty-key", "catalog:\n  : x\n")
w("empty-str-key", "catalog:\n  \"\": x\n")
w("key-no-space", "catalog:\n  a:1\n")
w("indent-odd", "catalog:\n   a: 1\n   b: 2\n")
w("indent-mixed", "catalog:\n  a: 1\n   b: 2\n")
w("indent-less", "catalog:\n    a: 1\n  b: 2\n")
w("seq-under-key-noindent", "packages:\n- a/*\n- b/*\ncatalog:\n  a: 1\n")
w("trailing-ws", "catalog:   \n  a: 1   \n")
w("comment-after", "catalog: # c\n  a: 1 # c\n")
w("no-final-newline", "catalog:\n  a: 1")
w("cr-only", "catalog:\r  a: 1\r")
w("realistic-yarnrc", """\
approvedGitRepositories:
  - "**"
changesetBaseRefs:
  - main
  - origin/main
checksumBehavior: update
compressionLevel: mixed
defaultSemverRangePrefix: ""
enableGlobalCache: false
enableScripts: false
enableTelemetry: 0
httpTimeout: 600000
logFilters:
  - code: YN0002
    level: discard
  - pattern: "foo * bar"
    level: discard
nmHoistingLimits: workspaces
nodeLinker: node-modules
npmAuthToken: "${NPM_TOKEN-}"
npmMinimalAgeGate: 3d
npmPreapprovedPackages:
  - "@my-org/*"
npmRegistryServer: "https://registry.npmjs.org"
npmScopes:
  my-org:
    npmAlwaysAuth: true
    npmAuthToken: ${NPM_TOKEN:-}
    npmRegistryServer: "https://npm.pkg.github.com"
packageExtensions:
  "@babel/core@*":
    dependencies:
      debug: "*"
    peerDependenciesMeta:
      foo:
        optional: true
  react-dom@*:
    peerDependencies:
      react: "*"
  eslint-config-next@npm:^14:
    dependencies:
      next: 14
plugins:
  - checksum: 0a2a35fbed2f33f0df1ceb1db51bf72554201f994eaecb86cbc62a295c3d05f7cc44fa8be8e64fc5e1c0bee4f529a17a0cc429ea9e3486ad467443291d5a8e3b
    path: .yarn/plugins/@yarnpkg/plugin-engines.cjs
    spec: "https://raw.githubusercontent.com/devoto13/yarn-plugin-engines/main/bundles/%40yarnpkg/plugin-engines.js"
supportedArchitectures:
  cpu: [x64, arm64]
  os: [current, linux]
unsafeHttpWhitelist:
  - "*.example.com"
  - localhost
yarnPath: .yarn/releases/yarn-4.12.0.cjs
catalog:
  react: ^18.3.1
  typescript: 5.6
catalogs:
  legacy:
    react: ^17.0.2
""")
w("realistic-pnpm-ws", """\
packages:
  - 'packages/*'
  - "apps/**"
  - '!**/test/**'
catalog:
  react: ^18.3.1
  typescript: 5.6
  '@types/node': 20
catalogs:
  react17:
    react: ^17.0.2
overrides:
  foo: 1.0.0
  bar@<2: '>=2'
  'baz>qux': ^1
  quux: '-'
  n: 9
  '@types/react': npm:types-react@rc
onlyBuiltDependencies:
  - esbuild
patchedDependencies:
  foo@1.0.0: patches/foo@1.0.0.patch
minimumReleaseAge: 1440
nodeLinker: hoisted
shamefullyHoist: true
linkWorkspacePackages: deep
publicHoistPattern:
  - '*eslint*'
peerDependencyRules:
  allowedVersions:
    react: '18'
  ignoreMissing: ['@babel/*']
useNodeVersion: 20.11.0
configDependencies:
  pnpm-plugin-foo: 1.0.0+sha512-30iZtAPgz+LTIYoeivqYo853f02jBYSd5uGnGpkFV0M3xOt9aN73erkgYAmZU43x4VfqcnLxW9Kpg3R5LC4YYw==
allowedDeprecatedVersions:
  request: '*'
""")
w("modules-yaml-old", """\
hoistPattern:
  - '*'
hoistedDependencies:
  /ms/2.1.2:
    ms: private
  /n/9.2.3:
    n: private
included:
  dependencies: true
  devDependencies: true
  optionalDependencies: true
layoutVersion: 5
nodeLinker: isolated
packageManager: pnpm@7.33.7
pendingBuilds: []
prunedAt: Fri, 25 Dec 2026 20:00:00 GMT
publicHoistPattern:
  - '*eslint*'
  - '*prettier*'
registries:
  default: https://registry.npmjs.org/
skipped: []
storeDir: /home/user/.local/share/pnpm/store/v3
virtualStoreDir: .pnpm
""")
w("modules-yaml-quoted-typed", "layoutVersion: \"5\"\nshamefullyHoist: \"true\"\nnodeLinker: isolated\n")
w("modules-yaml-yes", "layoutVersion: 5\nshamefullyHoist: yes\n")
w("modules-yaml-float", "layoutVersion: 5.0\nshamefullyHoist: True\n")
print(n)

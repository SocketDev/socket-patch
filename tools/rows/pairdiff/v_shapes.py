"""Variants for pairdiff.py over the uv, pylock, nuget and cargo bench fixtures: the shapes of the
files a hosted scan reads and rewrites. PM is read from the fixture (which lock it holds)."""
import os, re, json, shutil, subprocess

class Skip(Exception): pass
STEPS = [['scan', '--json'], ['scan', '--json'], ['vex', '-O', '-', '--product', 'pkg:generic/project'], ['scan', '--json', '--dry-run']]
BOM = '\ufeff'

def context(fixture, env, binary, work):
    probe = os.path.join(work, '_probe', 'project')
    if os.path.exists(os.path.dirname(probe)): shutil.rmtree(os.path.dirname(probe))
    os.makedirs(os.path.dirname(probe)); shutil.copytree(fixture, probe, symlinks=True)
    p = subprocess.run([binary, 'scan', '--json', '--cwd', probe], env=env, capture_output=True, timeout=300)
    mods = []
    for e in json.loads(p.stdout)['events']:
        m = re.match(r'pkg:[a-z]+/(.+)@([^@?]+)', e.get('purl', ''))
        if m and e.get('action') == 'applied': mods.append((m.group(1), m.group(2)))
    assert len(mods) >= 2, mods
    return mods

def rd(p):
    with open(p, newline='') as f: return f.read()
def wr(p, text):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w', newline='') as f: f.write(text)
def ed(proj, rel, fn):
    p = os.path.join(proj, rel)
    old = rd(p); new = fn(old)
    assert new != old, 'variant changed nothing in ' + rel
    wr(p, new)
def has(proj, rel): return os.path.exists(os.path.join(proj, rel))
def need(proj, rel):
    if not has(proj, rel): raise Skip('no ' + rel)

V = {}
def variant(f): V[f.__name__] = f; return f
def files_of(p):
    for group in (['uv.lock', 'pyproject.toml'], ['pylock.toml'], ['packages.lock.json', 'nuget.config'], ['Cargo.lock', 'Cargo.toml']):
        if has(p, group[0]): return group
    raise Skip('unknown fixture')

@variant
def control(p, m): pass
@variant
def crlf_all(p, m):
    for rel in files_of(p): ed(p, rel, lambda t: t.replace('\n', '\r\n'))
@variant
def crlf_lock_only(p, m): ed(p, files_of(p)[0], lambda t: t.replace('\n', '\r\n'))
@variant
def crlf_manifest_only(p, m):
    fs = files_of(p)
    if len(fs) < 2: raise Skip('one file')
    ed(p, fs[1], lambda t: t.replace('\n', '\r\n'))
@variant
def mixed_eol(p, m):
    for rel in files_of(p):
        def f(t):
            lines = t.split('\n'); k = len(lines) // 2
            return '\r\n'.join(lines[:k]) + '\r\n' + '\n'.join(lines[k:])
        ed(p, rel, f)
@variant
def one_bare_lf_in_crlf(p, m):
    for rel in files_of(p):
        ed(p, rel, lambda t: t.replace('\n', '\r\n').replace('\r\n', '\n', 1))
@variant
def bom_all(p, m):
    for rel in files_of(p): ed(p, rel, lambda t: BOM + t)
@variant
def bom_crlf_all(p, m):
    for rel in files_of(p): ed(p, rel, lambda t: BOM + t.replace('\n', '\r\n'))
@variant
def no_final_newline(p, m):
    for rel in files_of(p):
        if rd(os.path.join(p, rel)).endswith('\n'): ed(p, rel, lambda t: t.rstrip('\n'))
        else: ed(p, rel, lambda t: t + '\n')
@variant
def extra_blank_lines_at_end(p, m):
    for rel in files_of(p): ed(p, rel, lambda t: t + '\n\n')

# ── uv ────────────────────────────────────────────────────────────────────
def canon_variants(name): return name.replace('-', '_').title()
@variant
def uv_lock_name_spelled_otherwise(p, m):
    need(p, 'uv.lock'); n = m[0][0]
    ed(p, 'uv.lock', lambda t: t.replace('name = "%s"' % n, 'name = "%s"' % canon_variants(n)))
@variant
def uv_lock_duplicate_entry(p, m):
    need(p, 'uv.lock'); n, v = m[0]
    def f(t):
        i = t.index('[[package]]\nname = "%s"\nversion = "%s"' % (n, v)); j = t.index('[[package]]', i + 5)
        return t[:j] + t[i:j] + t[j:]
    ed(p, 'uv.lock', f)
@variant
def uv_lock_two_versions(p, m):
    need(p, 'uv.lock'); n, v = m[0]
    def f(t):
        i = t.index('[[package]]\nname = "%s"\nversion = "%s"' % (n, v)); j = t.index('[[package]]', i + 5)
        other = t[i:j].replace('version = "%s"' % v, 'version = "0.0.1"').replace(v, '0.0.1')
        t = t[:i] + other + t[i:]
        return t.replace('{ name = "%s" }' % n, '{ name = "%s", version = "%s", source = { registry = "https://pypi.org/simple" } }' % (n, v))
    ed(p, 'uv.lock', f)
@variant
def uv_lock_reference_with_marker_and_extra(p, m):
    need(p, 'uv.lock'); n, v = m[0]
    ed(p, 'uv.lock', lambda t: t.replace('{ name = "%s" }' % n, '{ name = "%s", marker = "sys_platform != \'win32\'" }' % n, 1))
@variant
def uv_lock_exclude_newer(p, m):
    need(p, 'uv.lock')
    ed(p, 'uv.lock', lambda t: t.replace('requires-python = ">=3.9"\n', 'requires-python = ">=3.9"\n\n[options]\nexclude-newer = "2024-01-01T00:00:00Z"\n', 1))
@variant
def uv_lock_exclude_newer_package(p, m):
    need(p, 'uv.lock'); n = m[1][0]
    ed(p, 'uv.lock', lambda t: t.replace('requires-python = ">=3.9"\n', 'requires-python = ">=3.9"\n\n[options]\nexclude-newer = "2030-01-01T00:00:00Z"\n\n[options.exclude-newer-package]\n%s = "2020-01-01T00:00:00Z"\n' % n, 1))
@variant
def uv_pyproject_has_tool_uv(p, m):
    need(p, 'uv.lock')
    ed(p, 'pyproject.toml', lambda t: t + '\n[tool.uv]\ndev-dependencies = []\noverride-dependencies = ["left==1.0"]  # mine\n\n[tool.uv.sources]\nleft = { path = "../left" }\n')
@variant
def uv_pyproject_dotted_and_inline(p, m):
    need(p, 'uv.lock')
    ed(p, 'pyproject.toml', lambda t: t + '\n[tool]\nuv.override-dependencies = [\n  "left==1.0",\n]\nuv.sources = { left = { path = "../left" } }\n')
@variant
def uv_pyproject_no_binary(p, m):
    need(p, 'uv.lock'); n = m[0][0]
    ed(p, 'pyproject.toml', lambda t: t + '\n[tool.uv]\nno-binary-package = ["%s"]\n' % n)
@variant
def uv_toml_no_binary(p, m):
    if not (has(p, 'uv.lock') or has(p, 'pylock.toml')): raise Skip('not uv')
    wr(os.path.join(p, 'uv.toml'), 'no-binary-package = ["%s"]\n[pip]\nno-binary = ["%s"]\n' % (m[0][0], m[1][0]))
@variant
def uv_patched_is_direct(p, m):
    need(p, 'uv.lock'); n, v = m[0]
    ed(p, 'pyproject.toml', lambda t: t.replace('dependencies = [\n', 'dependencies = [\n    "%s==%s",\n' % (n, v), 1))
    ed(p, 'uv.lock', lambda t: t.replace('dependencies = [\n', 'dependencies = [\n    { name = "%s" },\n' % n, 1).replace('requires-dist = [', 'requires-dist = [{ name = "%s", specifier = "==%s" }, ' % (n, v), 1))
@variant
def uv_lock_revision_absent_and_extra_tables(p, m):
    need(p, 'uv.lock')
    ed(p, 'uv.lock', lambda t: t.replace('revision = 3\n', '', 1) + '\n[manifest]\nmembers = ["bench-app"]\n')

# ── pylock ────────────────────────────────────────────────────────────────
@variant
def pylock_header_no_binary(p, m):
    need(p, 'pylock.toml'); n = m[0][0]
    ed(p, 'pylock.toml', lambda t: '# This file was autogenerated by uv via the following command:\n#    uv pip compile pyproject.toml -o pylock.toml --no-binary %s\n' % n + t)
@variant
def pylock_header_no_binary_all(p, m):
    need(p, 'pylock.toml')
    ed(p, 'pylock.toml', lambda t: '# This file was autogenerated by uv via the following command:\r\n#    uv pip compile pyproject.toml -o pylock.toml --no-binary :all: --only-binary %s\r\n' % m[1][0] + t)
@variant
def pylock_created_by_pip(p, m):
    need(p, 'pylock.toml')
    ed(p, 'pylock.toml', lambda t: ('#    uv pip compile pyproject.toml --no-binary :all:\n' + t).replace('created-by = "uv"', 'created-by = "pip"'))
@variant
def pylock_name_spelled_otherwise(p, m):
    need(p, 'pylock.toml'); n = m[0][0]
    ed(p, 'pylock.toml', lambda t: t.replace('name = "%s"' % n, 'name = "%s"' % canon_variants(n)))
@variant
def pylock_duplicate_entry(p, m):
    need(p, 'pylock.toml'); n, v = m[0]
    def f(t):
        i = t.index('[[packages]]\nname = "%s"\nversion = "%s"' % (n, v)); j = t.index('[[packages]]', i + 5)
        return t[:j] + t[i:j] + t[j:]
    ed(p, 'pylock.toml', f)
@variant
def pylock_entry_with_marker_twice(p, m):
    need(p, 'pylock.toml'); n, v = m[0]
    def f(t):
        i = t.index('[[packages]]\nname = "%s"\nversion = "%s"' % (n, v)); j = t.index('[[packages]]', i + 5)
        a = t[i:j].replace('version = "%s"\n' % v, 'version = "%s"\nmarker = "sys_platform == \'linux\'"\n' % v)
        b = t[i:j].replace('version = "%s"\n' % v, 'version = "%s"\nmarker = "sys_platform != \'linux\'"\n' % v)
        return t[:i] + a + b + t[j:]
    ed(p, 'pylock.toml', f)
@variant
def pylock_second_named_lock(p, m):
    need(p, 'pylock.toml')
    wr(os.path.join(p, 'pylock.dev.toml'), rd(os.path.join(p, 'pylock.toml')).replace('\n', '\r\n'))
@variant
def pylock_wheels_multiline(p, m):
    need(p, 'pylock.toml')
    ed(p, 'pylock.toml', lambda t: re.sub(r'wheels = \[\{ (.*) \}\]\n', lambda mm: 'wheels = [\n    { %s },\n]\n' % mm.group(1), t))

# ── nuget ─────────────────────────────────────────────────────────────────
def lock_json(p): return json.loads(rd(os.path.join(p, 'packages.lock.json')).lstrip(BOM))
def find_id(doc, name):
    for fw, deps in doc['dependencies'].items():
        for k in deps:
            if k.lower() == name.lower(): return fw, k
    raise AssertionError(name)
def put_lock(p, doc, indent=2): wr(os.path.join(p, 'packages.lock.json'), json.dumps(doc, indent=indent))
@variant
def nuget_lock_minified(p, m):
    need(p, 'packages.lock.json'); wr(os.path.join(p, 'packages.lock.json'), json.dumps(lock_json(p), separators=(',', ':')))
@variant
def nuget_lock_tabs(p, m):
    need(p, 'packages.lock.json'); put_lock(p, lock_json(p), '\t')
@variant
def nuget_lock_two_frameworks_same(p, m):
    need(p, 'packages.lock.json'); d = lock_json(p)
    d['dependencies']['net9.0'] = json.loads(json.dumps(d['dependencies']['net8.0'])); put_lock(p, d)
@variant
def nuget_lock_two_frameworks_other_version(p, m):
    need(p, 'packages.lock.json'); d = lock_json(p)
    fw, k = find_id(d, m[0][0])
    d['dependencies']['net9.0'] = json.loads(json.dumps(d['dependencies']['net8.0']))
    d['dependencies']['net9.0'][k]['resolved'] = '0.0.1'; put_lock(p, d)
@variant
def nuget_lock_id_lowercase(p, m):
    need(p, 'packages.lock.json'); d = lock_json(p)
    fw, k = find_id(d, m[0][0]); deps = d['dependencies'][fw]
    d['dependencies'][fw] = {(kk.lower() if kk == k else kk): vv for kk, vv in deps.items()}; put_lock(p, d)
@variant
def nuget_lock_no_content_hash(p, m):
    need(p, 'packages.lock.json'); d = lock_json(p)
    fw, k = find_id(d, m[0][0]); del d['dependencies'][fw][k]['contentHash']; put_lock(p, d)
@variant
def nuget_lock_version_spelled_otherwise(p, m):
    need(p, 'packages.lock.json'); d = lock_json(p)
    fw, k = find_id(d, m[0][0]); d['dependencies'][fw][k]['resolved'] += '.0'
    fw, k = find_id(d, m[1][0]); d['dependencies'][fw][k]['resolved'] = '0' + d['dependencies'][fw][k]['resolved']; put_lock(p, d)
@variant
def nuget_lock_same_id_twice_by_case(p, m):
    need(p, 'packages.lock.json'); d = lock_json(p)
    fw, k = find_id(d, m[0][0]); d['dependencies'][fw][k.upper()] = dict(d['dependencies'][fw][k], resolved='0.0.2'); put_lock(p, d)
@variant
def nuget_config_missing(p, m):
    need(p, 'nuget.config'); os.remove(os.path.join(p, 'nuget.config'))
@variant
def nuget_config_has_mapping(p, m):
    need(p, 'nuget.config')
    ed(p, 'nuget.config', lambda t: t.replace('</configuration>', '  <packageSourceMapping>\n    <packageSource key="nuget.org">\n      <package pattern="*" />\n      <package pattern="%s" />\n    </packageSource>\n  </packageSourceMapping>\n</configuration>' % m[0][0]))
@variant
def nuget_config_has_mapping_for_other_source(p, m):
    need(p, 'nuget.config')
    ed(p, 'nuget.config', lambda t: t.replace('  </packageSources>', '    <add key="corp" value="https://nuget.example.test/v3/index.json" />\n  </packageSources>\n  <packageSourceMapping>\n    <packageSource key="corp">\n      <package pattern="%s*" />\n    </packageSource>\n    <packageSource key="nuget.org">\n      <package pattern="*" />\n    </packageSource>\n  </packageSourceMapping>' % m[0][0][:4]))
@variant
def nuget_config_comments_and_spelling(p, m):
    need(p, 'nuget.config')
    ed(p, 'nuget.config', lambda t: t.replace('<packageSources>', '<!-- sources -->\n  <packageSources >').replace('<clear />', '<clear/><!-- none inherited -->').replace("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n", ''))
@variant
def nuget_config_capitalised_name(p, m):
    need(p, 'nuget.config'); os.rename(os.path.join(p, 'nuget.config'), os.path.join(p, 'NuGet.Config'))
@variant
def nuget_config_disabled_and_credentials(p, m):
    need(p, 'nuget.config')
    ed(p, 'nuget.config', lambda t: t.replace('</configuration>', '  <disabledPackageSources>\n    <add key="old" value="true" />\n  </disabledPackageSources>\n  <packageSourceCredentials>\n    <nuget.org>\n      <add key="Username" value="u" />\n    </nuget.org>\n  </packageSourceCredentials>\n</configuration>'))
@variant
def nuget_cpm(p, m):
    need(p, 'packages.lock.json')
    wr(os.path.join(p, 'Directory.Packages.props'), '<Project>\n  <PropertyGroup>\n    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>\n  </PropertyGroup>\n  <ItemGroup>\n    <PackageVersion Include="%s" Version="%s" />\n  </ItemGroup>\n</Project>\n' % m[0])

# ── cargo ─────────────────────────────────────────────────────────────────
def dep_line(t, n):
    mm = re.search(r'^%s = .*$' % re.escape(n), t, re.M)
    if not mm: raise Skip('%s is not a direct dependency' % n)
    return mm.group(0)
def cargo_direct(p, m):
    t = rd(os.path.join(p, 'Cargo.toml')); return [(n, v) for n, v in m if re.search(r'^%s = ' % re.escape(n), t, re.M)]
def swap(p, n, new):
    ed(p, 'Cargo.toml', lambda t: t.replace(dep_line(t, n), new))
@variant
def cargo_dep_inline_with_features(p, m):
    need(p, 'Cargo.toml'); d = cargo_direct(p, m)
    swap(p, d[0][0], '%s = { version = "%s", features = ["std"], default-features = false } # pinned' % d[0])
    swap(p, d[1][0], '%s={version="%s",optional=false}' % d[1])
@variant
def cargo_dep_table_form(p, m):
    need(p, 'Cargo.toml'); d = cargo_direct(p, m)
    def f(t):
        t = t.replace(dep_line(t, d[0][0]) + '\n', '')
        return t + '\n[dependencies.%s]\nversion = "%s"\nfeatures = []\n' % d[0]
    ed(p, 'Cargo.toml', f)
@variant
def cargo_dep_dotted_and_quoted(p, m):
    need(p, 'Cargo.toml'); d = cargo_direct(p, m)
    swap(p, d[0][0], '%s.version = "%s"' % d[0])
    swap(p, d[1][0], '"%s" = "%s"' % d[1])
    if len(d) > 2: swap(p, d[2][0], "'%s' = '%s'" % d[2])
@variant
def cargo_dep_renamed(p, m):
    need(p, 'Cargo.toml'); d = cargo_direct(p, m)
    swap(p, d[0][0], 'alias_one = { package = "%s", version = "%s" }' % d[0])
    swap(p, d[1][0], '%s = { package = "%s", version = "%s" }' % ((d[1][0],) + d[1]))
@variant
def cargo_dep_other_registry(p, m):
    need(p, 'Cargo.toml'); d = cargo_direct(p, m)
    swap(p, d[0][0], '%s = { version = "%s", registry = "corp" }' % d[0])
    wr(os.path.join(p, '.cargo/config.toml'), '[registries.corp]\nindex = "sparse+https://cargo.example.test/index/"\n')
@variant
def cargo_dep_requirement_operators(p, m):
    need(p, 'Cargo.toml'); d = cargo_direct(p, m)
    swap(p, d[0][0], '%s = "=%s"' % d[0])
    swap(p, d[1][0], '%s = ">=%s, <%d"' % (d[1][0], d[1][1], int(d[1][1].split('.')[0]) + 1))
    if len(d) > 2: swap(p, d[2][0], '%s = "%s"' % (d[2][0], d[2][1].split('.')[0]))
@variant
def cargo_dep_in_dev_build_target(p, m):
    need(p, 'Cargo.toml'); d = cargo_direct(p, m)
    def f(t):
        for n, v in d[:2]: t = t.replace(dep_line(t, n) + '\n', '')
        return t + '\n[dev-dependencies]\n%s = "%s"\n\n[target.\'cfg(unix)\'.dependencies]\n%s = "%s"\n\n[build-dependencies]\n%s = "%s"\n' % (d[0] + d[1] + d[0])
    ed(p, 'Cargo.toml', f)
@variant
def cargo_dep_workspace_inherited(p, m):
    need(p, 'Cargo.toml'); d = cargo_direct(p, m)
    def f(t):
        t = t.replace(dep_line(t, d[0][0]), '%s.workspace = true' % d[0][0]).replace(dep_line(t, d[1][0]), '%s = { workspace = true }' % d[1][0])
        return t + '\n[workspace]\n\n[workspace.dependencies]\n%s = "%s"\n%s = { version = "%s" }\n' % (d[0] + d[1])
    ed(p, 'Cargo.toml', f)
@variant
def cargo_dep_lookalike_and_commented(p, m):
    need(p, 'Cargo.toml'); d = cargo_direct(p, m)
    ed(p, 'Cargo.toml', lambda t: t.replace(dep_line(t, d[0][0]), '# %s = "0.0.1"\n%s-extra = { package = "%s", version = "%s" }\n%s' % (d[0][0], d[0][0], d[1][0], d[1][1], dep_line(t, d[0][0]))))
@variant
def cargo_existing_patch_table(p, m):
    need(p, 'Cargo.toml'); d = cargo_direct(p, m)
    ed(p, 'Cargo.toml', lambda t: t + '\n[patch.crates-io]\n%s = { path = "vendor/%s" }\nsomething-else = { git = "https://example.test/x.git" }\n' % (d[0][0], d[0][0]))
@variant
def cargo_existing_config_mirror(p, m):
    need(p, 'Cargo.toml')
    wr(os.path.join(p, '.cargo/config.toml'), '[source.crates-io]\nreplace-with = "corp"\n\n[source.corp]\nregistry = "sparse+https://cargo.example.test/index/"\n\n[net]\noffline = false\n')
@variant
def cargo_existing_config_crlf_no_newline(p, m):
    need(p, 'Cargo.toml')
    wr(os.path.join(p, '.cargo/config.toml'), '[build]\r\njobs = 2\r\n\r\n[registries.mine]\r\nindex = "sparse+https://cargo.example.test/index/"')
@variant
def cargo_lock_two_versions(p, m):
    need(p, 'Cargo.toml'); n, v = m[0]
    def f(t):
        i = t.index('[[package]]\nname = "%s"\nversion = "%s"' % (n, v)); j = t.index('[[package]]', i + 5)
        return t[:i] + t[i:j].replace('version = "%s"' % v, 'version = "0.0.1"') + t[i:j] + t[j:]
    ed(p, 'Cargo.lock', f)
@variant
def cargo_lock_v3(p, m):
    need(p, 'Cargo.toml'); ed(p, 'Cargo.lock', lambda t: t.replace('version = 4\n', 'version = 3\n', 1))
@variant
def cargo_lock_missing(p, m):
    need(p, 'Cargo.toml'); os.remove(os.path.join(p, 'Cargo.lock'))

VARIANTS = V

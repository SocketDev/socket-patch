"""Gradle variants for pairdiff.py: lock-file shapes and declaration shapes."""
import os, re, shutil, subprocess

class Skip(Exception): pass
STEPS = [['scan', '--json'], ['scan', '--json'], ['vex', '-O', '-', '--product', 'pkg:generic/project'], ['rollback', '--json'], ['scan', '--json', '--dry-run']]
BOM = '\ufeff'

def context(fixture, env, binary, work):
    """The patched modules, learned from one scan of a copy: (group, artifact, base, suffixed)."""
    probe = os.path.join(work, '_probe', 'project')
    if os.path.exists(os.path.dirname(probe)):
        shutil.rmtree(os.path.dirname(probe))
    os.makedirs(os.path.dirname(probe)); shutil.copytree(fixture, probe, symlinks=True)
    subprocess.run([binary, 'scan', '--json', '--cwd', probe], env=env, capture_output=True, timeout=300)
    old = dict(coords(l) for l in open(os.path.join(fixture, 'gradle.lockfile')) if coords(l))
    new = dict(coords(l) for l in open(os.path.join(probe, 'gradle.lockfile')) if coords(l))
    mods = [(ga.split(':')[0], ga.split(':')[1], old[ga], new[ga]) for ga in old if new.get(ga) != old[ga]]
    assert len(mods) >= 3, mods
    return mods

def coords(line):
    line = line.strip()
    if not line or line.startswith('#') or line.startswith('empty'): return None
    c = line.split('=')[0].split(':')
    return (c[0] + ':' + c[1], c[2]) if len(c) == 3 else None

def lock(proj, rel='gradle.lockfile'): return os.path.join(proj, rel)
def rd(p):
    with open(p, newline='') as f: return f.read()
def wr(p, text):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w', newline='') as f: f.write(text)
def edit(proj, fn, rel='gradle.lockfile'): wr(lock(proj, rel), fn(rd(lock(proj, rel))))
def line_of(text, m, v=None):
    want = '%s:%s:%s' % (m[0], m[1], v or m[2])
    for l in text.split('\n'):
        if l.split('=')[0] == want: return l
    raise AssertionError(want)

V = {}
def variant(f): V[f.__name__] = f; return f

@variant
def control(p, m): pass
@variant
def lock_crlf(p, m): edit(p, lambda t: t.replace('\n', '\r\n'))
@variant
def lock_bom(p, m): edit(p, lambda t: BOM + t)
@variant
def lock_bom_first_entry(p, m):
    # No comment header: the first line is a patched entry behind a BOM.
    def f(t):
        l = line_of(t, m[0]); rest = [x for x in t.split('\n') if x != l and not x.startswith('#')]
        return BOM + l + '\n' + '\n'.join(rest)
    edit(p, f)
@variant
def lock_bom_crlf(p, m): edit(p, lambda t: BOM + t.replace('\n', '\r\n'))
@variant
def lock_no_final_newline(p, m): edit(p, lambda t: t.rstrip('\n'))
@variant
def lock_patched_last_unterminated(p, m):
    def f(t):
        l = line_of(t, m[1]); rest = [x for x in t.rstrip('\n').split('\n') if x != l]
        return '\n'.join(rest) + '\n' + l
    edit(p, f)
@variant
def lock_dup_entry(p, m):
    def f(t):
        l = line_of(t, m[0])
        return t.replace(l + '\n', l + '\n' + l.split('=')[0] + '=testRuntimeClasspath\n')
    edit(p, f)
@variant
def lock_suffixed_beside_base(p, m):
    def f(t):
        for mod in m[:2]:
            l = line_of(t, mod)
            t = t.replace(l + '\n', '%s:%s:%s=testCompileClasspath\n' % (mod[0], mod[1], mod[3]) + l + '\n')
        return t
    edit(p, f)
@variant
def lock_suffixed_beside_base_crlf_last(p, m):
    def f(t):
        mod = m[2]; l = line_of(t, mod)
        rest = [x for x in t.rstrip('\n').split('\n') if x != l]
        rest.insert(4, '%s:%s:%s=testCompileClasspath' % (mod[0], mod[1], mod[3]))
        return '\r\n'.join(rest) + '\r\n\r\n' + l
    edit(p, f)
@variant
def lock_indent(p, m):
    def f(t):
        for mod in m:
            l = line_of(t, mod); c, tail = l.split('=', 1)
            t = t.replace(l, '  ' + c + ' = ' + tail.replace(',', ' , ') + '  ')
        return t
    edit(p, f)
@variant
def lock_no_tail(p, m):
    def f(t):
        for mod in m[:2]:
            l = line_of(t, mod); t = t.replace(l, l.split('=')[0])
        return t
    edit(p, f)
@variant
def lock_blank_and_comments(p, m):
    def f(t):
        for mod in m:
            l = line_of(t, mod); t = t.replace(l + '\n', '\n# pinned by hand\n' + l + '\t\n\n')
        return t
    edit(p, f)
@variant
def lock_mixed_eol(p, m):
    def f(t):
        for mod in m[:3]:
            l = line_of(t, mod); t = t.replace(l + '\n', l + '\r\n')
        return t
    edit(p, f)
@variant
def lock_interior_bom(p, m):
    def f(t):
        l = line_of(t, m[0]); return t.replace(l, BOM + l)
    edit(p, f)
@variant
def lock_higher_version(p, m):
    def f(t):
        mod = m[0]; l = line_of(t, mod)
        hi = '%s:%s:99.0.0=testRuntimeClasspath' % (mod[0], mod[1])
        return t.replace(l + '\n', l + '\n' + hi + '\n')
    edit(p, f)
@variant
def lock_lower_version_too(p, m):
    def f(t):
        mod = m[0]; l = line_of(t, mod)
        lo = '%s:%s:0.0.1=testRuntimeClasspath' % (mod[0], mod[1])
        return t.replace(l + '\n', lo + '\n' + l + '\n')
    edit(p, f)
@variant
def lock_other_version_only(p, m):
    def f(t):
        mod = m[0]; l = line_of(t, mod)
        return t.replace(l, '%s:%s:0.0.1=%s' % (mod[0], mod[1], l.split('=', 1)[1]))
    edit(p, f)
@variant
def lock_buildscript(p, m):
    t = rd(lock(p))
    wr(lock(p, 'buildscript-gradle.lockfile'), '# buildscript\r\n' + line_of(t, m[0]).split('=')[0] + '=classpath\r\n' + line_of(t, m[3]).split('=')[0] + '=classpath\r\nempty=\r\n')
@variant
def lock_settings(p, m):
    t = rd(lock(p))
    wr(lock(p, 'settings-gradle.lockfile'), line_of(t, m[1]).split('=')[0] + '=classpath\nempty=\n')
@variant
def lock_legacy_layout(p, m):
    t = rd(lock(p)); os.remove(lock(p))
    for conf in ('compileClasspath', 'runtimeClasspath'):
        body = '\n'.join(l.split('=')[0] for l in t.split('\n') if l and not l.startswith('#') and not l.startswith('empty'))
        wr(lock(p, 'gradle/dependency-locks/%s.lockfile' % conf), '# legacy\n' + body + '\n')
@variant
def lock_subproject(p, m):
    t = rd(lock(p))
    wr(os.path.join(p, 'settings.gradle'), rd(os.path.join(p, 'settings.gradle')) + "include 'lib'\n")
    wr(os.path.join(p, 'lib/build.gradle'), "plugins { id 'java-library' }\nrepositories { mavenCentral() }\ndependencyLocking { lockAllConfigurations() }\ndependencies {\n    api '%s:%s:%s'\n    api '%s:%s:%s'\n}\n" % (m[0][:3] + m[4][:3]))
    wr(lock(p, 'lib/gradle.lockfile'), BOM + (line_of(t, m[0]) + '\n' + line_of(t, m[4]) + '\nempty=annotationProcessor').replace('\n', '\r\n'))
@variant
def lock_missing(p, m): os.remove(lock(p))
@variant
def lock_empty_file(p, m): wr(lock(p), '')
@variant
def lock_header_only(p, m): wr(lock(p), '# This is a Gradle generated file for dependency locking.\nempty=compileClasspath,runtimeClasspath\n')
@variant
def lock_same_ga_three_lines(p, m):
    def f(t):
        mod = m[0]; l = line_of(t, mod); c = '%s:%s' % mod[:2]
        return t.replace(l + '\n', '%s:%s=a\n%s:%s=b\n%s:%s=c,a\n%s:%s=d\n' % (c, mod[2], c, mod[3], c, mod[2], c, mod[3]))
    edit(p, f)
@variant
def lock_malformed_lines(p, m):
    def f(t):
        l = line_of(t, m[0]); return t.replace(l + '\n', 'not a lock line\n' + l + '\n::=x\n')
    edit(p, f)

def script(p, fn, rel='build.gradle'): wr(os.path.join(p, rel), fn(rd(os.path.join(p, rel))))
def decl(t, mod): return "    implementation '%s:%s:%s'" % mod[:3]

@variant
def decl_map(p, m):
    def f(t):
        for mod in m[:3]:
            t = t.replace(decl(t, mod), "    implementation group: '%s', name: '%s', version: '%s'" % mod[:3])
        return t
    script(p, f)
@variant
def decl_double_quotes_parens(p, m):
    def f(t):
        for mod in m:
            t = t.replace(decl(t, mod), '    implementation("%s:%s:%s")' % mod[:3])
        return t
    script(p, f)
@variant
def decl_kts(p, m):
    t = rd(os.path.join(p, 'build.gradle')); os.remove(os.path.join(p, 'build.gradle'))
    t = re.sub(r"implementation '([^']+)'", r'implementation("\1")', t).replace("id 'java'", 'java')
    wr(os.path.join(p, 'build.gradle.kts'), t)
    s = rd(os.path.join(p, 'settings.gradle')); os.remove(os.path.join(p, 'settings.gradle'))
    wr(os.path.join(p, 'settings.gradle.kts'), s.replace("'", '"'))
@variant
def decl_range_and_prefix(p, m):
    def f(t):
        t = t.replace(decl(t, m[0]), "    implementation '%s:%s:[0.1,99.0)'" % m[0][:2])
        t = t.replace(decl(t, m[1]), "    implementation '%s:%s:%s.+'" % (m[1][0], m[1][1], m[1][2].split('.')[0]))
        t = t.replace(decl(t, m[2]), "    implementation '%s:%s:+'" % m[2][:2])
        return t
    script(p, f)
@variant
def decl_latest(p, m):
    script(p, lambda t: t.replace(decl(t, m[0]), "    implementation '%s:%s:latest.release'" % m[0][:2]))
@variant
def decl_strictly(p, m):
    def f(t):
        t = t.replace(decl(t, m[0]), "    implementation('%s:%s') { version { strictly '%s' } }" % m[0][:3])
        t = t.replace(decl(t, m[1]), "    implementation '%s:%s:%s!!'" % m[1][:3])
        t = t.replace(decl(t, m[2]), "    implementation('%s:%s') { version { strictly '[0.1, %s['; prefer '0.2' } }" % m[2][:3])
        return t
    script(p, f)
@variant
def decl_classifier(p, m):
    script(p, lambda t: t.replace(decl(t, m[0]), decl(t, m[0])[:-1] + ":sources'"))
@variant
def decl_catalog(p, m):
    libs = ['[versions]', 'one = "%s"' % m[0][2], '', '[libraries]']
    libs.append('one = { module = "%s:%s", version.ref = "one" }' % m[0][:2])
    libs.append('two = { group = "%s", name = "%s", version = "%s" }' % m[1][:3])
    libs.append('three = "%s:%s:%s"' % m[2][:3])
    wr(os.path.join(p, 'gradle/libs.versions.toml'), '\n'.join(libs) + '\n')
    def f(t):
        for mod, alias in zip(m[:3], ('one', 'two', 'three')):
            t = t.replace(decl(t, mod), '    implementation libs.%s' % alias)
        return t
    script(p, f)
@variant
def decl_settings_classpath(p, m):
    script(p, lambda t: "buildscript {\n    repositories { mavenCentral() }\n    dependencies { classpath '%s:%s:%s' }\n}\n" % m[0][:3] + t, 'settings.gradle')
@variant
def decl_exclusive_content(p, m):
    script(p, lambda t: t.replace('repositories {\n    mavenCentral()', "repositories {\n    exclusiveContent {\n        forRepository { maven { url 'https://repo.example.test/m2' } }\n        filter { includeGroup '%s' }\n    }\n    mavenCentral()" % m[0][0]))
@variant
def decl_constraints_platform(p, m):
    def f(t):
        t = t.replace(decl(t, m[0]), "    constraints { implementation('%s:%s:%s') }\n    implementation '%s:%s'" % (m[0][:3] + m[0][:2]))
        t = t.replace(decl(t, m[1]), "    implementation platform('%s:%s:%s')" % m[1][:3])
        t = t.replace(decl(t, m[2]), "    implementation enforcedPlatform('%s:%s:%s')" % m[2][:3])
        return t
    script(p, f)
@variant
def decl_no_version_and_variable(p, m):
    def f(t):
        t = t.replace(decl(t, m[0]), "    implementation '%s:%s'" % m[0][:2])
        t = t.replace(decl(t, m[1]), '    implementation "%s:%s:$libVersion"' % m[1][:2])
        t = t.replace(decl(t, m[2]), '    implementation "%s:%s:${libs2}"' % m[2][:2])
        return "def libVersion = '%s'\next.libs2 = '%s'\n" % (m[1][2], m[2][2]) + t
    script(p, f)
@variant
def decl_twice_and_subproject(p, m):
    wr(os.path.join(p, 'settings.gradle'), rd(os.path.join(p, 'settings.gradle')) + "include 'lib'\n")
    wr(os.path.join(p, 'lib/build.gradle'), "plugins { id 'java-library' }\ndependencies {\n    api '%s:%s:[0.1,99.0)'\n    api group: '%s', name: '%s', version: '%s'\n    testImplementation '%s:%s:%s:tests'\n}\n" % (m[0][:2] + m[1][:3] + m[2][:3]))
    script(p, lambda t: t.replace(decl(t, m[0]), decl(t, m[0]) + '\n' + decl(t, m[0]).replace(m[0][2], '0.0.1')))
@variant
def decl_included_build_and_buildsrc(p, m):
    wr(os.path.join(p, 'settings.gradle'), rd(os.path.join(p, 'settings.gradle')) + "includeBuild 'tools'\n")
    wr(os.path.join(p, 'tools/settings.gradle'), "rootProject.name = 'tools'\n")
    wr(os.path.join(p, 'tools/build.gradle'), "plugins { id 'java' }\ndependencies { implementation '%s:%s:%s' }\n" % m[0][:3])
    wr(os.path.join(p, 'tools/gradle.lockfile'), '%s:%s:%s=compileClasspath\nempty=\n' % m[0][:3])
    wr(os.path.join(p, 'buildSrc/build.gradle'), "plugins { id 'groovy' }\ndependencies { implementation '%s:%s:%s' }\n" % m[1][:3])
    wr(os.path.join(p, 'buildSrc/gradle.lockfile'), '%s:%s:%s=compileClasspath' % m[1][:3])
@variant
def verification_metadata(p, m):
    comps = ''.join('      <component group="%s" name="%s" version="%s">\n         <artifact name="%s-%s.jar">\n            <sha256 value="%s" origin="Generated by Gradle"/>\n         </artifact>\n      </component>\n' % (mod[0], mod[1], mod[2], mod[1], mod[2], 'ab' * 32) for mod in m)
    wr(os.path.join(p, 'gradle/verification-metadata.xml'), '<?xml version="1.0" encoding="UTF-8"?>\n<verification-metadata xmlns="https://schema.gradle.org/dependency-verification" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="https://schema.gradle.org/dependency-verification https://schema.gradle.org/dependency-verification/dependency-verification-1.3.xsd">\n   <configuration>\n      <verify-metadata>true</verify-metadata>\n      <verify-signatures>false</verify-signatures>\n   </configuration>\n   <components>\n' + comps + '   </components>\n</verification-metadata>\n')

VARIANTS = V

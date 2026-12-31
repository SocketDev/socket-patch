#!/usr/bin/env python3
"""Turn a bench fixture's pristine project into a workspace-shaped one, in place.

usage: mkws.py <fx dir> <pm> [<pm> ...]     pm: cargo npm pnpm uv gradle maven golang
The first run keeps the project as generated in <fx dir>/<pm>/<pm>-hosted/pristine/project.flat;
a later run starts from that copy again. Prints the files it wrote or changed (relative to the
project), one line per pm, for hostfuzz.py's file arguments.

The shapes (what the generated fixtures lack; filefuzz/README.md's last caveat):
  cargo   [workspace] members (a glob, a path), exclude, [workspace.dependencies]; a member that
          takes a root dependency by `workspace = true`, one by a table, a path dependency
  npm     "workspaces" (a glob and a negation), two members, the lock's link and member entries
  pnpm    pnpm-workspace.yaml (packages, a negation, catalog, catalogs), a member by `catalog:`
          and `workspace:*`, the lock's importer and catalogs
  uv      [tool.uv.workspace] members and exclude, [tool.uv.sources], a member, the lock's manifest
  gradle  a Kotlin subproject, a version catalog, buildSrc, an included build, an applied script,
          gradle.properties, a second lockfile
  maven   a reactor: modules, dependencyManagement by a property, a child with a parent, .mvn/
  golang  go.work (use, replace), a second module with its go.sum
"""
import json, os, re, shutil, sys
fx = sys.argv[1]

def w(root, rel, text):
    p = os.path.join(root, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w", encoding="utf-8").write(text); return rel

def cargo(P):
    t = open(os.path.join(P, "Cargo.toml")).read()
    deps = re.findall(r'(?m)^([A-Za-z0-9_-]+) = "([^"]+)"$', t.split("[dependencies]")[1])
    (d0, v0), (d1, v1) = deps[0], deps[-1]
    out = [w(P, "Cargo.toml", t + f'\n[workspace]\nmembers = ["crates/*", "tools/gen"]\nexclude = ["crates/old"]\nresolver = "2"\n\n[workspace.package]\nedition = "2021"\n\n[workspace.dependencies]\n{d0} = "{v0}"\n{d1} = {{ version = "{v1}", default-features = false }}\n')]
    out.append(w(P, "crates/alpha/Cargo.toml", f'[package]\nname = "alpha"\nversion = "0.1.0"\nedition.workspace = true\n\n[dependencies]\n{d0} = {{ workspace = true }}\nbeta = {{ path = "../beta" }}\n\n[dependencies.{d1}]\nworkspace = true\n'))
    out.append(w(P, "crates/beta/Cargo.toml", f'[package]\nname = "beta"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies.{d1}]\nversion = "{v1}"\n\n[target.\'cfg(unix)\'.dependencies]\n{d0} = "{v0}"\n'))
    out.append(w(P, "crates/old/Cargo.toml", f'[package]\nname = "old"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n{d0} = "{v0}"\n'))
    out.append(w(P, "tools/gen/Cargo.toml", f'[package]\nname = "gen"\nversion = "0.1.0"\nedition = "2021"\n\n[build-dependencies]\n{d0} = "{v0}"\n'))
    for m in ("crates/alpha", "crates/beta", "crates/old", "tools/gen"):
        w(P, m + "/src/lib.rs", "")
    lock = open(os.path.join(P, "Cargo.lock")).read()
    lock += f'\n[[package]]\nname = "alpha"\nversion = "0.1.0"\ndependencies = [\n "beta",\n "{d0}",\n "{d1}",\n]\n\n[[package]]\nname = "beta"\nversion = "0.1.0"\ndependencies = [\n "{d0}",\n "{d1}",\n]\n\n[[package]]\nname = "gen"\nversion = "0.1.0"\ndependencies = [\n "{d0}",\n]\n'
    out.append(w(P, "Cargo.lock", lock))
    return out

def npm(P):
    pj = json.load(open(os.path.join(P, "package.json")))
    (d0, r0), (d1, r1) = list(pj["dependencies"].items())[0], list(pj["dependencies"].items())[-1]
    pj["workspaces"] = ["packages/*", "!packages/old"]
    out = [w(P, "package.json", json.dumps(pj, indent=2) + "\n")]
    a = {"name": "@bench/a", "version": "1.0.0", "dependencies": {d0: r0, "@bench/b": "*"}}
    b = {"name": "@bench/b", "version": "1.0.0", "dependencies": {d1: r1}, "peerDependencies": {d0: r0}}
    out.append(w(P, "packages/a/package.json", json.dumps(a, indent=2) + "\n"))
    out.append(w(P, "packages/b/package.json", json.dumps(b, indent=2) + "\n"))
    lock = json.load(open(os.path.join(P, "package-lock.json")))
    lock["packages"][""]["workspaces"] = pj["workspaces"]
    lock["packages"]["packages/a"] = a; lock["packages"]["packages/b"] = b
    lock["packages"]["node_modules/@bench/a"] = {"resolved": "packages/a", "link": True}
    lock["packages"]["node_modules/@bench/b"] = {"resolved": "packages/b", "link": True}
    out.append(w(P, "package-lock.json", json.dumps(lock, indent=2) + "\n"))
    os.makedirs(os.path.join(P, "node_modules/@bench"), exist_ok=True)
    for m in "ab":
        l = os.path.join(P, "node_modules/@bench", m)
        if not os.path.lexists(l): os.symlink("../../packages/" + m, l)
    return out

def pnpm(P):
    pj = json.load(open(os.path.join(P, "package.json")))
    (d0, r0), (d1, r1) = list(pj["dependencies"].items())[0], list(pj["dependencies"].items())[-1]
    lock = open(os.path.join(P, "pnpm-lock.yaml")).read()
    ver = lambda d: re.search(r"(?m)^      %s:\n        specifier: .*\n        version: (\S+)$" % re.escape(d), lock).group(1)
    v0, v1 = ver(d0), ver(d1)
    out = [w(P, "pnpm-workspace.yaml", f"packages:\n  - 'packages/*'\n  - '!packages/old'\n\ncatalog:\n  {d0}: {r0}\n\ncatalogs:\n  legacy:\n    {d1}: '{r1}'\n\nonlyBuiltDependencies:\n  - {d0}\n")]
    a = {"name": "@bench/a", "version": "1.0.0", "dependencies": {d0: "catalog:", d1: "catalog:legacy", "@bench/b": "workspace:*"}}
    b = {"name": "@bench/b", "version": "1.0.0", "dependencies": {d1: r1}}
    out.append(w(P, "packages/a/package.json", json.dumps(a, indent=2) + "\n"))
    out.append(w(P, "packages/b/package.json", json.dumps(b, indent=2) + "\n"))
    imp = (f"  packages/a:\n    dependencies:\n      '@bench/b':\n        specifier: workspace:*\n        version: link:../b\n      {d0}:\n        specifier: 'catalog:'\n        version: {v0}\n"
           f"      {d1}:\n        specifier: catalog:legacy\n        version: {v1}\n\n  packages/b:\n    dependencies:\n      {d1}:\n        specifier: {r1}\n        version: {v1}\n\n")
    cat = f"catalogs:\n  default:\n    {d0}:\n      specifier: {r0}\n      version: {v0}\n  legacy:\n    {d1}:\n      specifier: {r1}\n      version: {v1}\n\n"
    assert "\npackages:\n" in lock and "\nimporters:\n" in lock
    lock = lock.replace("\nimporters:\n", "\n" + cat + "importers:\n", 1).replace("\npackages:\n", "\n" + imp.rstrip("\n") + "\n\npackages:\n", 1)
    out.append(w(P, "pnpm-lock.yaml", lock))
    return out

def uv(P):
    t = open(os.path.join(P, "pyproject.toml")).read()
    dep = re.search(r'"([A-Za-z0-9_.-]+)==([^"]+)"', t)
    t2 = t.replace('dependencies = [', 'dependencies = [\n    "bench-lib",', 1)
    out = [w(P, "pyproject.toml", t2 + '\n[tool.uv.workspace]\nmembers = ["packages/*"]\nexclude = ["packages/old"]\n\n[tool.uv.sources]\nbench-lib = { workspace = true }\n')]
    out.append(w(P, "packages/lib/pyproject.toml", f'[project]\nname = "bench-lib"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = [\n    "{dep.group(1)}=={dep.group(2)}",\n]\n\n[dependency-groups]\ndev = ["{dep.group(1)}"]\n'))
    lock = open(os.path.join(P, "uv.lock")).read()
    lock += f'\n[manifest]\nmembers = [\n    "bench-app",\n    "bench-lib",\n]\n\n[[package]]\nname = "bench-lib"\nversion = "0.1.0"\nsource = {{ editable = "packages/lib" }}\ndependencies = [\n    {{ name = "{dep.group(1)}" }},\n]\n\n[package.metadata]\nrequires-dist = [{{ name = "{dep.group(1)}", specifier = "=={dep.group(2)}" }}]\n'
    out.append(w(P, "uv.lock", lock))
    return out

def gradle(P):
    b = open(os.path.join(P, "build.gradle")).read()
    coords = re.findall(r"implementation '([^:']+):([^:']+):([^']+)'", b)
    (g0, a0, v0), (g1, a1, v1) = coords[0], coords[-1]
    out = [w(P, "settings.gradle", "pluginManagement {\n    repositories {\n        gradlePluginPortal()\n    }\n    includeBuild 'build-logic'\n}\n\ndependencyResolutionManagement {\n    repositories {\n        mavenCentral()\n    }\n}\n\nrootProject.name = 'bench-app'\ninclude 'lib', ':tools:gen'\nincludeBuild 'shared'\napply from: 'gradle/extra.gradle'\n")]
    out.append(w(P, "build.gradle", b + "\napply from: \"gradle/deps.gradle\"\n\nallprojects {\n    repositories {\n        mavenCentral()\n    }\n}\n"))
    out.append(w(P, "gradle/extra.gradle", "// settings-time extras\nrootProject.children.each { it.buildFileName = it.name == 'lib' ? 'build.gradle.kts' : 'build.gradle' }\n"))
    out.append(w(P, "gradle/deps.gradle", f"ext {{\n    libVersion = '{v0}'\n}}\ndependencies {{\n    implementation \"{g0}:{a0}:${{libVersion}}\"\n}}\n"))
    out.append(w(P, "gradle/libs.versions.toml", f'[versions]\nfirst = "{v0}"\nlast = {{ strictly = "{v1}" }}\n\n[libraries]\nfirst = {{ module = "{g0}:{a0}", version.ref = "first" }}\nlast = {{ group = "{g1}", name = "{a1}", version.ref = "last" }}\nplain = "{g1}:{a1}:{v1}"\n\n[bundles]\nboth = ["first", "last"]\n\n[plugins]\njava-lib = {{ id = "java-library" }}\n'))
    out.append(w(P, "lib/build.gradle.kts", f'plugins {{\n    `java-library`\n}}\n\nrepositories {{\n    mavenCentral()\n}}\n\ndependencyLocking {{\n    lockAllConfigurations()\n}}\n\nval extra = "{v1}"\n\ndependencies {{\n    api(libs.first)\n    implementation("{g1}:{a1}:$extra")\n    implementation(platform("{g0}:{a0}:{v0}"))\n    testImplementation(libs.bundles.both)\n}}\n\napply(from = "../gradle/kts-extra.gradle.kts")\n'))
    out.append(w(P, "gradle/kts-extra.gradle.kts", "tasks.register(\"hello\") {\n    doLast { println(\"hello\") }\n}\n"))
    out.append(w(P, "tools/gen/build.gradle", f"plugins {{\n    id 'java'\n}}\ndependencies {{\n    implementation group: '{g0}', name: '{a0}', version: '{v0}'\n    implementation project(':lib')\n}}\n"))
    out.append(w(P, "buildSrc/build.gradle.kts", f'plugins {{\n    `kotlin-dsl`\n}}\n\nrepositories {{\n    mavenCentral()\n}}\n\ndependencies {{\n    implementation("{g0}:{a0}:{v0}")\n}}\n'))
    out.append(w(P, "build-logic/settings.gradle.kts", 'rootProject.name = "build-logic"\n\ndependencyResolutionManagement {\n    repositories {\n        mavenCentral()\n    }\n}\n'))
    out.append(w(P, "build-logic/build.gradle.kts", f'plugins {{\n    `java-gradle-plugin`\n}}\n\ndependencies {{\n    implementation("{g1}:{a1}:{v1}")\n}}\n'))
    out.append(w(P, "shared/settings.gradle", "rootProject.name = 'shared'\n"))
    out.append(w(P, "shared/build.gradle", f"plugins {{\n    id 'java-library'\n}}\nrepositories {{\n    mavenCentral()\n}}\ndependencies {{\n    api '{g0}:{a0}:{v0}'\n}}\n"))
    out.append(w(P, "gradle.properties", f"org.gradle.jvmargs=-Xmx1g\nlibVersion={v0}\nsystemProp.https.proxyHost=proxy.example\n"))
    lf = open(os.path.join(P, "gradle.lockfile")).read()
    out.append(w(P, "lib/gradle.lockfile", lf))
    out.append("gradle.lockfile")
    return out

def maven(P):
    t = open(os.path.join(P, "pom.xml")).read()
    deps = re.findall(r"<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*<version>([^<]+)</version>", t)
    (g0, a0, v0), (g1, a1, v1) = deps[0], deps[-1]
    t2 = t.replace("<packaging>jar</packaging>", "<packaging>pom</packaging>\n\n  <modules>\n    <module>core</module>\n    <module>web</module>\n  </modules>", 1)
    t2 = t2.replace("<properties>", f"<properties>\n    <first.version>{v0}</first.version>", 1)
    t2 = t2.replace("<dependencies>", f"<dependencyManagement>\n    <dependencies>\n      <dependency>\n        <groupId>{g0}</groupId>\n        <artifactId>{a0}</artifactId>\n        <version>${{first.version}}</version>\n      </dependency>\n    </dependencies>\n  </dependencyManagement>\n\n  <dependencies>", 1)
    assert t2 != t
    out = [w(P, "pom.xml", t2)]
    head = '<?xml version="1.0" encoding="UTF-8"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0">\n  <modelVersion>4.0.0</modelVersion>\n  <parent>\n    <groupId>dev.socket.bench</groupId>\n    <artifactId>bench-app</artifactId>\n    <version>1.0.0</version>\n%s  </parent>\n  <artifactId>%s</artifactId>\n'
    out.append(w(P, "core/pom.xml", head % ("", "core") + f"  <dependencies>\n    <dependency>\n      <groupId>{g0}</groupId>\n      <artifactId>{a0}</artifactId>\n    </dependency>\n    <dependency>\n      <groupId>{g1}</groupId>\n      <artifactId>{a1}</artifactId>\n      <version>[{v1}]</version>\n      <exclusions>\n        <exclusion>\n          <groupId>*</groupId>\n          <artifactId>*</artifactId>\n        </exclusion>\n      </exclusions>\n    </dependency>\n  </dependencies>\n</project>\n"))
    out.append(w(P, "web/pom.xml", head % ("    <relativePath>../pom.xml</relativePath>\n", "web") + f"  <dependencies>\n    <dependency>\n      <groupId>dev.socket.bench</groupId>\n      <artifactId>core</artifactId>\n      <version>${{project.version}}</version>\n    </dependency>\n  </dependencies>\n  <profiles>\n    <profile>\n      <id>extra</id>\n      <dependencies>\n        <dependency>\n          <groupId>{g1}</groupId>\n          <artifactId>{a1}</artifactId>\n          <version>{v1}</version>\n          <scope>test</scope>\n        </dependency>\n      </dependencies>\n    </profile>\n  </profiles>\n</project>\n"))
    out.append(w(P, ".mvn/maven.config", "-B\n-Dstyle.color=never\n"))
    out.append(w(P, ".mvn/jvm.config", "-Xmx1g -Dfile.encoding=UTF-8\n"))
    return out

def golang(P):
    t = open(os.path.join(P, "go.mod")).read()
    reqs = re.findall(r"(?m)^\t(\S+) (v\S+)$", t)
    (m0, v0), (m1, v1) = reqs[0], reqs[2]   # the replace names a module the fixture has no patch for
    out = [w(P, "go.work", f"go 1.22\n\nuse (\n\t.\n\t./tools\n)\n\nreplace {m1} {v1} => {m1} {v1}\n")]
    out.append(w(P, "tools/go.mod", f"module example.com/bench/tools\n\ngo 1.22\n\nrequire {m0} {v0}\n\nrequire example.com/bench/app v0.0.0\n\nreplace example.com/bench/app => ../\n"))
    sums = [l for l in open(os.path.join(P, "go.sum")).read().splitlines() if l.startswith(m0 + " ")]
    out.append(w(P, "tools/go.sum", "\n".join(sums) + "\n"))
    w(P, "tools/main.go", f'package main\n\nimport _ "{m0}"\n\nfunc main() {{}}\n')
    out.append(w(P, "go.work.sum", "\n".join(sums[:1]) + "\n"))
    out += ["go.mod", "go.sum"]
    return out

for pm in sys.argv[2:]:
    base = os.path.join(fx, pm, pm + "-hosted", "pristine")
    P, flat = os.path.join(base, "project"), os.path.join(base, "project.flat")
    if not os.path.isdir(flat):
        shutil.copytree(P, flat, symlinks=True)
    shutil.rmtree(P); shutil.copytree(flat, P, symlinks=True)
    print(pm, " ".join(dict.fromkeys(globals()[pm](P))))

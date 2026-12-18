#!/usr/bin/env python3
"""stage_other.py <variant> <fixture-project> <dest> <purl>: a copy of a bench fixture in which
a URL the project's own files hold carries userinfo.
variants: cargo-git cargo-reg composer-vcs bundler-src bundler-git nuget-src maven-repo gradle-repo"""
import json, re, shutil, sys, os
variant, src, dst, purl = sys.argv[1:5]
TOK = "s3cr3tT0kenValue123"
CRED = "ci-user:" + TOK
shutil.copytree(src, dst, symlinks=True)
p = lambda f: os.path.join(dst, f)
rd = lambda f: open(p(f)).read()
def wr(f, s):
    os.makedirs(os.path.dirname(p(f)), exist_ok=True); open(p(f), "w").write(s)
name, version = purl.split("/", 1)[1].rsplit("@", 1)
if variant == "cargo-git":
    url = "https://%s@git.corp.example/%s.git" % (CRED, name)
    t = rd("Cargo.toml").replace('%s = "%s"' % (name, version), '%s = { git = "%s", tag = "v%s" }' % (name, url, version))
    assert url in t; wr("Cargo.toml", t)
    l = rd("Cargo.lock")
    old = re.search(r'name = "%s"\nversion = "%s"\nsource = "[^"]*"\nchecksum = "[^"]*"\n' % (re.escape(name), re.escape(version)), l).group(0)
    new = 'name = "%s"\nversion = "%s"\nsource = "git+%s?tag=v%s#0123456789abcdef0123456789abcdef01234567"\n' % (name, version, url, version)
    wr("Cargo.lock", l.replace(old, new))
elif variant == "cargo-reg":
    idx = "https://%s@git.corp.example/cargo-index.git" % CRED
    wr(".cargo/config.toml", '[registries.corp]\nindex = "%s"\n' % idx)
    t = rd("Cargo.toml").replace('%s = "%s"' % (name, version), '%s = { version = "%s", registry = "corp" }' % (name, version))
    assert 'registry = "corp"' in t; wr("Cargo.toml", t)
    l = rd("Cargo.lock")
    old = re.search(r'name = "%s"\nversion = "%s"\nsource = "[^"]*"\n' % (re.escape(name), re.escape(version)), l).group(0)
    wr("Cargo.lock", l.replace(old, 'name = "%s"\nversion = "%s"\nsource = "registry+%s"\n' % (name, version, idx)))
elif variant == "composer-vcs":
    git = "https://%s@git.corp.example/%s.git" % (CRED, name)
    j = json.loads(rd("composer.json")); j["repositories"] = [{"type": "vcs", "url": git}]
    wr("composer.json", json.dumps(j, indent=4) + "\n")
    l = json.loads(rd("composer.lock"))
    for pk in l["packages"]:
        if pk["name"] == name:
            pk["source"]["url"] = git
            pk["dist"]["url"] = "https://%s@git.corp.example/api/v4/projects/%s/repository/archive.zip?sha=%s" % (CRED, name.replace("/", "%2F"), pk["dist"]["reference"])
    wr("composer.lock", json.dumps(l, indent=4) + "\n")
elif variant == "bundler-src":
    wr("Gemfile", rd("Gemfile").replace('source "https://rubygems.org"', 'source "https://%s@gems.corp.example/"' % CRED))
    wr("Gemfile.lock", rd("Gemfile.lock").replace("remote: https://rubygems.org/", "remote: https://%s@gems.corp.example/" % CRED))
elif variant == "bundler-git":
    url = "https://%s@git.corp.example/%s.git" % (CRED, name)
    g = rd("Gemfile")
    g2 = re.sub(r'gem "%s", "[^"]*"' % re.escape(name), 'gem "%s", git: "%s", tag: "v%s"' % (name, url, version), g)
    assert g2 != g; wr("Gemfile", g2)
    l = rd("Gemfile.lock")
    # take the gem's spec lines out of the GEM block into a GIT block; drop its CHECKSUMS sha
    m = re.search(r'\n    %s \(%s\)\n((?:      .*\n)*)' % (re.escape(name), re.escape(version)), l)
    deps = m.group(1)
    l = l.replace(m.group(0), "\n", 1)
    git = "GIT\n  remote: %s\n  revision: 0123456789abcdef0123456789abcdef01234567\n  tag: v%s\n  specs:\n    %s (%s)\n%s\n" % (url, version, name, version, deps)
    l = git + l
    l = re.sub(r'\n  %s \(~> [^)]*\)\n' % re.escape(name), '\n  %s!\n' % name, l)
    l = re.sub(r'\n  %s \(%s\) sha256=[0-9a-f]+\n' % (re.escape(name), re.escape(version)), '\n  %s (%s)\n' % (name, version), l)
    wr("Gemfile.lock", l)
elif variant == "nuget-src":
    c = rd("nuget.config").replace('<add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />',
        '<add key="corp" value="https://%s@nuget.corp.example/v3/index.json" protocolVersion="3" />' % CRED)
    c = c.replace("</configuration>", '  <packageSourceCredentials>\n    <corp>\n      <add key="Username" value="ci-user" />\n      <add key="ClearTextPassword" value="s3cr3tT0kenClearText456" />\n    </corp>\n  </packageSourceCredentials>\n</configuration>')
    wr("nuget.config", c)
elif variant == "maven-repo":
    t = rd("pom.xml").replace("  <dependencies>", '  <repositories>\n    <repository>\n      <id>corp</id>\n      <url>https://%s@repo.corp.example/maven</url>\n    </repository>\n  </repositories>\n\n  <dependencies>' % CRED, 1)
    wr("pom.xml", t)
    wr(".mvn/maven.config", "-DaltDeploymentRepository=corp::https://%s@repo.corp.example/maven\n-Dcorp.repo=https://%s@repo.corp.example/maven\n" % (CRED, CRED))
elif variant == "gradle-repo":
    t = rd("build.gradle").replace("    mavenCentral()\n", '    maven { url "https://%s@repo.corp.example/maven" }\n    mavenCentral()\n' % CRED)
    wr("build.gradle", t)
    wr("settings.gradle", 'pluginManagement {\n    repositories {\n        maven { url "https://%s@repo.corp.example/maven" }\n        gradlePluginPortal()\n    }\n}\n' % CRED + rd("settings.gradle"))
    wr("gradle.properties", "corpRepoUrl=https://%s@repo.corp.example/maven\nsystemProp.https.proxyPassword=%s\n" % (CRED, TOK))
else:
    sys.exit("unknown variant")

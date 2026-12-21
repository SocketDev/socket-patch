#!/usr/bin/env python3
"""mk.py <dir> <n>: one project with n installed packages in each of six ecosystems
(npm with nested copies, PyPI in .venv, gems under vendor/bundle, Composer, a Cargo
registry under <dir>/home/.cargo, a Maven repository under <dir>/home/.m2)."""
import json, os, sys
root, n = os.path.abspath(sys.argv[1]), int(sys.argv[2])
p = os.path.join(root, "proj"); home = os.path.join(root, "home")
def w(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").write(text)
# npm
deps = {}
for i in range(n):
    name = f"npk{i}"; deps[name] = "1.0.0"
    w(f"{p}/node_modules/{name}/package.json", json.dumps({"name": name, "version": "1.0.0"}))
    w(f"{p}/node_modules/{name}/index.js", "module.exports=1\n")
    if i % 3 == 0:
        for j in range(3):
            w(f"{p}/node_modules/{name}/node_modules/nst{i}x{j}/package.json", json.dumps({"name": f"nst{i}x{j}", "version": "2.0.0"}))
    if i % 10 == 0:
        w(f"{p}/node_modules/@sc{i}/pkg/package.json", json.dumps({"name": f"@sc{i}/pkg", "version": "3.0.0"}))
w(f"{p}/package.json", json.dumps({"name": "app", "version": "1.0.0", "dependencies": deps}))
# pypi
sp = f"{p}/.venv/lib/python3.13/site-packages"
w(f"{p}/.venv/pyvenv.cfg", "home = /usr/bin\nversion = 3.13.0\n")
os.makedirs(f"{p}/.venv/bin", exist_ok=True)
for i in range(n):
    name = f"pyk{i}"
    w(f"{sp}/{name}-1.0.0.dist-info/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0.0\n")
    w(f"{sp}/{name}-1.0.0.dist-info/RECORD", f"{name}/__init__.py,,\n")
    w(f"{sp}/{name}-1.0.0.dist-info/INSTALLER", "pip\n")
    w(f"{sp}/{name}/__init__.py", "x=1\n")
w(f"{p}/requirements.txt", "".join(f"pyk{i}==1.0.0\n" for i in range(n)))
# gem
gh = f"{p}/vendor/bundle/ruby/3.3.0"
for i in range(n):
    name = f"gmk{i}"
    w(f"{gh}/gems/{name}-1.0.0/lib/{name}.rb", "X=1\n")
    w(f"{gh}/specifications/{name}-1.0.0.gemspec", f'Gem::Specification.new do |s|\n  s.name = "{name}"\n  s.version = "1.0.0"\nend\n')
w(f"{p}/Gemfile", 'source "https://rubygems.org"\n' + "".join(f'gem "gmk{i}", "1.0.0"\n' for i in range(n)))
w(f"{p}/Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n" + "".join(f"    gmk{i} (1.0.0)\n" for i in range(n)) + "\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n" + "".join(f"  gmk{i} (= 1.0.0)\n" for i in range(n)) + "\nBUNDLED WITH\n   2.5.0\n")
w(f"{p}/.bundle/config", '---\nBUNDLE_PATH: "vendor/bundle"\n')
# composer
pk = []
for i in range(n):
    name = f"vnd{i}/cpk{i}"
    w(f"{p}/vendor/{name}/composer.json", json.dumps({"name": name}))
    w(f"{p}/vendor/{name}/src/A.php", "<?php\n")
    pk.append({"name": name, "version": "1.0.0", "version_normalized": "1.0.0.0", "type": "library", "install-path": f"../{name}"})
w(f"{p}/vendor/composer/installed.json", json.dumps({"packages": pk, "dev": True, "dev-package-names": []}))
w(f"{p}/composer.json", json.dumps({"require": {x["name"]: "1.0.0" for x in pk}}))
w(f"{p}/composer.lock", json.dumps({"packages": [{"name": x["name"], "version": "1.0.0"} for x in pk], "packages-dev": []}))
# cargo
src = f"{home}/.cargo/registry/src/index.crates.io-6f17d22bba15001f"
lock = "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n" + "".join(f' "crk{i}",\n' for i in range(n)) + "]\n"
for i in range(n):
    name = f"crk{i}"
    w(f"{src}/{name}-1.0.0/Cargo.toml", f'[package]\nname = "{name}"\nversion = "1.0.0"\n')
    w(f"{src}/{name}-1.0.0/src/lib.rs", "")
    w(f"{src}/{name}-1.0.0/.cargo-ok", "ok")
    lock += f'\n[[package]]\nname = "{name}"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{i:064x}"\n'
w(f"{p}/Cargo.toml", '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\n' + "".join(f'crk{i} = "1.0.0"\n' for i in range(n)))
w(f"{p}/Cargo.lock", lock); w(f"{p}/src/lib.rs", "")
# maven
m2 = f"{home}/.m2/repository"
d = ""
for i in range(n):
    a = f"mvk{i}"
    w(f"{m2}/org/ex{i % 50}/{a}/1.0/{a}-1.0.pom", f"<project><modelVersion>4.0.0</modelVersion><groupId>org.ex{i % 50}</groupId><artifactId>{a}</artifactId><version>1.0</version></project>\n")
    w(f"{m2}/org/ex{i % 50}/{a}/1.0/{a}-1.0.jar", "PK")
    d += f"<dependency><groupId>org.ex{i % 50}</groupId><artifactId>{a}</artifactId><version>1.0</version></dependency>\n"
w(f"{p}/pom.xml", f"<project><modelVersion>4.0.0</modelVersion><groupId>app</groupId><artifactId>app</artifactId><version>1.0</version><dependencies>\n{d}</dependencies></project>\n")
print("made", p)

#!/usr/bin/env python3
"""Hand-written npm-family install layouts with one staged agent patch.

usage: layouts.py <name> <dir>     build layout <name> into <dir>
       layouts.py --list
"""
import hashlib, json, os, sys

BEFORE = b"module.exports = function leftPad(s, n) { return s; };\n"
AFTER = BEFORE + b"// socket-patch: patched\n"
UUID = "11111111-1111-4111-8111-111111111111"
PURL = "pkg:npm/left-pad@1.3.0"


def gsha(data: bytes) -> str:
    return hashlib.sha256(b"blob %d\0" % len(data) + data).hexdigest()


def put(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(path, mode) as f:
        f.write(data)


def pkg(d, name="left-pad", version="1.3.0", extra=None, body=BEFORE):
    meta = {"name": name, "version": version, "main": "index.js"}
    meta.update(extra or {})
    put(os.path.join(d, "package.json"), json.dumps(meta, indent=2) + "\n")
    put(os.path.join(d, "index.js"), body)


def stage(socket_dir, purl=PURL, uuid=UUID, files=None, blobs=("before", "after")):
    files = files or {"package/index.js": (BEFORE, AFTER)}
    rec = {
        "uuid": uuid,
        "exportedAt": "2026-01-01T00:00:00Z",
        "files": {
            k: {"beforeHash": gsha(b), "afterHash": gsha(a)} for k, (b, a) in files.items()
        },
        "vulnerabilities": {},
        "description": "synthetic test patch",
        "license": "MIT",
        "tier": "free",
    }
    mpath = os.path.join(socket_dir, "manifest.json")
    manifest = {"patches": {}}
    if os.path.exists(mpath):
        manifest = json.load(open(mpath))
    manifest["patches"][purl] = rec
    put(mpath, json.dumps(manifest, indent=2) + "\n")
    for b, a in files.values():
        if "before" in blobs:
            put(os.path.join(socket_dir, "blobs", gsha(b)), b)
        if "after" in blobs:
            put(os.path.join(socket_dir, "blobs", gsha(a)), a)


def root_pkg(d, deps=None, extra=None):
    meta = {"name": "app", "version": "0.0.0", "private": True, "dependencies": deps or {"left-pad": "1.3.0"}}
    meta.update(extra or {})
    put(os.path.join(d, "package.json"), json.dumps(meta, indent=2) + "\n")


def lock(d, packages):
    doc = {"name": "app", "version": "0.0.0", "lockfileVersion": 3, "requires": True,
           "packages": {"": {"name": "app", "version": "0.0.0"}}}
    doc["packages"].update(packages)
    put(os.path.join(d, "package-lock.json"), json.dumps(doc, indent=2) + "\n")


LP = {"version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
      "integrity": "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bzwSg7LFnE7Yl93Tt+hMRdXoUbMq7hmEDiA=="}


def plain(d):
    root_pkg(d); lock(d, {"node_modules/left-pad": LP})
    pkg(f"{d}/node_modules/left-pad"); stage(f"{d}/.socket")


def plain_nolock(d):
    root_pkg(d); pkg(f"{d}/node_modules/left-pad"); stage(f"{d}/.socket")


def nested(d):
    root_pkg(d, {"host": "1.0.0"})
    lock(d, {"node_modules/host": {"version": "1.0.0"}, "node_modules/host/node_modules/left-pad": LP})
    pkg(f"{d}/node_modules/host", "host", "1.0.0")
    pkg(f"{d}/node_modules/host/node_modules/left-pad"); stage(f"{d}/.socket")


def two_copies(d):
    root_pkg(d, {"host": "1.0.0", "left-pad": "1.3.0"})
    lock(d, {"node_modules/left-pad": LP, "node_modules/host": {"version": "1.0.0"},
             "node_modules/host/node_modules/left-pad": LP})
    pkg(f"{d}/node_modules/left-pad")
    pkg(f"{d}/node_modules/host", "host", "1.0.0")
    pkg(f"{d}/node_modules/host/node_modules/left-pad"); stage(f"{d}/.socket")


def two_versions(d):
    root_pkg(d, {"host": "1.0.0", "left-pad": "1.2.0"})
    lock(d, {"node_modules/left-pad": dict(LP, version="1.2.0"), "node_modules/host": {"version": "1.0.0"},
             "node_modules/host/node_modules/left-pad": LP})
    pkg(f"{d}/node_modules/left-pad", version="1.2.0")
    pkg(f"{d}/node_modules/host", "host", "1.0.0")
    pkg(f"{d}/node_modules/host/node_modules/left-pad"); stage(f"{d}/.socket")


def scoped(d):
    root_pkg(d, {"@scope/pad": "1.3.0"})
    lock(d, {"node_modules/@scope/pad": {"version": "1.3.0"}})
    pkg(f"{d}/node_modules/@scope/pad", "@scope/pad")
    stage(f"{d}/.socket", purl="pkg:npm/%40scope/pad@1.3.0")


def scoped_nested(d):
    root_pkg(d, {"host": "1.0.0"})
    lock(d, {"node_modules/host": {"version": "1.0.0"},
             "node_modules/host/node_modules/@scope/pad": {"version": "1.3.0"}})
    pkg(f"{d}/node_modules/host", "host", "1.0.0")
    pkg(f"{d}/node_modules/host/node_modules/@scope/pad", "@scope/pad")
    stage(f"{d}/.socket", purl="pkg:npm/%40scope/pad@1.3.0")


def alias(d):
    root_pkg(d, {"pad": "npm:left-pad@1.3.0"})
    lock(d, {"node_modules/pad": dict(LP, name="left-pad")})
    pkg(f"{d}/node_modules/pad"); stage(f"{d}/.socket")


def alias_nested(d):
    root_pkg(d, {"host": "1.0.0"})
    lock(d, {"node_modules/host": {"version": "1.0.0"},
             "node_modules/host/node_modules/pad": dict(LP, name="left-pad")})
    pkg(f"{d}/node_modules/host", "host", "1.0.0")
    pkg(f"{d}/node_modules/host/node_modules/pad"); stage(f"{d}/.socket")


def alias_scoped_dir(d):
    root_pkg(d, {"@my/pad": "npm:left-pad@1.3.0"})
    lock(d, {"node_modules/@my/pad": dict(LP, name="left-pad")})
    pkg(f"{d}/node_modules/@my/pad"); stage(f"{d}/.socket")


def pnpm(d):
    root_pkg(d)
    put(f"{d}/pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0\n\npackages:\n\n  left-pad@1.3.0:\n    resolution: {integrity: " + LP["integrity"] + "}\n\nsnapshots:\n\n  left-pad@1.3.0: {}\n")
    pkg(f"{d}/node_modules/.pnpm/left-pad@1.3.0/node_modules/left-pad")
    os.symlink(".pnpm/left-pad@1.3.0/node_modules/left-pad", f"{d}/node_modules/left-pad")
    put(f"{d}/node_modules/.modules.yaml", "layoutVersion: 5\nnodeLinker: isolated\npackageManager: pnpm@10.28.0\nstoreDir: /nonexistent/store/v10\nvirtualStoreDir: .pnpm\n")
    stage(f"{d}/.socket")


def pnpm_transitive(d):
    root_pkg(d, {"host": "1.0.0"})
    put(f"{d}/pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      host:\n        specifier: 1.0.0\n        version: 1.0.0\n\npackages:\n\n  host@1.0.0:\n    resolution: {integrity: sha512-aaaa}\n\n  left-pad@1.3.0:\n    resolution: {integrity: " + LP["integrity"] + "}\n\nsnapshots:\n\n  host@1.0.0:\n    dependencies:\n      left-pad: 1.3.0\n\n  left-pad@1.3.0: {}\n")
    pkg(f"{d}/node_modules/.pnpm/left-pad@1.3.0/node_modules/left-pad")
    pkg(f"{d}/node_modules/.pnpm/host@1.0.0/node_modules/host", "host", "1.0.0")
    os.symlink("../../left-pad@1.3.0/node_modules/left-pad", f"{d}/node_modules/.pnpm/host@1.0.0/node_modules/left-pad")
    os.symlink(".pnpm/host@1.0.0/node_modules/host", f"{d}/node_modules/host")
    put(f"{d}/node_modules/.modules.yaml", "layoutVersion: 5\nnodeLinker: isolated\npackageManager: pnpm@10.28.0\nvirtualStoreDir: .pnpm\n")
    stage(f"{d}/.socket")


def pnpm_two_peers(d):
    """Two store entries of one release (peer variants)."""
    root_pkg(d)
    put(f"{d}/pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        specifier: 1.3.0\n        version: 1.3.0(peer@1.0.0)\n\npackages:\n\n  left-pad@1.3.0:\n    resolution: {integrity: " + LP["integrity"] + "}\n\nsnapshots:\n\n  left-pad@1.3.0(peer@1.0.0): {}\n\n  left-pad@1.3.0(peer@2.0.0): {}\n")
    pkg(f"{d}/node_modules/.pnpm/left-pad@1.3.0_peer@1.0.0/node_modules/left-pad")
    pkg(f"{d}/node_modules/.pnpm/left-pad@1.3.0_peer@2.0.0/node_modules/left-pad")
    os.symlink(".pnpm/left-pad@1.3.0_peer@1.0.0/node_modules/left-pad", f"{d}/node_modules/left-pad")
    put(f"{d}/node_modules/.modules.yaml", "layoutVersion: 5\nnodeLinker: isolated\npackageManager: pnpm@10.28.0\nvirtualStoreDir: .pnpm\n")
    stage(f"{d}/.socket")


def workspace_hoisted(d):
    root_pkg(d, {}, {"workspaces": ["packages/*"]})
    put(f"{d}/packages/a/package.json", json.dumps({"name": "a", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}}) + "\n")
    lock(d, {"node_modules/left-pad": LP, "node_modules/a": {"resolved": "packages/a", "link": True},
             "packages/a": {"version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}}})
    pkg(f"{d}/node_modules/left-pad")
    os.symlink("../packages/a", f"{d}/node_modules/a")
    stage(f"{d}/.socket")


def workspace_member_copy(d):
    root_pkg(d, {}, {"workspaces": ["packages/*"]})
    put(f"{d}/packages/a/package.json", json.dumps({"name": "a", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}}) + "\n")
    lock(d, {"node_modules/a": {"resolved": "packages/a", "link": True},
             "packages/a": {"version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}},
             "packages/a/node_modules/left-pad": LP})
    pkg(f"{d}/packages/a/node_modules/left-pad")
    os.makedirs(f"{d}/node_modules")
    os.symlink("../packages/a", f"{d}/node_modules/a")
    stage(f"{d}/.socket")


def nested_project(d):
    """No root install; a project below --cwd holds the copy."""
    root_pkg(d, {})
    put(f"{d}/sub/package.json", json.dumps({"name": "sub", "version": "1.0.0", "dependencies": {"left-pad": "1.3.0"}}) + "\n")
    put(f"{d}/sub/package-lock.json", json.dumps({"name": "sub", "version": "1.0.0", "lockfileVersion": 3, "packages": {"": {"name": "sub"}, "node_modules/left-pad": LP}}, indent=2) + "\n")
    pkg(f"{d}/sub/node_modules/left-pad"); stage(f"{d}/.socket")


def missing(d):
    root_pkg(d, {}); lock(d, {}); os.makedirs(f"{d}/node_modules"); stage(f"{d}/.socket")


def missing_locked(d):
    """The lock names the release, nothing is installed."""
    root_pkg(d); lock(d, {"node_modules/left-pad": LP}); stage(f"{d}/.socket")


def other_version(d):
    root_pkg(d, {"left-pad": "1.2.0"}); lock(d, {"node_modules/left-pad": dict(LP, version="1.2.0")})
    pkg(f"{d}/node_modules/left-pad", version="1.2.0"); stage(f"{d}/.socket")


def truncated_manifest(d):
    plain(d)
    put(f"{d}/node_modules/left-pad/package.json", '{"name": "left-pad", "vers')


def invalid_manifest(d):
    plain(d)
    put(f"{d}/node_modules/left-pad/package.json", 'not json at all\n')


def manifest_is_dir(d):
    plain(d)
    os.remove(f"{d}/node_modules/left-pad/package.json")
    os.makedirs(f"{d}/node_modules/left-pad/package.json")


def truncated_beside_good(d):
    """A truncated alias manifest beside a good nested copy."""
    two_copies(d)
    put(f"{d}/node_modules/left-pad/package.json", '{"name": "left-pad", "vers')


def bundled(d):
    root_pkg(d, {"host": "1.0.0"})
    lock(d, {"node_modules/host": {"version": "1.0.0", "bundleDependencies": ["left-pad"]},
             "node_modules/host/node_modules/left-pad": {"version": "1.3.0", "inBundle": True}})
    pkg(f"{d}/node_modules/host", "host", "1.0.0", {"bundleDependencies": ["left-pad"]})
    pkg(f"{d}/node_modules/host/node_modules/left-pad"); stage(f"{d}/.socket")


def bun_isolated(d):
    root_pkg(d)
    put(f"{d}/bun.lock", '{\n  "lockfileVersion": 1,\n  "workspaces": {\n    "": {\n      "name": "app",\n      "dependencies": {\n        "left-pad": "1.3.0",\n      },\n    },\n  },\n  "packages": {\n    "left-pad": ["left-pad@1.3.0", "", {}, "' + LP["integrity"] + '"],\n  }\n}\n')
    pkg(f"{d}/node_modules/.bun/left-pad@1.3.0/node_modules/left-pad")
    os.symlink(".bun/left-pad@1.3.0/node_modules/left-pad", f"{d}/node_modules/left-pad")
    stage(f"{d}/.socket")


def yarn_classic(d):
    root_pkg(d)
    put(f"{d}/yarn.lock", '# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\nleft-pad@1.3.0:\n  version "1.3.0"\n  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#5b8a3a7765dfe001261dde915589e782f8c94d1e"\n  integrity ' + LP["integrity"] + '\n')
    pkg(f"{d}/node_modules/left-pad")
    put(f"{d}/node_modules/.yarn-integrity", "{}\n")
    stage(f"{d}/.socket")


def symlink_loop(d):
    plain(d)
    os.symlink("..", f"{d}/node_modules/left-pad/loop")
    os.makedirs(f"{d}/node_modules/host/node_modules")
    pkg(f"{d}/node_modules/host", "host", "1.0.0")
    os.symlink("../..", f"{d}/node_modules/host/node_modules/up")


def linked_outside(d):
    """node_modules/left-pad links to a directory outside every node_modules."""
    root_pkg(d, {"left-pad": "file:./vendor/left-pad"})
    pkg(f"{d}/vendor/left-pad")
    os.makedirs(f"{d}/node_modules")
    os.symlink("../vendor/left-pad", f"{d}/node_modules/left-pad")
    stage(f"{d}/.socket")


def two_records(d):
    """Two records, one installed and one gone."""
    plain(d)
    stage(f"{d}/.socket", purl="pkg:npm/gone@2.0.0", uuid="22222222-2222-4222-8222-222222222222",
          files={"package/lib.js": (b"old\n", b"new\n")})


def qualified_record(d):
    plain(d)
    m = json.load(open(f"{d}/.socket/manifest.json"))
    m["patches"] = {"pkg:npm/left-pad@1.3.0?artifact_id=abc": m["patches"][PURL]}
    put(f"{d}/.socket/manifest.json", json.dumps(m, indent=2) + "\n")


def already_patched(d):
    plain(d); put(f"{d}/node_modules/left-pad/index.js", AFTER)


def drifted(d):
    plain(d); put(f"{d}/node_modules/left-pad/index.js", b"someone edited this\n")


def no_blobs(d):
    root_pkg(d); lock(d, {"node_modules/left-pad": LP})
    pkg(f"{d}/node_modules/left-pad"); stage(f"{d}/.socket", blobs=())


def corrupt_after_blob(d):
    plain(d)
    put(f"{d}/.socket/blobs/{gsha(AFTER)}", b"not the after bytes\n")


def empty_after_blob(d):
    plain(d)
    put(f"{d}/.socket/blobs/{gsha(AFTER)}", b"")


def added_file(d):
    root_pkg(d); lock(d, {"node_modules/left-pad": LP})
    pkg(f"{d}/node_modules/left-pad")
    stage(f"{d}/.socket", files={"package/index.js": (BEFORE, AFTER), "package/lib/new.js": (b"", b"added\n")})
    m = json.load(open(f"{d}/.socket/manifest.json"))
    m["patches"][PURL]["files"]["package/lib/new.js"]["beforeHash"] = ""
    put(f"{d}/.socket/manifest.json", json.dumps(m, indent=2) + "\n")


LAYOUTS = {f.__name__: f for f in [
    plain, plain_nolock, nested, two_copies, two_versions, scoped, scoped_nested, alias, alias_nested,
    alias_scoped_dir, pnpm, pnpm_transitive, pnpm_two_peers, workspace_hoisted, workspace_member_copy,
    nested_project, missing, missing_locked, other_version, truncated_manifest, invalid_manifest,
    manifest_is_dir, truncated_beside_good, bundled, bun_isolated, yarn_classic, symlink_loop,
    linked_outside, two_records, qualified_record, already_patched, drifted, no_blobs,
    corrupt_after_blob, empty_after_blob, added_file]}



# ── Python installs ──────────────────────────────────────────────────────
import base64

PY_BEFORE = b"# six\nX = 1\n"
PY_AFTER = b"# six\nX = 2\n"
PY_UUID = "44444444-4444-4444-8444-444444444444"


def _rec_hash(data):
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def py_install(root, dist="six", version="1.16.0", module="six.py", meta_name=None, sp=".venv/lib/python3.11/site-packages",
               record=True, crlf=False, legacy=False, body=PY_BEFORE, installer="pip", requested=True):
    sp = os.path.join(root, sp)
    meta_name = meta_name or dist
    if sp.startswith(os.path.join(root, ".venv")):
        put(os.path.join(root, ".venv/pyvenv.cfg"), "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.11.9\n")
    put(os.path.join(sp, module), body)
    if legacy:
        ei = os.path.join(sp, f"{dist}-{version}-py3.11.egg-info")
        put(os.path.join(ei, "PKG-INFO"), f"Metadata-Version: 1.2\nName: {meta_name}\nVersion: {version}\n")
        put(os.path.join(ei, "installed-files.txt"), f"../{module}\nPKG-INFO\n")
        put(os.path.join(ei, "top_level.txt"), module.split("/")[0].replace(".py", "") + "\n")
        return
    di = os.path.join(sp, f"{dist}-{version}.dist-info")
    put(os.path.join(di, "METADATA"), f"Metadata-Version: 2.1\nName: {meta_name}\nVersion: {version}\n\nbody\n")
    put(os.path.join(di, "WHEEL"), "Wheel-Version: 1.0\nGenerator: bdist_wheel (0.43.0)\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
    put(os.path.join(di, "INSTALLER"), installer + "\n")
    if requested:
        put(os.path.join(di, "REQUESTED"), "")
    if record:
        d = os.path.basename(di)
        lines = [f"{module},{_rec_hash(body)},{len(body)}", f"{d}/METADATA,,", f"{d}/WHEEL,,", f"{d}/INSTALLER,,", f"{d}/REQUESTED,,", f"{d}/RECORD,,"]
        put(os.path.join(di, "RECORD"), ("\r\n" if crlf else "\n").join(lines) + ("\r\n" if crlf else "\n"))


def py_stage(d, purl="pkg:pypi/six@1.16.0", key="six.py"):
    stage(f"{d}/.socket", purl=purl, uuid=PY_UUID, files={key: (PY_BEFORE, PY_AFTER)})


def py_plain(d):
    put(f"{d}/requirements.txt", "six==1.16.0\n"); py_install(d); py_stage(d)


def py_no_requirements(d):
    py_install(d); py_stage(d)


def py_name_case(d):
    put(f"{d}/requirements.txt", "Flask-Cors==4.0.0\n")
    py_install(d, dist="Flask_Cors", version="4.0.0", module="flask_cors/__init__.py", meta_name="Flask-Cors")
    py_stage(d, purl="pkg:pypi/flask-cors@4.0.0", key="flask_cors/__init__.py")


def py_name_dots(d):
    put(f"{d}/requirements.txt", "zope.interface==6.0\n")
    py_install(d, dist="zope.interface", version="6.0", module="zope/interface/__init__.py")
    py_stage(d, purl="pkg:pypi/zope-interface@6.0", key="zope/interface/__init__.py")


def py_name_underscore_purl(d):
    put(f"{d}/requirements.txt", "typing_extensions==4.9.0\n")
    py_install(d, dist="typing_extensions", version="4.9.0", module="typing_extensions.py")
    py_stage(d, purl="pkg:pypi/typing-extensions@4.9.0", key="typing_extensions.py")


def py_version_short(d):
    put(f"{d}/requirements.txt", "six==1.16\n")
    py_install(d, version="1.16"); py_stage(d)


def py_version_long(d):
    put(f"{d}/requirements.txt", "six==1.16.0\n")
    py_install(d); py_stage(d, purl="pkg:pypi/six@1.16")


def py_egg_info(d):
    put(f"{d}/requirements.txt", "six==1.16.0\n"); py_install(d, legacy=True); py_stage(d)


def py_no_record(d):
    put(f"{d}/requirements.txt", "six==1.16.0\n"); py_install(d, record=False); py_stage(d)


def py_record_crlf(d):
    put(f"{d}/requirements.txt", "six==1.16.0\n"); py_install(d, crlf=True); py_stage(d)


def py_uv_installer(d):
    put(f"{d}/requirements.txt", "six==1.16.0\n"); py_install(d, installer="uv"); py_stage(d)


def py_two_envs(d):
    put(f"{d}/requirements.txt", "six==1.16.0\n")
    py_install(d); py_install(d, sp="venv/lib/python3.12/site-packages")
    put(f"{d}/venv/pyvenv.cfg", "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.12.1\n")
    py_stage(d)


def py_two_minor_versions(d):
    put(f"{d}/requirements.txt", "six==1.16.0\n")
    py_install(d); py_install(d, sp=".venv/lib/python3.12/site-packages")
    py_stage(d)


def py_stale_dist_info(d):
    """An older dist-info left beside the current one."""
    put(f"{d}/requirements.txt", "six==1.16.0\n")
    py_install(d)
    sp = f"{d}/.venv/lib/python3.11/site-packages"
    put(f"{sp}/six-1.15.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: six\nVersion: 1.15.0\n")
    put(f"{sp}/six-1.15.0.dist-info/RECORD", "six.py,,\n")
    py_stage(d)


def py_other_version(d):
    put(f"{d}/requirements.txt", "six==1.15.0\n"); py_install(d, version="1.15.0"); py_stage(d)


def py_missing(d):
    put(f"{d}/requirements.txt", "six==1.16.0\n")
    put(f"{d}/.venv/pyvenv.cfg", "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.11.9\n")
    os.makedirs(f"{d}/.venv/lib/python3.11/site-packages"); py_stage(d)


def py_already(d):
    put(f"{d}/requirements.txt", "six==1.16.0\n"); py_install(d, body=PY_AFTER); py_stage(d)


def py_drifted(d):
    put(f"{d}/requirements.txt", "six==1.16.0\n"); py_install(d, body=b"edited\n"); py_stage(d)


def py_pyc(d):
    """A compiled cache beside the module."""
    py_plain(d)
    put(f"{d}/.venv/lib/python3.11/site-packages/__pycache__/six.cpython-311.pyc", b"\x00pyc")


def py_metadata_truncated(d):
    py_plain(d)
    put(f"{d}/.venv/lib/python3.11/site-packages/six-1.16.0.dist-info/METADATA", "Metadata-Version: 2.1\nNa")


def py_conda(d):
    """A conda environment as the project's prefix."""
    put(f"{d}/environment.yml", "name: app\ndependencies:\n  - six=1.16.0\n")
    sp = "env/lib/python3.11/site-packages"
    py_install(d, sp=sp, installer="conda", requested=False)
    put(f"{d}/env/conda-meta/history", "==> 2026-01-01 00:00:00 <==\n")
    put(f"{d}/env/conda-meta/six-1.16.0-pyhd3eb1b0_1.json", json.dumps({
        "name": "six", "version": "1.16.0", "build": "pyhd3eb1b0_1", "channel": "https://repo.anaconda.com/pkgs/main/noarch",
        "files": [f"lib/python3.11/site-packages/six.py", "lib/python3.11/site-packages/six-1.16.0.dist-info/METADATA"],
        "paths_data": {"paths": [{"_path": "lib/python3.11/site-packages/six.py", "path_type": "hardlink",
                                  "sha256": hashlib.sha256(PY_BEFORE).hexdigest(), "size_in_bytes": len(PY_BEFORE)}], "paths_version": 1},
    }, indent=2))
    py_stage(d)


PY = [py_plain, py_no_requirements, py_name_case, py_name_dots, py_name_underscore_purl, py_version_short,
      py_version_long, py_egg_info, py_no_record, py_record_crlf, py_uv_installer, py_two_envs,
      py_two_minor_versions, py_stale_dist_info, py_other_version, py_missing, py_already, py_drifted, py_pyc,
      py_metadata_truncated, py_conda]
LAYOUTS.update({f.__name__: f for f in PY})
TARGET = {f.__name__: "six" for f in PY}
TARGET.update({"py_name_case": "flask-cors", "py_name_dots": "zope-interface", "py_name_underscore_purl": "typing-extensions"})



def py_pin_short_installed_long(d):
    """requirements pins 1.16, pip installed the release as published, 1.16.0."""
    put(f"{d}/requirements.txt", "six==1.16\n"); py_install(d); py_stage(d)


def py_pin_long_installed_short(d):
    """requirements pins 1.16.0, the release is published as 1.16."""
    put(f"{d}/requirements.txt", "six==1.16.0\n"); py_install(d, version="1.16"); py_stage(d, purl="pkg:pypi/six@1.16")


def py_pin_short_not_installed(d):
    put(f"{d}/requirements.txt", "six==1.16\n")
    put(f"{d}/.venv/pyvenv.cfg", "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.11.9\n")
    os.makedirs(f"{d}/.venv/lib/python3.11/site-packages"); py_stage(d)


for f in (py_pin_short_installed_long, py_pin_long_installed_short, py_pin_short_not_installed):
    LAYOUTS[f.__name__] = f; TARGET[f.__name__] = "six"

if __name__ == "__main__":
    if sys.argv[1] == "--list":
        print("\n".join(LAYOUTS))
    else:
        LAYOUTS[sys.argv[1]](sys.argv[2])

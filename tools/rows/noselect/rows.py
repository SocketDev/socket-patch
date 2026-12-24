#!/usr/bin/env python3
"""rows.py <cli> <work-dir> [row ...]

The pnpm registry route's cleanup from the files alone (`repair --offline`,
`scan --prune`), over a project an earlier hosted scan routed for two
patches (kept-pkg@1.0.0, gone-pkg@2.0.0) after gone-pkg left the lock.
The fixture is the one of crates/socket-patch-cli/tests/
in_process_pnpm_registry_cleanup.rs (`departed_project`, case `removed`).
Each row changes one thing about a lock and prints the exit code, the
registry entries reported removed, the run warnings, the human lines and
whether the two files changed.
"""
import json, os, shutil, subprocess, sys

HOST = "https://patch.test"
PATCHED = "sha512-PATCHEDpatchedPATCHEDpatched0123456789=="
UPSTREAM = "sha512-UPSTREAMupstream=="

class Patch:
    def __init__(self, name, version, uuid, token, alias):
        self.name, self.version, self.uuid, self.token, self.alias = name, version, uuid, token, alias
    def release(self): return f"{self.name}@{self.version}"
    def address(self): return f"{HOST}/patch/npm/{self.name}/{self.version}/{self.token}/{self.uuid}/"
    def url(self): return f"{self.address()}{self.name}-{self.version}.tgz"
    def recorded(self): return f"{self.release()}: {self.alias}:{self.version}"
    def routed(self): return (self.name, self.version, (self.alias, self.url()))

KEPT = Patch("kept-pkg", "1.0.0", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "11111111-1111-4111-8111-111111111111", "socket-aaaaaaaa")
GONE = Patch("gone-pkg", "2.0.0", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "22222222-2222-4222-8222-222222222222", "socket-bbbbbbbb")

def spelled(dep):
    name, version, routed = dep
    return f"{routed[0]}:{version}" if routed else version

def lock(overrides, deps, importer="."):
    text = "lockfileVersion: '9.0'\n\n"
    if overrides:
        text += "overrides:\n" + "".join(f"  {o}\n" for o in overrides) + "\n"
    if not deps:
        return text + f"importers:\n\n  {importer}: {{}}\n"
    text += f"importers:\n\n  {importer}:\n    dependencies:\n"
    for dep in deps:
        s = spelled(dep)
        text += f"      {dep[0]}:\n        specifier: {s}\n        version: {s}\n"
    text += "\npackages:\n"
    for dep in deps:
        res = f"{{integrity: {PATCHED}, tarball: {dep[2][1]}}}" if dep[2] else f"{{integrity: {UPSTREAM}}}"
        text += f"\n  {dep[0]}@{spelled(dep)}:\n    resolution: {res}\n"
    text += "\nsnapshots:\n"
    for dep in deps:
        text += f"\n  {dep[0]}@{spelled(dep)}: {{}}\n"
    return text

def maps(patches):
    regs = sorted(f"  {p.alias}: {p.address()}\n" for p in patches)
    ovs = sorted(f"  '{p.release()}': '{p.alias}:{p.version}'\n" for p in patches)
    return "namedRegistries:\n" + "".join(regs) + "overrides:\n" + "".join(ovs)

def created(patches, head="packages:\n  - '.'\n"):
    return head + maps(patches)

def write_project(root, deps, workspace, lock_text, name="consumer"):
    os.makedirs(root, exist_ok=True)
    manifest = {"name": name, "version": "0.0.0", "packageManager": "pnpm@12.22.0",
                "dependencies": {d[0]: d[1] for d in deps}}
    open(os.path.join(root, "package.json"), "w").write(json.dumps(manifest))
    for d in deps:
        nm = os.path.join(root, "node_modules", d[0]); os.makedirs(nm, exist_ok=True)
        open(os.path.join(nm, "package.json"), "w").write(json.dumps({"name": d[0], "version": d[1]}))
    if workspace is not None:
        open(os.path.join(root, "pnpm-workspace.yaml"), "w", newline="").write(workspace)
    if lock_text is not None:
        open(os.path.join(root, "pnpm-lock.yaml"), "wb").write(lock_text if isinstance(lock_text, bytes) else lock_text.encode())

BOTH = [GONE.recorded(), KEPT.recorded()]

def departed(root, change=None):
    ws = created([KEPT, GONE])
    text = lock(BOTH, [KEPT.routed()])
    if change:
        text = change(text)
    write_project(root, [KEPT.routed()], ws, text)

def mixed(text):
    return text.replace("importers:\n", "importers:\r\n", 1)

def paragraphs(text):
    # a `deprecated: |` text of two paragraphs on an unrelated package, as a
    # YAML block scalar keeps it
    extra = ("\n  other@3.0.0:\n    resolution: {integrity: " + UPSTREAM + "}\n"
             "    deprecated: |\n      first paragraph\n\n      second paragraph\n")
    return text.replace("\nsnapshots:\n", extra + "\nsnapshots:\n\n  other@3.0.0: {}\n", 1)

def no_snapshots(text):
    return text[: text.index("\nsnapshots:\n")] + "\n"

def member_ws(root, member_change=None, root_change=None):
    """one lock per member: the root holds nothing routed, apps/a routes KEPT"""
    ws = created([KEPT, GONE], head="packages:\n  - 'apps/*'\nsharedWorkspaceLockfile: false\n")
    root_text = lock(BOTH, [])
    if root_change: root_text = root_change(root_text)
    write_project(root, [], ws, root_text)
    mtext = lock(BOTH, [KEPT.routed()])
    if member_change: mtext = member_change(mtext)
    write_project(os.path.join(root, "apps", "a"), [KEPT.routed()], None, mtext, name="a")

ROWS = {
    "control": lambda r: departed(r),
    "mixed": lambda r: departed(r, mixed),
    "paragraphs": lambda r: departed(r, paragraphs),
    "no-snapshots": lambda r: departed(r, no_snapshots),
    "not-utf8": lambda r: departed(r, lambda t: t.encode() + b"\n# \xff\xfe\n"),
    "member-control": lambda r: member_ws(r),
    "member-mixed": lambda r: member_ws(r, member_change=mixed),
    "member-not-utf8": lambda r: member_ws(r, member_change=lambda t: t.encode() + b"\n# \xff\xfe\n"),
}

ENV = {k: v for k, v in os.environ.items() if not k.lower().startswith(("npm_config_", "pnpm_config_"))}
ENV.update(SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1", SOCKET_NO_UPDATE_CHECK="1", NO_COLOR="1")
for k in ("SOCKET_API_TOKEN", "SOCKET_ORG", "SOCKET_PATCH_SERVER_URL"): ENV.pop(k, None)

def snap(root):
    out = {}
    for base, _, files in os.walk(root):
        if "node_modules" in base: continue
        for f in files:
            p = os.path.join(base, f); out[os.path.relpath(p, root)] = open(p, "rb").read()
    return out

API = os.environ.get("ROWS_API", "http://127.0.0.1:9")

def run(cli, root, cmd):
    api = API if cmd[0] == "scan" else "http://127.0.0.1:9"
    args = [cli] + cmd + ["--patch-server-url", HOST, "--cwd", root, "--api-url", api]
    if cmd[0] == "scan":
        args += ["--org", "test-org", "--api-token", "fake", "--yes"]
    return subprocess.run(args, env=ENV, capture_output=True, text=True)

def show(label, cli, root, cmd):
    before = snap(root)
    p = run(cli, root, cmd + ["--json"])
    try:
        doc = json.loads(p.stdout)
    except Exception:
        print(f"  {label}: exit={p.returncode} no envelope; stderr: {p.stderr.strip()[:300]}"); return
    if doc.get("error"): print(f"      error {doc['error'].get('code')}: {doc['error'].get('message','')[:300]}")
    removed = sorted((e["details"]["file"], e["details"]["entry"], e["details"]["key"]) for e in doc.get("events", []) if e.get("errorCode") == "registry_entry_unused")
    warns = [(w.get("code"), (w.get("detail") or w.get("message") or "")[:260]) for w in doc.get("warnings", [])]
    after = snap(root)
    changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    print(f"  {label} --json: exit={p.returncode} status={doc.get('status')} entries={len(removed)} gc={json.dumps(doc.get('gc'))} changed={changed}")
    for w in warns: print(f"      warning {w[0]}: {w[1]}")
    other = [e for e in doc.get("events", []) if e.get("errorCode") != "registry_entry_unused"]
    for e in other[:4]: print(f"      event {e.get('action')} {e.get('errorCode')}: {(e.get('reason') or '')[:200]}")

def human(label, cli, root, cmd):
    p = run(cli, root, cmd)
    print(f"  {label}: exit={p.returncode}")
    for line in p.stdout.splitlines(): print(f"      stdout| {line[:300]}")
    for line in p.stderr.splitlines(): print(f"      stderr| {line[:300]}")

def main():
    cli, work = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    rows = sys.argv[3:] or list(ROWS)
    for row in rows:
        print(f"== {row}")
        for label, cmd, wet in (("repair --offline --dry-run", ["repair", "--offline", "--dry-run"], False),
                                ("repair --offline", ["repair", "--offline"], True),
                                ("scan --prune", ["scan", "--prune"], True),
                                ("scan --mode hosted", ["scan", "--mode", "hosted"], True)):
            root = os.path.join(work, row)
            shutil.rmtree(root, ignore_errors=True); ROWS[row](root)
            if wet:
                human(label + " (human, on a copy)", cli, _copy(root), cmd)
            show(label, cli, root, cmd)

def _copy(root):
    dst = root + ".human"; shutil.rmtree(dst, ignore_errors=True); shutil.copytree(root, dst); return dst

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""agent_rows.py <cli> <work-root>: every `--vex` host command over a
previous document, in an agent-mode npm project staged offline.

A project is staged as the CLI's e2e_embedded_vex suite stages it (one
installed package, a manifest record, the patched blob), patched and
attested once ("day 1"), then put into a state, then one command runs over
it with `--vex` naming the day-1 document. After the run a standalone `vex`
of the same tree is the oracle.

Rows are flagged when:
  STALE-FAIL  the run failed and the day-1 document is still at the path
  STALE-OK    the run exited 0, the day-1 bytes are still at the path, and
              the oracle disagrees with them (other statements, or an error)
  DIFFERS     the run exited 0 and wrote a document whose statements are
              not the oracle's
"""
import hashlib, json, os, shutil, subprocess, sys

CLI, ROOT = sys.argv[1], sys.argv[2]
ONLY = sys.argv[3:]  # optional: state names to run
BEFORE, AFTER, OTHER = b"before contents\n", b"after contents\n", b"another build\n"
PURL = "pkg:npm/vuln-pkg@1.0.0"
UUID = "11111111-1111-4111-8111-111111111111"
PRODUCT = "pkg:npm/my-app@1.0.0"


def git_sha256(data):
    return hashlib.sha256(b"blob %d\0" % len(data) + data).hexdigest()


def env(home, extra=None):
    e = {
        "PATH": os.environ["PATH"],
        "HOME": home,
        "SOCKET_NO_CONFIG": "1",
        "SOCKET_NO_UPDATE_CHECK": "1",
        "SOCKET_TELEMETRY_DISABLED": "1",
    }
    e.update(extra or {})
    return e


def run(args, home, cwd=None, extra=None):
    p = subprocess.run([CLI] + args, env=env(home, extra), cwd=cwd,
                       capture_output=True, timeout=120)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def seed(proj):
    pkg = os.path.join(proj, "node_modules", "vuln-pkg")
    os.makedirs(pkg)
    open(os.path.join(pkg, "package.json"), "w").write('{"name":"vuln-pkg","version":"1.0.0"}')
    open(os.path.join(pkg, "index.js"), "wb").write(BEFORE)
    open(os.path.join(proj, "package.json"), "w").write(
        '{"name":"my-app","version":"1.0.0","dependencies":{"vuln-pkg":"1.0.0"}}')
    manifest = {"patches": {PURL: {
        "uuid": UUID, "exportedAt": "2024-01-01T00:00:00Z",
        "files": {"package/index.js": {"beforeHash": git_sha256(BEFORE), "afterHash": git_sha256(AFTER)}},
        "vulnerabilities": {"GHSA-aaaa-bbbb-cccc": {
            "cves": ["CVE-2024-0001"], "summary": "s", "severity": "high", "description": "d"}},
        "description": "Patch", "license": "MIT", "tier": "free"}}}
    os.makedirs(os.path.join(proj, ".socket", "blobs"))
    json.dump(manifest, open(os.path.join(proj, ".socket", "manifest.json"), "w"), indent=2)
    open(os.path.join(proj, ".socket", "blobs", git_sha256(AFTER)), "wb").write(AFTER)


def statements(path):
    try:
        doc = json.load(open(path))
    except Exception as e:  # noqa
        return None
    out = []
    for s in doc.get("statements", []):
        vuln = s.get("vulnerability", {}).get("name")
        prods = []
        for p in s.get("products", []):
            prods.append((p.get("@id"), tuple(sorted(c.get("@id") for c in p.get("subcomponents", [])))))
        out.append((vuln, s.get("status"), s.get("justification"), tuple(sorted(prods))))
    return sorted(out, key=repr)


def short(st):
    if st is None:
        return "-"
    return ",".join("%s:%s" % (s[0], s[1]) for s in st) or "(no statements)"


# ---- states: each mutates a day-1 project -------------------------------
def idx(proj):
    return os.path.join(proj, "node_modules", "vuln-pkg", "index.js")


def st_same(proj, home): pass
def st_reverted(proj, home): open(idx(proj), "wb").write(BEFORE)
def st_other(proj, home): open(idx(proj), "wb").write(OTHER)
def st_uninstalled(proj, home): shutil.rmtree(os.path.join(proj, "node_modules", "vuln-pkg"))
def st_no_node_modules(proj, home): shutil.rmtree(os.path.join(proj, "node_modules"))


def st_empty_manifest(proj, home):
    json.dump({"patches": {}}, open(os.path.join(proj, ".socket", "manifest.json"), "w"))


def st_empty_manifest_reverted(proj, home):
    st_empty_manifest(proj, home); st_reverted(proj, home)


def st_no_manifest(proj, home): os.remove(os.path.join(proj, ".socket", "manifest.json"))


def st_no_manifest_reverted(proj, home):
    st_no_manifest(proj, home); st_reverted(proj, home)


def st_no_socket(proj, home): shutil.rmtree(os.path.join(proj, ".socket"))
def st_noblob_patched(proj, home): os.remove(os.path.join(proj, ".socket", "blobs", git_sha256(AFTER)))


def st_noblob_reverted(proj, home):
    st_noblob_patched(proj, home); st_reverted(proj, home)


def before_blob(proj):
    # what `get` leaves beside the patched blob: the original bytes
    open(os.path.join(proj, ".socket", "blobs", git_sha256(BEFORE)), "wb").write(BEFORE)


def st_rolled_back(proj, home):
    before_blob(proj)
    c, o, e = run(["rollback", "--cwd", proj, "--offline"], home)
    assert c == 0, (c, o, e)


def st_removed(proj, home):
    before_blob(proj)
    c, o, e = run(["remove", PURL, "--cwd", proj, "--offline"], home)
    assert c == 0, (c, o, e)


def st_removed_skip_rollback(proj, home):
    c, o, e = run(["remove", PURL, "--cwd", proj, "--offline", "--skip-rollback"], home)
    assert c == 0, (c, o, e)


def st_bumped(proj, home):
    pkg = os.path.join(proj, "node_modules", "vuln-pkg")
    open(os.path.join(pkg, "package.json"), "w").write('{"name":"vuln-pkg","version":"1.0.1"}')
    open(idx(proj), "wb").write(OTHER)


def st_bumped_same_bytes(proj, home):
    pkg = os.path.join(proj, "node_modules", "vuln-pkg")
    open(os.path.join(pkg, "package.json"), "w").write('{"name":"vuln-pkg","version":"1.0.1"}')


def st_bumped_before_bytes(proj, home):
    st_bumped_same_bytes(proj, home); st_reverted(proj, home)


def st_manifest_garbage(proj, home):
    open(os.path.join(proj, ".socket", "manifest.json"), "w").write("not json {")


STATES = [(n[3:], f) for n, f in sorted(globals().items()) if n.startswith("st_")]

API_DOWN = ["--api-url", "http://127.0.0.1:1", "--api-token", "token", "--org", "org"]
COMMANDS = [
    ("apply", ["apply", "--offline"], {}),
    ("apply --json", ["apply", "--offline", "--json"], {}),
    ("apply --silent", ["apply", "--offline", "--silent"], {}),
    ("apply --force", ["apply", "--offline", "--force"], {}),
    ("apply --ecosystems pypi", ["apply", "--offline", "--ecosystems", "pypi"], {}),
    ("apply (SOCKET_VEX)", ["apply", "--offline"], {"env": True}),
    ("apply online, api down", ["apply"] + API_DOWN, {}),
    ("scan --offline", ["scan", "--offline"], {}),
    ("scan --offline --json", ["scan", "--offline", "--json"], {}),
    ("scan api down", ["scan"] + API_DOWN, {}),
    ("scan --json api down", ["scan", "--json"] + API_DOWN, {}),
    ("vendor --offline", ["vendor", "--offline"], {}),
    ("vendor --offline --json", ["vendor", "--offline", "--json"], {}),
]


def main():
    rows = []
    flagged = 0
    for sname, sfn in STATES:
        if ONLY and sname not in ONLY:
            continue
        for cname, cargs, opts in COMMANDS:
            slug = (sname + "__" + cname).replace(" ", "_").replace("-", "").replace(",", "").replace("(", "").replace(")", "")
            base = os.path.join(ROOT, slug)
            if os.path.exists(base):
                shutil.rmtree(base)
            proj = os.path.join(base, "proj"); home = os.path.join(base, "home")
            os.makedirs(proj); os.makedirs(home)
            seed(proj)
            doc = os.path.join(proj, "socket.vex.json")
            c, o, e = run(["apply", "--cwd", proj, "--offline", "--json", "--vex", doc,
                           "--vex-product", PRODUCT], home)
            assert c == 0, (c, o, e)
            day1 = open(doc, "rb").read()
            day1_st = statements(doc)
            sfn(proj, home)
            assert open(doc, "rb").read() == day1, "the state changed the document"
            args = list(cargs) + ["--cwd", proj, "--vex-product", PRODUCT]
            extra = {}
            if opts.get("env"):
                extra["SOCKET_VEX"] = doc
            else:
                args += ["--vex", doc]
            code, out, err = run(args, home, extra=extra)
            open(os.path.join(base, "run.out"), "w").write(out)
            open(os.path.join(base, "run.err"), "w").write(err)
            present = os.path.exists(doc)
            now = open(doc, "rb").read() if present else None
            now_st = statements(doc) if present else None
            # the oracle: a standalone vex of the tree the run left
            q = os.path.join(base, "oracle.vex.json")
            oc, oo, oe = run(["vex", "--cwd", proj, "--offline", "--output", q, "--product", PRODUCT], home)
            open(os.path.join(base, "oracle.err"), "w").write(oo + oe)
            o_st = statements(q) if os.path.exists(q) else None
            flag = ""
            if code != 0 and present and now == day1:
                flag = "STALE-FAIL"
            elif code == 0 and present and now == day1 and (oc != 0 or o_st != now_st):
                flag = "STALE-OK"
            elif code == 0 and present and now != day1 and o_st != now_st:
                flag = "DIFFERS"
            if flag:
                flagged += 1
            what = "absent" if not present else ("day-1 bytes" if now == day1 else "rewritten")
            rows.append((sname, cname, code, what, short(now_st), oc, short(o_st), flag))
            print("%-26s | %-26s | exit %d | doc %-11s | %-40s | oracle exit %d %-40s | %s" % rows[-1], flush=True)
    print("rows: %d, flagged: %d" % (len(rows), flagged))


main()

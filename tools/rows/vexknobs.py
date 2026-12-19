#!/usr/bin/env python3
"""Rows: the VEX knobs (`--no-verify`, `--product`, `--doc-id`, `--compact`)
through the standalone `vex` and the embedded `--vex` of `apply`, `scan`
and `vendor`, by flag and by environment, in agent, hosted and vendored
projects. One line per row: exit code, what the document says, which
warning codes reached stderr / the JSON envelope.

usage: vexknobs.py <socket-patch> <states dir> <api port> <family> [...]
  states dir holds `ag` (an agent project staged with stage.py and applied),
  `ho` (after `scan --mode hosted`) and `ve` (after `scan --mode vendored`),
  both made against hapi.py on <api port>.
  family: noverify | product | docid | compact | dryrun | ambient
Every row runs on a fresh copy of its state."""
import json, os, shutil, subprocess, sys, tempfile

BIN, STATES, PORT = sys.argv[1], sys.argv[2], sys.argv[3]
FAMILIES = sys.argv[4:]
API = ["--api-url", f"http://127.0.0.1:{PORT}", "--api-token", "sktsec_" + "a" * 44 + "_api",
       "--org", "o", "--patch-server-url", f"http://127.0.0.1:{PORT}"]
OUT = "out.vex.json"

# (state, label, argv before the knob, how the knob flags are prefixed)
HOSTS = [
    ("ag", "vex", ["vex", "--offline", "-O", OUT], ""),
    ("ag", "apply --vex", ["apply", "--offline", "--vex", OUT], "vex-"),
    ("ho", "vex", ["vex", "-O", OUT] + API, ""),
    ("ho", "scan --vex", ["scan", "--mode", "hosted", "--yes", "--vex", OUT] + API, "vex-"),
    ("ho", "apply --vex", ["apply", "--vex", OUT] + API, "vex-"),
    ("ve", "vex", ["vex", "-O", OUT] + API, ""),
    ("ve", "scan --vex", ["scan", "--mode", "vendored", "--yes", "--vex", OUT] + API, "vex-"),
    ("ve", "vendor --vex", ["vendor", "--yes", "--vex", OUT] + API, "vex-"),
    ("ve", "apply --vex", ["apply", "--vex", OUT] + API, "vex-"),
]


def base_env():
    env = {k: v for k, v in os.environ.items() if not k.startswith("SOCKET_")}
    for k in list(env):
        if k.lower() in ("http_proxy", "https_proxy", "all_proxy"):
            del env[k]
    env.update({"SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1", "NO_PROXY": "127.0.0.1"})
    return env


def run(state, argv, env_extra=None, pre=None):
    d = tempfile.mkdtemp(prefix="vexknobs-")
    proj = os.path.join(d, "rowapp")
    shutil.copytree(os.path.join(STATES, state), proj, symlinks=True)
    if pre:
        pre(proj)
    env = base_env()
    env.update(env_extra or {})
    p = subprocess.run([BIN, *argv], cwd=proj, env=env, capture_output=True, text=True, timeout=300)
    doc_path = os.path.join(proj, OUT)
    raw = open(doc_path).read() if os.path.exists(doc_path) else None
    shutil.rmtree(d, ignore_errors=True)
    return p, raw


def describe(raw):
    if raw is None:
        return "no doc"
    try:
        doc = json.loads(raw)
    except ValueError:
        return "doc: not JSON"
    sts = doc.get("statements", [])
    parts = [part for st in sts for part in (st.get("impact_statement") or "").split("; Patched")]
    unver = sum("not verified on disk" in (st.get("impact_statement") or "") for st in sts)
    prods = sorted({(st.get("products") or [{}])[0].get("@id", "<none>") for st in sts})
    lines = raw.count("\n")
    return (f"doc: {len(sts)} st, {unver} unverified, id={doc.get('@id', '<none>')[:44]!r}, "
            f"product={prods}, lines={lines}")


def codes(p, json_mode):
    """Warning / error codes: from the envelope under --json, else the words of stderr."""
    found = []
    if json_mode:
        try:
            env = json.loads(p.stdout)
        except ValueError:
            return ["<stdout not JSON>"]
        def walk(o):
            if isinstance(o, dict):
                if "code" in o and isinstance(o["code"], str):
                    found.append(o["code"])
                for v in o.values():
                    walk(v)
            elif isinstance(o, list):
                for v in o:
                    walk(v)
        walk(env.get("warnings"))
        walk(env.get("vex"))
        walk(env.get("error"))
        return found
    marks = {"without on-disk verification": "vex_not_verified", "is not a pkg: purl": "product_not_iri",
             "neither a `pkg:` purl": "product_not_iri", "has no IRI scheme": "doc_id_not_iri",
             "must name the project": "product_undetected"}
    for needle, code in marks.items():
        if needle in p.stderr or needle in p.stdout:
            found.append(code)
    return found


def row(label, state, argv, env_extra=None, json_mode=False, pre=None, note=""):
    p, raw = run(state, argv + (["--json"] if json_mode else []), env_extra, pre)
    print(f"{state} | {label:<46} | exit {p.returncode} | {describe(raw)} | {codes(p, json_mode)} {note}")
    return p, raw


def knob_rows(name, flag, flag_values, env_name, env_values, json_too=True):
    for state, host, argv, prefix in HOSTS:
        for v in flag_values:
            extra = [f"--{prefix}{flag}"] + ([] if v is None else [v])
            shown = "" if v is None else f" {v!r}"
            row(f"{host} --{prefix}{flag}{shown}", state, argv + extra)
            if json_too:
                row(f"{host} --{prefix}{flag}{shown} --json", state, argv + extra, json_mode=True)
        for v in env_values:
            row(f"{host} {env_name}={v!r}", state, argv, {env_name: v})
        if name == "noverify":
            p, raw = run(state, argv + [f"--{prefix}{flag}", "--silent"])
            print(f"{state} | {host + ' --' + prefix + flag + ' --silent':<46} | exit {p.returncode} | {describe(raw)} | "
                  f"stdout {len(p.stdout)} bytes, stderr {len(p.stderr)} bytes")


for fam in FAMILIES:
    print(f"## {fam}")
    if fam == "noverify":
        knob_rows(fam, "no-verify", [None], "SOCKET_VEX_NO_VERIFY", ["1", "true", "", "0"])
    elif fam == "product":
        knob_rows(fam, "product", [" pkg:generic/x ", "", "   ", "not-an-iri", "https://example.test/app"],
                  "SOCKET_VEX_PRODUCT", [" pkg:generic/x ", "", "   ", "not-an-iri"])
    elif fam == "docid":
        knob_rows(fam, "doc-id", [" urn:uuid:11111111-1111-4111-8111-111111111111 ", "", "   ", "plain-id"],
                  "SOCKET_VEX_DOC_ID", [" urn:x:y ", "", "   ", "plain-id"])
    elif fam == "compact":
        knob_rows(fam, "compact", [None], "SOCKET_VEX_COMPACT", ["1", "true", "", "0"], json_too=False)
    elif fam == "dryrun":
        stale = json.dumps({"@context": "https://openvex.dev/ns/v0.2.0", "@id": "urn:stale", "statements": []})
        def seed(proj):
            open(os.path.join(proj, OUT), "w").write(stale)
        variants = [
            ("ag", "apply --vex --dry-run", ["apply", "--offline", "--vex", OUT, "--dry-run"]),
            ("ag", "apply --vex --check", ["apply", "--offline", "--vex", OUT, "--check"]),
            ("ho", "scan --vex --dry-run", ["scan", "--mode", "hosted", "--yes", "--vex", OUT, "--dry-run"] + API),
            ("ho", "apply --vex --dry-run", ["apply", "--vex", OUT, "--dry-run"] + API),
            ("ve", "scan --vex --dry-run", ["scan", "--mode", "vendored", "--yes", "--vex", OUT, "--dry-run"] + API),
            ("ve", "vendor --vex --dry-run", ["vendor", "--yes", "--vex", OUT, "--dry-run"] + API),
            ("ve", "vendor --vex --check", ["vendor", "--vex", OUT, "--check"] + API),
            ("ve", "vendor --vex --revert", ["vendor", "--yes", "--vex", OUT, "--revert"] + API),
            ("ve", "vendor --vex --revert --dry-run", ["vendor", "--yes", "--vex", OUT, "--revert", "--dry-run"] + API),
        ]
        for state, label, argv in variants:
            for seeded in (False, True):
                for jm in (False, True):
                    p, raw = run(state, argv + (["--json"] if jm else []), None, seed if seeded else None)
                    what = "no doc" if raw is None else ("stale doc kept" if raw == stale else "doc WRITTEN: " + describe(raw))
                    vexkey = ""
                    if jm:
                        try:
                            vexkey = " vex=" + json.dumps(json.loads(p.stdout).get("vex"))
                        except ValueError:
                            vexkey = " <stdout not JSON>"
                    print(f"{state} | {label + (' --json' if jm else ''):<40} | {'seeded' if seeded else 'empty '} | exit {p.returncode} | {what}{vexkey}")
                    # the same switch from the environment
                env_argv = [a for a in argv if a not in ("--vex", OUT)]
                p, raw = run(state, env_argv, {"SOCKET_VEX": OUT}, seed if seeded else None)
                what = "no doc" if raw is None else ("stale doc kept" if raw == stale else "doc WRITTEN: " + describe(raw))
                print(f"{state} | {label.replace('--vex', 'SOCKET_VEX='):<40} | {'seeded' if seeded else 'empty '} | exit {p.returncode} | {what}")
    elif fam == "ambient":
        amb = {"SOCKET_VEX": OUT, "SOCKET_VEX_PRODUCT": "pkg:generic/x", "SOCKET_VEX_NO_VERIFY": "1",
               "SOCKET_VEX_DOC_ID": "urn:x:y", "SOCKET_VEX_COMPACT": "1", "SOCKET_VEX_NO_BAZEL": "1"}
        variants = [
            ("ag", "list", ["list", "--offline"]),
            ("ag", "rollback --dry-run", ["rollback", "--offline", "--dry-run", "--yes"]),
            ("ag", "remove --dry-run", ["remove", "pkg:npm/left-pad@1.3.0", "--offline", "--dry-run", "--yes"]),
            ("ag", "repair --dry-run", ["repair", "--offline", "--dry-run"]),
            ("ag", "rollback", ["rollback", "--offline", "--yes"]),
            ("ve", "list", ["list"] + API),
            ("ve", "repair", ["repair"] + API),
            ("ve", "rollback", ["rollback", "--yes"] + API),
            ("ho", "list", ["list"] + API),
            ("ho", "rollback", ["rollback", "--yes"] + API),
            ("ho", "get", ["get", "pkg:npm/ms@2.1.3", "--mode", "hosted", "--yes"] + API),
        ]
        for state, label, argv in variants:
            p0, raw0 = run(state, argv)
            p1, raw1 = run(state, argv, amb)
            same = "same output" if (p0.stdout, p0.stderr) == (p1.stdout, p1.stderr) else "OUTPUT DIFFERS"
            print(f"{state} | {label:<22} | plain exit {p0.returncode} | ambient exit {p1.returncode} | "
                  f"{'no doc' if raw1 is None else 'DOC WRITTEN'} | {same}")

#!/usr/bin/env python3
"""notes.py <fx dir> <cli> [<cli with the fix>]: #3145 in every tool's files.
For each bench hosted fixture (`socket-patch-bench serve <pm>/hosted`, still running): pin the
project with one hosted scan, find a pin's url (one that carries a patch uuid) in a file the
scan wrote, then, per file that takes a comment, add one comment line holding
"<lead><that url>" and scan again. Leads: "patch: " (the control) and "パッチ：".
Prints the exit status per binary; 101 is a panic (its site is printed once per fixture)."""
import json, os, re, shutil, subprocess, sys
fx = sys.argv[1]; clis = sys.argv[2:]
PMS = "npm pnpm yarn-classic yarn-berry bun bun-isolated vlt pip uv pylock poetry pipenv pdm hatch bundler composer cargo golang nuget maven gradle".split()
HASH = lambda t: "\n# " + t + "\n"
SLASH = lambda t: "\n// " + t + "\n"
XML = lambda t: None
def pj(t):  # a "//" member of package.json
    return None
NOTES = {  # file -> how a comment is written there
    "requirements.txt": HASH, "requirements.in": HASH, "pyproject.toml": HASH, "hatch.toml": HASH, "poetry.toml": HASH,
    "Pipfile": HASH, "Gemfile": HASH, "Cargo.toml": HASH, ".cargo/config.toml": HASH, "go.mod": SLASH,
    "settings.gradle": SLASH, "build.gradle": SLASH, ".yarnrc.yml": HASH, "pnpm-workspace.yaml": HASH, ".npmrc": HASH,
    "pnpm-lock.yaml": HASH, "yarn.lock": HASH, "uv.lock": HASH, "poetry.lock": HASH, "pdm.lock": HASH, "pylock.toml": HASH,
    "Cargo.lock": HASH, "Gemfile.lock": None, "gradle.lockfile": HASH, ".bundle/config": HASH,
}
URL = re.compile(rb"https?://[^\s\"'<>,)\]]*[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[^\s\"'<>,)\]]*")
SKIP = {"node_modules", ".venv", "vendor", ".git", "target"}
for pm in PMS:
    line = open(os.path.join(fx, pm + ".serve.log")).read().strip().splitlines()[-1]
    toks = line.split(" "); env = {}; i = 2
    while "=" in toks[i] and not toks[i].startswith("/"):
        k, _, v = toks[i].partition("="); env[k] = v; i += 1
    base = os.path.join(fx, pm, pm + "-hosted"); pristine = os.path.join(base, "pristine", "project")
    pinned = os.path.join(base, "notes-pinned"); work = os.path.join(base, "notes-work")
    shutil.rmtree(pinned, ignore_errors=True); shutil.copytree(pristine, pinned, symlinks=True)
    subprocess.run([clis[0], "scan", "--json", "--cwd", pinned], env=env, capture_output=True, cwd=pinned)
    url = None; files = []
    for root, dirs, fs in os.walk(pinned):
        dirs[:] = [d for d in dirs if d not in SKIP]
        for f in fs:
            rel = os.path.relpath(os.path.join(root, f), pinned)
            if rel.count(os.sep) > 2: continue
            files.append(rel)
            if url is None:
                m = URL.search(open(os.path.join(pinned, rel), "rb").read())
                if m: url = m.group(0).decode()
    if url is None:
        print(f"{pm:13s} no pin url with a uuid in the project's files; skipped"); continue
    site = None
    for rel in sorted(files):
        base_name = rel if rel in NOTES else os.path.basename(rel)
        cells = []
        for lead in ("patch: ", "パッチ："):
            note = lead + url
            for cli in clis:
                shutil.rmtree(work, ignore_errors=True); shutil.copytree(pinned, work, symlinks=True)
                p = os.path.join(work, rel); b = open(p, "rb").read()
                if rel.endswith("package.json") or rel.endswith("composer.json") or rel == "vlt.json":
                    try:
                        d = json.loads(b); d["//"] = note; open(p, "w").write(json.dumps(d, indent=2, ensure_ascii=False) + "\n")
                    except Exception: cells.append("?"); continue
                elif rel.endswith(".xml") or rel.endswith(".config") or rel.endswith(".csproj"):
                    t = b.decode(); k = t.rfind("</")
                    open(p, "w").write(t[:k] + "<!-- " + note + " -->\n" + t[k:])
                elif NOTES.get(base_name):
                    open(p, "ab").write(NOTES[base_name](note).encode())
                else:
                    cells.append("-"); continue
                r = subprocess.run([cli, "scan", "--json", "--cwd", work], env=env, capture_output=True, cwd=work)
                cells.append(str(r.returncode))
                m = re.search(rb"panicked at ([^\n]*)", r.stderr)
                if m and not site: site = m.group(1).decode().replace("crates/socket-patch-core/src/", "")
        if set(cells) <= {"-"}: continue
        print(f"{pm:13s} {rel:42s} ascii lead: {' '.join(cells[:len(clis)]):8s} | パッチ： {' '.join(cells[len(clis):])}")
    if site: print(f"{'':13s} panic: {site}")
    shutil.rmtree(work, ignore_errors=True); shutil.rmtree(pinned, ignore_errors=True)

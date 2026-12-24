import sys, os, shutil, subprocess, hashlib
sys.argv = [sys.argv[0]] + sys.argv[1:]
import importlib.util
spec = importlib.util.spec_from_file_location("rows", "rows.py"); rows = importlib.util.module_from_spec(spec); spec.loader.exec_module(rows)
cli = os.path.abspath("sp-main")
def h(root):
    return {k: hashlib.sha1(v).hexdigest()[:8] for k, v in rows.snap(root).items() if k.startswith("pnpm-")}
for extra in (["--json"], [], ["--silent"], ["--dry-run"], ["--dry-run", "--json"]):
    root = os.path.abspath("work/one"); shutil.rmtree(root, ignore_errors=True); rows.ROWS[sys.argv[1]](root)
    b = h(root)
    p = rows.run(cli, root, sys.argv[2:] + extra)
    a = h(root)
    print(f"{' '.join(sys.argv[2:] + extra)}: exit={p.returncode} files changed={sorted(k for k in a if a[k]!=b.get(k)) + sorted(k for k in b if k not in a)}")
    if "--json" not in extra:
        for l in p.stdout.splitlines(): print("    stdout|", l[:200])
        for l in p.stderr.splitlines():
            if "api-token" in l or "Got: fake" in l: continue
            print("    stderr|", l[:200])

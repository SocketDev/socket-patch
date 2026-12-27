#!/usr/bin/env python3
"""Where real Bundler installs a gem under one `.bundle/config` spelling,
against whether a scan asks the patch API about that gem.
usage: rows.py <cli> <work-dir> <api-port> <api-log> [variant ...]
The API is ../mvnscope/emptyapi.py on <api-port>, logging to <api-log>.
The batch names a locked gem whether or not it is installed, so the
oracle is the scan's "not yet installed (lockfile-only)" note.
Each variant is a fresh project (one gem, `rainbow` 3.1.1), a fresh HOME
and a fresh GEM_HOME, so the gem is in exactly one place."""
import json, os, shutil, subprocess, sys

CLI, WORK, PORT, LOG = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
GEM, VER = "rainbow", "3.1.1"

# name -> (local config text or None, global config text or None, extra env)
V = {
    "standard":      ('---\nBUNDLE_PATH: "vendor/bundle"\n', None, {}),
    "unquoted":      ('---\nBUNDLE_PATH: vendor/bundle\n', None, {}),
    "single-quoted": ("---\nBUNDLE_PATH: 'vendor/bundle'\n", None, {}),
    "no-space":      ('---\nBUNDLE_PATH:"vendor/bundle"\n', None, {}),
    "indented":      ('---\n  BUNDLE_PATH: "vendor/bundle"\n', None, {}),
    "comment":       ('---\nBUNDLE_PATH: "vendor/bundle" # where gems go\n', None, {}),
    "comment-bare":  ('---\nBUNDLE_PATH: vendor/bundle # where gems go\n', None, {}),
    "crlf":          ('---\r\nBUNDLE_PATH: "vendor/bundle"\r\n', None, {}),
    "crlf-bare":     ('---\r\nBUNDLE_PATH: vendor/bundle\r\n', None, {}),
    "lowercase":     ('---\nbundle_path: "vendor/bundle"\n', None, {}),
    "quoted-key":    ('---\n"BUNDLE_PATH": "vendor/bundle"\n', None, {}),
    "two-spaces":    ('---\nBUNDLE_PATH:  "vendor/bundle"\n', None, {}),
    "tab":           ('---\nBUNDLE_PATH:\t"vendor/bundle"\n', None, {}),
    "trailing-ws":   ('---\nBUNDLE_PATH: "vendor/bundle"   \n', None, {}),
    "bom":           ('\ufeff---\nBUNDLE_PATH: "vendor/bundle"\n', None, {}),
    "no-header":     ('BUNDLE_PATH: "vendor/bundle"\n', None, {}),
    "no-final-eol":  ('---\nBUNDLE_PATH: "vendor/bundle"', None, {}),
    "duplicate":     ('---\nBUNDLE_PATH: "first"\nBUNDLE_PATH: "second"\n', None, {}),
    "tilde":         ('---\nBUNDLE_PATH: "~/gems"\n', None, {}),
    "colon-value":   ('---\nBUNDLE_PATH: "vendor: bundle"\n', None, {}),
    "system":        ('---\nBUNDLE_PATH: "vendor/bundle"\nBUNDLE_PATH__SYSTEM: "true"\n', None, {}),
    "deployment":    ('---\nBUNDLE_DEPLOYMENT: "true"\n', None, {}),
    "shared-off":    ('---\nBUNDLE_PATH: "vendor/bundle"\nBUNDLE_DISABLE_SHARED_GEMS: "true"\n', None, {}),
    "global":        (None, '---\nBUNDLE_PATH: "vendor/bundle"\n', {}),
    "global-crlf":   (None, '---\r\nBUNDLE_PATH: "vendor/bundle"\r\n', {}),
    "env-over-global": (None, '---\nBUNDLE_PATH: "from-global"\n', {"BUNDLE_PATH": "from-env"}),
    "local-over-env": ('---\nBUNDLE_PATH: "from-local"\n', None, {"BUNDLE_PATH": "from-env"}),
    "env-system":    ('---\nBUNDLE_PATH: "vendor/bundle"\n', None, {"BUNDLE_PATH__SYSTEM": "true"}),
    "bare-trailing-space": ('---\nBUNDLE_PATH: vendor/bundle \n', None, {}),
    "bare-two-spaces": ('---\nBUNDLE_PATH:  vendor/bundle\n', None, {}),
    "bare-trailing-tab": ('---\nBUNDLE_PATH: vendor/bundle\t\n', None, {}),
    "env-trailing-space": (None, None, {"BUNDLE_PATH": "vendor/bundle "}),
    "env-tilde":     (None, None, {"BUNDLE_PATH": "~/gems"}),
    "global-tilde":  (None, '---\nBUNDLE_PATH: "~/gems"\n', {}),
    "none":          (None, None, {}),
}

def env_for(base, extra):
    e = {k: v for k, v in os.environ.items() if k.lower().endswith("_proxy") or k in ("PATH", "SSL_CERT_FILE", "LANG")}
    e.update(HOME=f"{base}/home", GEM_HOME=f"{base}/gemhome", SOCKET_TELEMETRY_DISABLED="1", SOCKET_NO_CONFIG="1",
             SOCKET_NO_UPDATE_CHECK="1", NO_COLOR="1")
    e["NO_PROXY"] = "127.0.0.1,localhost"
    e.update(extra)
    return e

def sh(cmd, cwd, env, t=180):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=t)

names = sys.argv[5:] or list(V)
for name in names:
    local, glob, extra = V[name]
    base = os.path.join(WORK, name); shutil.rmtree(base, ignore_errors=True)
    proj = f"{base}/proj"; os.makedirs(proj); os.makedirs(f"{base}/home/.bundle"); os.makedirs(f"{base}/gemhome")
    open(f"{proj}/Gemfile", "w").write(f'source "https://rubygems.org"\ngem "{GEM}", "{VER}"\n')
    env = env_for(base, extra)
    if name == "deployment":  # a deployment install needs the lock first
        sh(["bundle", "lock"], proj, env)
    if local is not None:
        os.makedirs(f"{proj}/.bundle"); open(f"{proj}/.bundle/config", "w", newline="").write(local)
    if glob is not None:
        open(f"{base}/home/.bundle/config", "w", newline="").write(glob)
    inst = sh(["bundle", "install"], proj, env)
    where = sh(["bundle", "exec", "ruby", "-e", f'puts Gem.loaded_specs["{GEM}"].full_gem_path'], proj, env)
    oracle = where.stdout.strip().splitlines()[-1] if where.returncode == 0 and where.stdout.strip() else f"(bundle exec failed: {(where.stderr or inst.stderr).strip().splitlines()[-1:]})"
    rel = oracle.replace(base + "/", "")
    open(LOG, "w").close()
    scan = sh([CLI, "scan", "--mode", "agent", "--dry-run", "--yes", "--api-url", f"http://127.0.0.1:{PORT}", "--api-token", "tok", "--org", "o"], proj, env)
    log = open(LOG).read()
    asked = f"pkg:gem/{GEM}@{VER}" in log
    tail = [l for l in (scan.stdout + scan.stderr).splitlines() if l.strip() and "api-token" not in l and "Got: tok" not in l]
    out = scan.stdout + scan.stderr
    seen = "NO (lockfile-only)" if "not yet installed" in out else ("yes" if asked else "NO (not asked)")
    found = next((l for l in tail if l.startswith("Found ")), "")
    print(f"{name:16} bundler: {rel!r:62} scan sees it installed: {seen:18} exit {scan.returncode} | {found}")

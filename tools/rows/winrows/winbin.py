#!/usr/bin/env python3
"""winbin.py <args...>: run main's x86_64-pc-windows-gnu socket-patch under Wine as if it were
the binary: same working directory, arguments and exit code. Every environment value that is an
absolute Unix path (and each such word of MAVEN_ARGS) is given to the Windows process as its
Z:\\ name, USERPROFILE is set from HOME, and TMPDIR is dropped (Wine 9 aborts on it)."""
import os, subprocess, sys, tempfile
S = os.environ["WINBIN_HOME"]  # a work directory holding bin/socket-patch.exe, wineprefix/ and battmp/
EXE = os.environ.get("WINBIN_EXE", S + "/bin/socket-patch.exe"); PREFIX = S + "/wineprefix"
def w(p): return "Z:" + p.replace("/", "\\")
keep = {"PATH", "PWD", "OLDPWD", "SHELL", "WINEPREFIX", "TMPDIR", "_", "LD_LIBRARY_PATH"}
sets = {}
for k, v in os.environ.items():
    if k in keep: continue
    if v.startswith("/") and "\n" not in v: sets[k] = w(v)
    elif k == "MAVEN_ARGS": sets[k] = " ".join(w(t) if t.startswith("/") else t for t in v.split(" "))
if "HOME" in os.environ: sets["USERPROFILE"] = w(os.environ["HOME"])
fd, bat = tempfile.mkstemp(suffix=".bat", dir=S + "/battmp"); os.close(fd)
q = lambda a: '"' + a + '"'
with open(bat, "w", newline="\r\n") as f:
    f.write("@echo off\n")
    for k, v in sets.items(): f.write(f'set "{k}={v}"\n')
    f.write(" ".join([q(w(EXE))] + [q(a) for a in sys.argv[1:]]) + "\nexit /b %ERRORLEVEL%\n")
env = {k: v for k, v in os.environ.items() if k != "TMPDIR" and k not in sets}
env.update(PATH="/usr/lib/wine:/usr/bin:/bin", WINEPREFIX=PREFIX, WINEDEBUG="-all", HOME="/root", LC_ALL="C.UTF-8")
p = subprocess.run(["/usr/lib/wine/wine64", "cmd", "/c", w(bat)], env=env, capture_output=True)
os.unlink(bat)
sys.stdout.buffer.write(p.stdout.replace(b"\r\n", b"\n")); sys.stderr.buffer.write(p.stderr.replace(b"\r\n", b"\n"))
sys.exit(p.returncode)

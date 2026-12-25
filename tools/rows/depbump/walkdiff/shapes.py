#!/usr/bin/env python3
"""Tree shapes for walkdiff. usage: shapes.py <dir>"""
import os, sys, socket
base = os.path.abspath(sys.argv[1])
def shape(name):
    d = os.path.join(base, name); os.makedirs(os.path.join(d, "root"), exist_ok=True); return d, os.path.join(d, "root")
def w(p, text="x"):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f: f.write(text)

d, r = shape("plain")
for p in ["a/1.txt", "a/b/2.txt", "a/b/c/3.txt", "z.txt", "m/n/o/p/q.txt"]: w(os.path.join(r, p), p)
os.makedirs(os.path.join(r, "empty"))

d, r = shape("deep30")
cur = r
for i in range(30):
    w(os.path.join(cur, f"f{i}.txt")); w(os.path.join(cur, f"side{i}", "s.txt")); w(os.path.join(cur, f"zside{i}", "deeper", "s.txt"))
    cur = os.path.join(cur, f"lvl{i}"); os.makedirs(cur)
w(os.path.join(cur, "leaf.txt"))

d, r = shape("deep30_links")
cur = r
for i in range(30):
    w(os.path.join(cur, f"f{i}.txt"))
    os.symlink(f"f{i}.txt", os.path.join(cur, f"lf{i}"))
    os.makedirs(os.path.join(cur, f"real{i}")); w(os.path.join(cur, f"real{i}", "in.txt"))
    os.symlink(f"real{i}", os.path.join(cur, f"ld{i}"))
    cur = os.path.join(cur, f"lvl{i}"); os.makedirs(cur)

d, r = shape("symlink_dir"); w(os.path.join(r, "real/f.txt")); os.symlink("real", os.path.join(r, "link"))
d, r = shape("symlink_file"); w(os.path.join(r, "f.txt")); os.symlink("f.txt", os.path.join(r, "link"))
d, r = shape("dangling"); w(os.path.join(r, "f.txt")); os.symlink("nowhere", os.path.join(r, "broken")); os.symlink("/nonexistent/abs", os.path.join(r, "broken_abs"))
d, r = shape("loop_up"); w(os.path.join(r, "a/b/f.txt")); os.symlink("../..", os.path.join(r, "a/b/up"))
d, r = shape("loop_self"); w(os.path.join(r, "f.txt")); os.symlink("self", os.path.join(r, "self")); os.symlink("b", os.path.join(r, "a")); os.symlink("a", os.path.join(r, "b"))
d, r = shape("loop_sibling"); w(os.path.join(r, "x/f.txt")); os.symlink("../y", os.path.join(r, "x/toy")); os.makedirs(os.path.join(r, "y")); os.symlink("../x", os.path.join(r, "y/tox"))
d, r = shape("link_outside"); w(os.path.join(d, "outside/o.txt")); os.symlink("../../outside", os.path.join(r, "out")); w(os.path.join(r, "in.txt"))
d, r = shape("link_twice"); w(os.path.join(r, "real/f.txt")); os.symlink("real", os.path.join(r, "l1")); os.symlink("real", os.path.join(r, "l2")); os.symlink("l1", os.path.join(r, "l3"))

d, r = shape("root_symlink_dir"); w(os.path.join(d, "target/f.txt")); w(os.path.join(d, "target/sub/g.txt")); os.rmdir(r); os.symlink("target", r)
d, r = shape("root_symlink_file"); w(os.path.join(d, "target.txt")); os.rmdir(r); os.symlink("target.txt", r)
d, r = shape("root_dangling"); os.rmdir(r); os.symlink("nowhere", r)
d, r = shape("root_file"); os.rmdir(r); w(r)
d, r = shape("root_missing"); os.rmdir(r)
d, r = shape("root_loop"); os.rmdir(r); os.symlink("root", r)
d, r = shape("root_symlink_chain"); w(os.path.join(d, "target/f.txt")); os.rmdir(r); os.symlink("target", os.path.join(d, "mid")); os.symlink("mid", r)
d, r = shape("root_trailing_slash"); w(os.path.join(r, "a/f.txt")); open(os.path.join(d, "ROOT"), "w").write("root/")
d, r = shape("root_dot"); w(os.path.join(r, "a/f.txt")); open(os.path.join(d, "CWD"), "w").write("root"); open(os.path.join(d, "RELROOT"), "w").write(".")
d, r = shape("root_dotdot"); w(os.path.join(r, "a/f.txt")); open(os.path.join(d, "CWD"), "w").write("root/a"); open(os.path.join(d, "RELROOT"), "w").write("..")
d, r = shape("root_rel_name"); w(os.path.join(r, "a/f.txt")); open(os.path.join(d, "CWD"), "w").write("."); open(os.path.join(d, "RELROOT"), "w").write("root")
d, r = shape("root_empty_string"); w(os.path.join(r, "a/f.txt")); open(os.path.join(d, "CWD"), "w").write("root"); open(os.path.join(d, "RELROOT"), "w").write("")
d, r = shape("root_dot_slash_components"); w(os.path.join(r, "a/f.txt")); open(os.path.join(d, "CWD"), "w").write("."); open(os.path.join(d, "RELROOT"), "w").write("./root/./a/../a")
d, r = shape("root_symlink_dir_slash"); w(os.path.join(d, "target/f.txt")); os.rmdir(r); os.symlink("target", r); open(os.path.join(d, "ROOT"), "w").write("root/")
d, r = shape("root_empty")

d, r = shape("special"); w(os.path.join(r, "f.txt")); os.mkfifo(os.path.join(r, "fifo"))
os.chdir(r); s = socket.socket(socket.AF_UNIX); s.bind("sock"); s.close(); os.chdir(base)
os.symlink("fifo", os.path.join(r, "tofifo"))

d, r = shape("non_utf8")
os.makedirs(os.path.join(r.encode(), b"d\xff\xfe")); open(os.path.join(r.encode(), b"d\xff\xfe", b"f\x80.txt"), "w").write("x"); w(os.path.join(r, "ok.txt"))
w(os.path.join(r, "new\nline.txt")); w(os.path.join(r, "sp ace/t\tab.txt")); w(os.path.join(r, "ünï/çødé.txt"))

d, r = shape("wide")
for i in range(3000): w(os.path.join(r, f"n{i:05}.txt"))
for i in range(300): w(os.path.join(r, f"d{i:04}", "x.txt"))

d, r = shape("long_path")
cur = r
for i in range(22):
    cur = os.path.join(cur, ("L%02d" % i) + "x" * 240)
    try:
        os.mkdir(cur)
    except OSError:
        # past PATH_MAX: go by descriptor
        fd = os.open(os.path.dirname(cur), os.O_RDONLY) if len(os.path.dirname(cur)) < 4000 else None
        break
# extend past PATH_MAX with chdir
os.chdir(r)
n = 0
while True:
    names = [e for e in os.listdir(".") if e.startswith("L")]
    if not names: break
    os.chdir(names[0]); n += 1
for i in range(n, 22):
    name = ("L%02d" % i) + "x" * 240
    os.mkdir(name); os.chdir(name)
open("leaf.txt", "w").write("x")
os.chdir(base)

d, r = shape("pnpm_like")
w(os.path.join(r, "node_modules/.pnpm/x@1.0.0/node_modules/x/index.js")); w(os.path.join(r, "node_modules/.pnpm/x@1.0.0/node_modules/x/package.json"))
w(os.path.join(r, "node_modules/.pnpm/y@2.0.0/node_modules/y/index.js"))
os.symlink("../../x@1.0.0/node_modules/x", os.path.join(r, "node_modules/.pnpm/y@2.0.0/node_modules/x"))
os.symlink(".pnpm/x@1.0.0/node_modules/x", os.path.join(r, "node_modules/x")); os.symlink(".pnpm/y@2.0.0/node_modules/y", os.path.join(r, "node_modules/y"))
os.makedirs(os.path.join(r, "node_modules/@scope")); os.symlink("../.pnpm/y@2.0.0/node_modules/y", os.path.join(r, "node_modules/@scope/z"))

d, r = shape("hardlinks"); w(os.path.join(r, "a.txt")); os.link(os.path.join(r, "a.txt"), os.path.join(r, "b.txt")); w(os.path.join(r, "sub/c.txt")); os.link(os.path.join(r, "a.txt"), os.path.join(r, "sub/d.txt"))
d, r = shape("mount_like"); w(os.path.join(r, "f.txt")); os.symlink("/proc/self", os.path.join(r, "proc")); os.symlink("/dev/null", os.path.join(r, "null"))
d, r = shape("names_order")
for n in ["B", "a", "A", "b", "_", "-", "1", "10", "2", ".hidden", "é", "Z", "z", "a.b", "a-b", "a_b", "ab"]: w(os.path.join(r, n, "f"))
print("shapes:", len(os.listdir(base)))

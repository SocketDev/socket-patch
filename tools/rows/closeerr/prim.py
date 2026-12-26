#!/usr/bin/env python3
"""prim.py <mount dir> <remote dir>: what the mount does with a write the remote
has no room for. Fills the remote first. Expect on sshfs: write ok, fsync on the
same descriptor EIO; write ok, close EIO, 0 bytes; fsync on a new descriptor ok."""
import os, sys
mnt, remote = sys.argv[1:3]
st = os.statvfs(remote)
open(os.path.join(remote, "filler"), "wb").write(b"\0" * (st.f_bavail * st.f_frsize))
def attempt(label, f):
    try: print(label, "->", f())
    except OSError as e: print(label, "->", e)
fd = os.open(os.path.join(mnt, "prim1"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
attempt("write", lambda: os.write(fd, b"x" * 20000)); attempt("fsync, same descriptor", lambda: os.fsync(fd)); attempt("close", lambda: os.close(fd))
fd = os.open(os.path.join(mnt, "prim2"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
attempt("write", lambda: os.write(fd, b"y" * 20000)); attempt("close, no fsync", lambda: os.close(fd))
print("bytes on the remote:", os.path.getsize(os.path.join(remote, "prim2")))
fd = os.open(os.path.join(mnt, "prim2"), os.O_RDONLY)
attempt("fsync, new descriptor", lambda: os.fsync(fd)); os.close(fd)
for n in ("prim1", "prim2", "filler"): os.remove(os.path.join(remote, n))

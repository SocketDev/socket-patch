#!/usr/bin/env python3
"""unsynced.py <strace log>: the files a command opened for writing and closed
without an fsync on that descriptor (strace -f -e trace=openat,open,creat,fsync,fdatasync,close,rename,renameat,renameat2,unlink,unlinkat).
A file written this way and then renamed into place is one whose failed write a
mount that reports at close (NFS, sshfs, SMB) never shows the command."""
import re, sys, collections
fds = {}; out = collections.OrderedDict(); renames = {}
for line in open(sys.argv[1]):
    m = re.match(r"(?:\[pid\s+(\d+)\]\s+|(\d+)\s+)?(\w+)\((.*)\)\s+=\s+(-?\d+)", line)
    if not m: continue
    call, a, ret = m.group(3), m.group(4), int(m.group(5))
    if call in ("openat", "open", "creat") and ret >= 0:
        pm = re.search(r'"([^"]*)"', a)
        if pm and re.search(r"O_WRONLY|O_RDWR|creat", a if call != "creat" else "creat"):
            fds[ret] = [pm.group(1), False]
        else:
            fds.pop(ret, None)
    elif call in ("fsync", "fdatasync") and ret == 0:
        fd = int(a.split(",")[0])
        if fd in fds: fds[fd][1] = True
    elif call == "close":
        fd = int(a.split(",")[0])
        if fd in fds:
            path, synced = fds.pop(fd)
            if not synced: out[path] = True
    elif call.startswith("rename") and ret == 0:
        ps = re.findall(r'"([^"]*)"', a)
        if len(ps) == 2: renames[ps[0]] = ps[1]
for path in out:
    if "/dev/" in path or path.startswith("/proc") : continue
    print("unsynced:", re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27}", "<id>", path), "->", re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27}", "<id>", renames.get(path, "(not renamed)")))

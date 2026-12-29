#!/usr/bin/env python3
"""addmember.py <jar> <out> <text>: the jar plus one member, SOCKET_PATCHED.txt (stagejar.py's patched jar)."""
import io, sys, zipfile
buf = io.BytesIO(open(sys.argv[1], "rb").read())
with zipfile.ZipFile(buf, "a") as z: z.writestr("SOCKET_PATCHED.txt", sys.argv[3] + "\n")
open(sys.argv[2], "wb").write(buf.getvalue())

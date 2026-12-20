#!/usr/bin/env python3
"""Run a command on a pseudo-terminal and report what it did to it.
usage: ptyrun.py [--rows N] [--cols N] [--cwd DIR] [--pipe-out] [--pipe-err]
       [--step SPEC]... [--out FILE] -- <argv>
A step is run in order after the child starts:
  wait:<seconds>          sleep
  until:<text>            read until the output holds <text> (10 s cap)
  keys:<python-escaped>   write bytes to the terminal
  sig:<NAME>              send a signal to the child (TERM, HUP, INT, ...)
  size:<rows>x<cols>      resize the terminal (SIGWINCH)
Stdin, stdout and stderr of the child are the terminal; --pipe-out sends
stdout to a pipe and --pipe-err sends stderr to a file, and both are printed.
The environment is scrubbed: PATH, TERM, HOME (ROW_HOME) and ROW_ENV_<NAME>. Prints: exit status, the terminal's settings before
and after (ICANON, ECHO, ISIG), whether the alternate screen and the cursor
were left switched, and writes the raw bytes to --out."""
import os, pty, sys, time, termios, fcntl, struct, select, signal, subprocess

args = sys.argv[1:]
rows, cols, cwd, steps, out, pipe_out, pipe_err = 24, 80, None, [], None, False, False
while args and args[0] != "--":
    a = args.pop(0)
    if a == "--rows": rows = int(args.pop(0))
    elif a == "--cols": cols = int(args.pop(0))
    elif a == "--cwd": cwd = args.pop(0)
    elif a == "--step": steps.append(args.pop(0))
    elif a == "--out": out = args.pop(0)
    elif a == "--pipe-out": pipe_out = True
    elif a == "--pipe-err": pipe_err = True
    else: sys.exit(f"unknown option {a}")
argv = args[1:]

master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
def flags(fd):
    l = termios.tcgetattr(fd)[3]
    return "ICANON=%d ECHO=%d ISIG=%d" % (bool(l & termios.ICANON), bool(l & termios.ECHO), bool(l & termios.ISIG))
before = flags(slave)
env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("ROW_HOME", "/nonexistent"), "TERM": "xterm-256color",
       "SOCKET_TELEMETRY_DISABLED": "1", "SOCKET_NO_CONFIG": "1", "SOCKET_NO_UPDATE_CHECK": "1"}
for k, v in os.environ.items():
    if k.startswith("ROW_ENV_"): env[k[8:]] = v
def child_setup():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
stdout = subprocess.PIPE if pipe_out else slave
import tempfile
errf = tempfile.TemporaryFile() if pipe_err else None
p = subprocess.Popen(argv, stdin=slave, stdout=stdout, stderr=(errf if pipe_err else slave), cwd=cwd, env=env, preexec_fn=child_setup, close_fds=True)
buf = b""
def pump(seconds, until=None):
    global buf
    end = time.time() + seconds
    while time.time() < end:
        r, _, _ = select.select([master], [], [], 0.05)
        if r:
            try: data = os.read(master, 65536)
            except OSError: return
            if not data: return
            buf += data
        if until is not None and until in buf: return
for s in steps:
    kind, _, val = s.partition(":")
    if kind == "wait": pump(float(val))
    elif kind == "until": pump(10, val.encode().decode("unicode_escape").encode("latin-1"))
    elif kind == "keys": os.write(master, val.encode().decode("unicode_escape").encode("latin-1")); pump(0.3)
    elif kind == "sig": os.kill(p.pid, getattr(signal, "SIG" + val)); pump(0.5)
    elif kind == "size":
        r, c = val.split("x"); fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", int(r), int(c), 0, 0)); os.kill(p.pid, signal.SIGWINCH); pump(0.4)
    else: sys.exit(f"unknown step {s}")
deadline = time.time() + 15
while p.poll() is None and time.time() < deadline: pump(0.1)
hung = p.poll() is None
if hung: p.kill()
p.wait(); pump(0.3)
after = flags(slave)
alt = buf.rfind(b"\x1b[?1049h") > buf.rfind(b"\x1b[?1049l")
hidden = buf.rfind(b"\x1b[?25l") > buf.rfind(b"\x1b[?25h")
print(f"exit={p.returncode}{' (killed after 15 s: hung)' if hung else ''} tty before: {before}; after: {after}; alternate screen left on: {alt}; cursor left hidden: {hidden}; {len(buf)} bytes")
if pipe_out: print("stdout:", p.stdout.read()[:3000].decode("utf-8","replace"))
if pipe_err:
    errf.seek(0); print("stderr:", errf.read()[:3000].decode("utf-8","replace"))
if out: open(out, "wb").write(buf)

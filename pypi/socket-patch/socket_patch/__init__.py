"""Launcher for the socket-patch binary this wheel carries.

Each wheel on PyPI holds the prebuilt binary of one platform under
``socket_patch/bin``. The ``socket-patch`` command pip installs is
:func:`main`, which runs that binary with the command line it was given.
"""

import os
import signal
import subprocess
import sys


def _bin_dir():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin")


def _locate_binary():
    """Find the bundled binary: ``(path, None)``, or ``(None, problem)``.

    Never raises. The binary is made executable when it is not: an
    installer may have dropped the mode the wheel recorded.
    """
    bin_dir = _bin_dir()
    try:
        entries = os.listdir(bin_dir)
    except OSError:
        entries = []
    bins = [e for e in entries if e.startswith("socket-patch")]
    if len(bins) != 1:
        return None, f"Expected exactly one socket-patch binary in {bin_dir}, found {len(bins)}"
    bin_path = os.path.join(bin_dir, bins[0])
    try:
        if not os.access(bin_path, os.X_OK):
            os.chmod(bin_path, os.stat(bin_path).st_mode | 0o111)
    except OSError as e:
        return None, f"{bin_path} is not executable and could not be made so: {e}"
    return bin_path, None


def _resolve_binary():
    """The bundled binary's path, or ``None`` when it can't be run."""
    return _locate_binary()[0]


def main():
    bin_path, problem = _locate_binary()
    if bin_path is None:
        print(problem, file=sys.stderr)
        sys.exit(1)
    argv = [bin_path] + sys.argv[1:]
    if os.name == "posix":
        # Become the binary: it then gets the terminal's signals and returns
        # its own exit status, with no Python process left in between (a
        # Ctrl-C would otherwise end in this launcher's traceback).
        try:
            os.execv(bin_path, argv)
        except OSError as e:
            print(f"Could not run {bin_path}: {e}", file=sys.stderr)
            sys.exit(1)
    # Windows has no exec that keeps the console waiting, so run the binary
    # as a child and pass its exit code on. A Ctrl-C reaches every process
    # on the console. The binary handles its own; this launcher ignores it
    # while it waits, because subprocess.call would otherwise kill the
    # child mid-cleanup and the child's exit code would be lost.
    try:
        previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    except ValueError:
        # Not the main thread: signals are not delivered here anyway.
        previous = None
    try:
        code = subprocess.call(argv)
    finally:
        if previous is not None:
            signal.signal(signal.SIGINT, previous)
    raise SystemExit(code)

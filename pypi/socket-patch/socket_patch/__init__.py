"""Launcher for the socket-patch binary this wheel carries.

Each wheel on PyPI holds the prebuilt binary of one platform under
``socket_patch/bin``. The ``socket-patch`` command pip installs is
:func:`main`, which runs that binary with the command line it was given.
"""

import os
import subprocess
import sys


def _bin_dir():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin")


def _resolve_binary():
    """Locate the bundled socket-patch binary, or return ``None``.

    Never raises: returns ``None`` when the binary can't be found or can't be
    made executable.
    """
    bin_dir = _bin_dir()
    try:
        entries = os.listdir(bin_dir)
    except OSError:
        return None
    bins = [e for e in entries if e.startswith("socket-patch")]
    if len(bins) != 1:
        return None
    bin_path = os.path.join(bin_dir, bins[0])
    try:
        if not os.access(bin_path, os.X_OK):
            os.chmod(bin_path, os.stat(bin_path).st_mode | 0o111)
    except OSError:
        return None
    return bin_path


def main():
    bin_path = _resolve_binary()
    if bin_path is None:
        bin_dir = _bin_dir()
        try:
            count = len([e for e in os.listdir(bin_dir) if e.startswith("socket-patch")])
        except OSError:
            count = 0
        print(
            f"Expected exactly one socket-patch binary in {bin_dir}, found {count}",
            file=sys.stderr,
        )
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
    # Windows has no exec that keeps the console waiting, so run it as a
    # child and pass its exit code on. The child shares the console and
    # handles Ctrl-C itself; wait for it instead of dying first.
    try:
        raise SystemExit(subprocess.call(argv))
    except KeyboardInterrupt:
        raise SystemExit(130)

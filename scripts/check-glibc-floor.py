#!/usr/bin/env python3
"""Fail when a glibc release binary needs a newer glibc than 2.17.

usage: check-glibc-floor.py BINARY [BINARY ...]

glibc 2.17 is what `manylinux2014` means and what RHEL 7 ships; the glibc
release binaries are built against it (release.yml). A binary linked
against a newer glibc can pick up a newer symbol version without any
source change. 5.2.0 did: the build image bound one weak symbol of Rust's
standard library to `GLIBC_2.18`, and the binary stopped starting on 2.17.

The release build runs this on each glibc binary before anything is
tagged. Without it the PyPI leg, which names a wheel after the glibc its
binary needs, would publish a `manylinux_2_18` wheel, and pip on a 2.17
system would skip it without a word and install the last release that has
a wheel it can use.

Exit 1 when any binary needs more than the floor, or is not a dynamically
linked glibc binary at all. The ELF reader is the wheel builder's
(scripts/build-pypi-wheels.py), so the gate and the wheel tag agree.
"""

import importlib.util
import sys
from pathlib import Path

_BUILDER = Path(__file__).resolve().parent / "build-pypi-wheels.py"


def _load_builder():
    spec = importlib.util.spec_from_file_location("build_pypi_wheels", _BUILDER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(path: Path, builder) -> str:
    """The problem with the binary at `path`, or "" when it runs on the floor."""
    floor = builder.MANYLINUX_FLOOR
    try:
        required = builder.glibc_requirement(path.read_bytes())
    except (OSError, ValueError) as e:
        return f"{path}: {e}"
    if required is None:
        return f"{path}: names no glibc version; is it a dynamically linked glibc build?"
    if required > floor:
        return (f"{path}: needs glibc {required[0]}.{required[1]}, "
                f"and must start on glibc {floor[0]}.{floor[1]}")
    print(f"{path}: needs glibc {required[0]}.{required[1]}")
    return ""


def main(argv) -> int:
    if not argv:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    builder = _load_builder()
    problems = [p for p in (check(Path(arg), builder) for arg in argv) if p]
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

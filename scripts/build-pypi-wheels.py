#!/usr/bin/env python3
"""Build the platform-tagged PyPI wheels for socket-patch.

Each wheel holds the Python launcher (`pypi/socket-patch/socket_patch`) and
the prebuilt binary of one platform, taken from that platform's release
archive, so `pip install socket-patch` downloads one binary, not all of
them. The wheels are written directly (a wheel is a zip with three metadata
files), with the standard library only: nothing is compiled here.

Every target in TARGETS must have its archive in --artifacts, so a release
can't publish a partial set; --allow-missing lifts that for a local build
of one platform.

Usage:
    build-pypi-wheels.py --version X.Y.Z --artifacts DIR [--dist DIR]
                         [--pyproject-dir DIR] [--allow-missing]
"""

import argparse
import hashlib
import re
import stat
import struct
import sys
import zipfile
from base64 import urlsafe_b64encode
from pathlib import Path

# Rust target triple -> its wheel platform tag, release archive extension and
# the binary's name inside the archive. A glibc target has `manylinux_arch`
# in place of a fixed tag: its tag names the oldest glibc the binary can
# start on, which is read from the binary (`manylinux_tag`).
# Android is omitted — no standard PyPI platform tag exists for it.
TARGETS = {
    "aarch64-apple-darwin": {
        "platform_tag": "macosx_11_0_arm64",
        "archive_ext": "tar.gz",
        "binary_name": "socket-patch",
    },
    "x86_64-apple-darwin": {
        "platform_tag": "macosx_10_12_x86_64",
        "archive_ext": "tar.gz",
        "binary_name": "socket-patch",
    },
    "x86_64-unknown-linux-gnu": {
        "manylinux_arch": "x86_64",
        "archive_ext": "tar.gz",
        "binary_name": "socket-patch",
    },
    "x86_64-unknown-linux-musl": {
        "platform_tag": "musllinux_1_1_x86_64",
        "archive_ext": "tar.gz",
        "binary_name": "socket-patch",
    },
    "aarch64-unknown-linux-gnu": {
        "manylinux_arch": "aarch64",
        "archive_ext": "tar.gz",
        "binary_name": "socket-patch",
    },
    "aarch64-unknown-linux-musl": {
        "platform_tag": "musllinux_1_1_aarch64",
        "archive_ext": "tar.gz",
        "binary_name": "socket-patch",
    },
    "arm-unknown-linux-gnueabihf": {
        "manylinux_arch": "armv7l",
        "archive_ext": "tar.gz",
        "binary_name": "socket-patch",
    },
    "arm-unknown-linux-musleabihf": {
        "platform_tag": "musllinux_1_1_armv7l",
        "archive_ext": "tar.gz",
        "binary_name": "socket-patch",
    },
    "i686-unknown-linux-gnu": {
        "manylinux_arch": "i686",
        "archive_ext": "tar.gz",
        "binary_name": "socket-patch",
    },
    "i686-unknown-linux-musl": {
        "platform_tag": "musllinux_1_1_i686",
        "archive_ext": "tar.gz",
        "binary_name": "socket-patch",
    },
    "x86_64-pc-windows-msvc": {
        "platform_tag": "win_amd64",
        "archive_ext": "zip",
        "binary_name": "socket-patch.exe",
    },
    "i686-pc-windows-msvc": {
        "platform_tag": "win32",
        "archive_ext": "zip",
        "binary_name": "socket-patch.exe",
    },
    "aarch64-pc-windows-msvc": {
        "platform_tag": "win_arm64",
        "archive_ext": "zip",
        "binary_name": "socket-patch.exe",
    },
}

DIST_NAME = "socket_patch"
PKG_NAME = "socket-patch"


def sha256_digest(data: bytes) -> str:
    """Return the URL-safe base64 SHA-256 digest for RECORD."""
    h = hashlib.sha256(data)
    return "sha256=" + urlsafe_b64encode(h.digest()).decode("ascii").rstrip("=")


def extract_binary(artifacts_dir: Path, target: str, info: dict) -> bytes:
    """Extract the binary from the artifact archive and return its contents."""
    ext = info["archive_ext"]
    archive_path = artifacts_dir / f"socket-patch-{target}.{ext}"
    if not archive_path.exists():
        raise FileNotFoundError(f"Artifact not found: {archive_path}")

    binary_name = info["binary_name"]
    if ext == "tar.gz":
        import tarfile

        with tarfile.open(archive_path, "r:gz") as tf:
            member = tf.getmember(binary_name)
            f = tf.extractfile(member)
            if f is None:
                raise ValueError(f"Could not extract {binary_name} from {archive_path}")
            return f.read()
    elif ext == "zip":
        with zipfile.ZipFile(archive_path, "r") as zf:
            return zf.read(binary_name)
    else:
        raise ValueError(f"Unknown archive extension: {ext}")


# The oldest glibc a manylinux tag may name, and the one `manylinux2014` means.
MANYLINUX_FLOOR = (2, 17)

_SHT_GNU_VERNEED = 0x6FFFFFFE
_GLIBC_VERSION = re.compile(r"^GLIBC_(\d+)\.(\d+)(?:\.\d+)?$")


def glibc_requirement(binary: bytes):
    """The newest glibc version an ELF binary requires, as (major, minor),
    or None when it requires none (a static binary).

    Read from the version requirements the dynamic loader checks at start
    (the `.gnu.version_r` section): a binary that names `GLIBC_2.18` there
    does not start on glibc 2.17, whatever the symbol behind it is used for.
    A requirement the linker marked weak counts like any other. glibc 2.17
    lets the missing version pass, then fails to bind the symbol that names
    it: "symbol ..., version GLIBC_2.18 not defined in file libc.so.6".

    A `GLIBC_` requirement that is not a version number, such as
    `GLIBC_ABI_DT_RELR` (which glibc before 2.36 refuses), has no place on
    that scale, so it is an error and not a guess.
    """
    try:
        return _glibc_requirement(binary)
    except (struct.error, IndexError) as e:
        raise ValueError(f"truncated or malformed ELF file ({e})") from e


def _glibc_requirement(binary: bytes):
    if binary[:4] != b"\x7fELF":
        raise ValueError("not an ELF binary")
    wide = {1: False, 2: True}.get(binary[4])
    if wide is None or binary[5] not in (1, 2):
        raise ValueError("unknown ELF class or byte order")
    end = "<" if binary[5] == 1 else ">"

    def unpack(fmt, offset):
        return struct.unpack_from(end + fmt, binary, offset)

    if wide:
        (shoff,) = unpack("Q", 0x28)
        shentsize, shnum = unpack("HH", 0x3A)
    else:
        (shoff,) = unpack("I", 0x20)
        shentsize, shnum = unpack("HH", 0x2E)

    def section(index):
        base = shoff + index * shentsize
        if wide:
            _name, kind, _flags, _addr, offset, size, link, info = unpack("IIQQQQII", base)
        else:
            _name, kind, _flags, _addr, offset, size, link, info = unpack("IIIIIIII", base)
        return kind, offset, size, link, info

    def string(table_offset, index):
        start = table_offset + index
        return binary[start:binary.index(b"\0", start)].decode("ascii", "replace")

    newest = None
    for i in range(shnum):
        kind, offset, _size, link, count = section(i)
        if kind != _SHT_GNU_VERNEED:
            continue
        _, strings, _, _, _ = section(link)
        need = offset
        for _ in range(count):
            _version, aux_count, _file, aux_offset, next_need = unpack("HHIII", need)
            aux = need + aux_offset
            for _ in range(aux_count):
                _hash, _flags, _other, name, next_aux = unpack("IHHII", aux)
                required = string(strings, name)
                m = _GLIBC_VERSION.match(required)
                if required.startswith("GLIBC_") and not m:
                    raise ValueError(f"glibc requirement {required} is not a version number")
                if m:
                    version = (int(m.group(1)), int(m.group(2)))
                    newest = version if newest is None else max(newest, version)
                if not next_aux:
                    break
                aux += next_aux
            if not next_need:
                break
            need += next_need
    return newest


def manylinux_tag(binary: bytes, arch: str) -> str:
    """The manylinux platform tag for a glibc binary: the glibc version it
    requires, and never one below MANYLINUX_FLOOR. A binary that runs on the
    floor also gets the `manylinux2014` alias an old pip looks for."""
    required = glibc_requirement(binary)
    if required is None:
        raise ValueError(f"{arch}: the binary names no glibc version; is it a glibc build?")
    major, minor = max(required, MANYLINUX_FLOOR)
    tag = f"manylinux_{major}_{minor}_{arch}"
    if (major, minor) == MANYLINUX_FLOOR:
        tag += f".manylinux2014_{arch}"
    return tag


def platform_tag(info: dict, binary: bytes) -> str:
    """The wheel platform tag of a target, given its binary."""
    if "manylinux_arch" in info:
        return manylinux_tag(binary, info["manylinux_arch"])
    return info["platform_tag"]


def read_pyproject_metadata(pyproject_dir: Path) -> dict:
    """Read metadata fields from pyproject.toml (simple parser, no toml dep)."""
    pyproject_path = pyproject_dir / "pyproject.toml"
    text = pyproject_path.read_text()

    def table_body(name: str) -> str:
        m = re.search(rf"^\[{re.escape(name)}\]\n(.*?)(?=^\[|\Z)", text, re.MULTILINE | re.DOTALL)
        if not m:
            raise ValueError(f"Could not find [{name}] in {pyproject_path}")
        return m.group(1)

    # Fields are read from [project] only, the table release.py stamps: a
    # `version` or `name` key of another table is not the package's.
    project = table_body("project")

    def extract_field(name: str) -> str:
        m = re.search(rf'^{name}\s*=\s*"(.*?)"', project, re.MULTILINE)
        if not m:
            raise ValueError(f"Could not find {name} in [project] of {pyproject_path}")
        return m.group(1)

    def extract_list(name: str) -> list:
        m = re.search(rf"^{name}\s*=\s*\[(.*?)\]", project, re.MULTILINE | re.DOTALL)
        if not m:
            raise ValueError(f"Could not find {name} in [project] of {pyproject_path}")
        return re.findall(r'"(.*?)"', m.group(1))

    def extract_table(name: str) -> list:
        return re.findall(r'^([A-Za-z][\w-]*)\s*=\s*"(.*?)"', table_body(name), re.MULTILINE)

    readme_path = pyproject_dir / "README.md"
    readme = readme_path.read_text() if readme_path.exists() else ""

    return {
        "name": extract_field("name"),
        "version": extract_field("version"),
        "description": extract_field("description"),
        "license": extract_field("license"),
        "requires_python": extract_field("requires-python"),
        "keywords": extract_list("keywords"),
        "classifiers": extract_list("classifiers"),
        "urls": extract_table("project.urls"),
        "readme": readme,
    }


def read_init_py(pyproject_dir: Path) -> bytes:
    """Read the __init__.py file for inclusion in wheels."""
    init_path = pyproject_dir / "socket_patch" / "__init__.py"
    return init_path.read_bytes()


def build_wheel(
    target: str,
    info: dict,
    version: str,
    metadata: dict,
    init_py: bytes,
    binary_data: bytes,
    dist_dir: Path,
) -> Path:
    """Build a single platform-tagged wheel and return the path."""
    tag = platform_tag(info, binary_data)
    binary_name = info["binary_name"]

    # Wheel filename: {name}-{version}-{python tag}-{abi tag}-{platform tag}.whl
    wheel_name = f"{DIST_NAME}-{version}-py3-none-{tag}.whl"
    wheel_path = dist_dir / wheel_name

    dist_info = f"{DIST_NAME}-{version}.dist-info"

    # Build file entries: (archive_name, data, is_executable)
    files = []

    # __init__.py
    files.append((f"{DIST_NAME}/__init__.py", init_py, False))

    # Binary
    files.append((f"{DIST_NAME}/bin/{binary_name}", binary_data, True))

    # METADATA
    metadata_header = (
        f"Metadata-Version: 2.1\n"
        f"Name: {metadata['name']}\n"
        f"Version: {version}\n"
        f"Summary: {metadata['description']}\n"
        f"License: {metadata['license']}\n"
        f"Keywords: {','.join(metadata['keywords'])}\n"
    )
    for label, url in metadata["urls"]:
        metadata_header += f"Project-URL: {label}, {url}\n"
    for classifier in metadata["classifiers"]:
        metadata_header += f"Classifier: {classifier}\n"
    metadata_header += f"Requires-Python: {metadata['requires_python']}\n"
    if metadata.get("readme"):
        metadata_header += "Description-Content-Type: text/markdown\n"
        metadata_header += f"\n{metadata['readme']}"
    metadata_content = metadata_header.encode()
    files.append((f"{dist_info}/METADATA", metadata_content, False))

    # WHEEL
    wheel_content = (
        f"Wheel-Version: 1.0\n"
        f"Generator: build-pypi-wheels.py\n"
        f"Root-Is-Purelib: false\n"
    )
    # A compressed tag set (`a.b`) is one `Tag:` line per platform.
    for single in tag.split("."):
        wheel_content += f"Tag: py3-none-{single}\n"
    wheel_content = wheel_content.encode()
    files.append((f"{dist_info}/WHEEL", wheel_content, False))

    # entry_points.txt
    entry_points_content = (
        "[console_scripts]\n" "socket-patch = socket_patch:main\n"
    ).encode()
    files.append((f"{dist_info}/entry_points.txt", entry_points_content, False))

    # Build RECORD (must be last, references all other files)
    record_lines = []
    for name, data, _ in files:
        record_lines.append(f"{name},{sha256_digest(data)},{len(data)}")
    # RECORD itself has no hash
    record_name = f"{dist_info}/RECORD"
    record_lines.append(f"{record_name},,")
    record_content = "\n".join(record_lines).encode()
    files.append((record_name, record_content, False))

    # Write the zip
    with zipfile.ZipFile(wheel_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data, is_exec in files:
            info_obj = zipfile.ZipInfo(name)
            # Unix mode in the high half of external_attr. The file-type
            # bits matter: pip keeps a member's execute bits only when the
            # mode says it is a regular file, and installs it 0644 otherwise.
            info_obj.external_attr = (stat.S_IFREG | (0o755 if is_exec else 0o644)) << 16
            info_obj.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info_obj, data)

    return wheel_path


def main():
    parser = argparse.ArgumentParser(
        description="Build platform-tagged PyPI wheels for socket-patch"
    )
    parser.add_argument(
        "--version",
        required=True,
        help="Package version (e.g., 5.3.0); must be the one in pyproject.toml",
    )
    parser.add_argument(
        "--artifacts",
        required=True,
        help="Directory containing the release archives (socket-patch-<target>.tar.gz/.zip)",
    )
    parser.add_argument(
        "--dist",
        default="dist",
        help="Output directory for wheels (default: dist)",
    )
    parser.add_argument(
        "--pyproject-dir",
        default=None,
        help="Directory containing pyproject.toml (default: pypi/socket-patch relative to script)",
    )
    parser.add_argument(
        "--allow-missing",
        action="store_true",
        help="Skip a target whose archive is absent instead of failing (local builds)",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    artifacts_dir = Path(args.artifacts)
    pyproject_dir = (
        Path(args.pyproject_dir) if args.pyproject_dir else repo_root / "pypi" / "socket-patch"
    )

    metadata = read_pyproject_metadata(pyproject_dir)
    # The release stamp (scripts/release.py) writes the version into
    # pyproject.toml. A tag whose pyproject.toml was left behind is refused
    # here, before anything is built.
    if metadata["version"] != args.version:
        print(
            f"ERROR: --version {args.version} is not the version in "
            f"{pyproject_dir / 'pyproject.toml'} ({metadata['version']})",
            file=sys.stderr,
        )
        sys.exit(1)
    # A wheel's file name and metadata take a PEP 440 version. A stable
    # X.Y.Z is one as it stands; an rc (X.Y.Z-rc.N) is not, and this build
    # does not translate it.
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        print(f"ERROR: {args.version} is not a stable X.Y.Z version", file=sys.stderr)
        sys.exit(1)
    init_py = read_init_py(pyproject_dir)

    missing = [
        target
        for target, info in TARGETS.items()
        if not (artifacts_dir / f"socket-patch-{target}.{info['archive_ext']}").exists()
    ]
    if missing and not args.allow_missing:
        print(
            f"ERROR: no release archive in {artifacts_dir} for: {', '.join(missing)}",
            file=sys.stderr,
        )
        sys.exit(1)

    dist_dir = Path(args.dist)
    dist_dir.mkdir(parents=True, exist_ok=True)

    built = []
    for target, info in TARGETS.items():
        if target in missing:
            continue
        print(f"Building wheel for {target}...")
        binary_data = extract_binary(artifacts_dir, target, info)
        wheel_path = build_wheel(
            target=target,
            info=info,
            version=args.version,
            metadata=metadata,
            init_py=init_py,
            binary_data=binary_data,
            dist_dir=dist_dir,
        )
        size_mb = wheel_path.stat().st_size / (1024 * 1024)
        print(f"  -> {wheel_path.name} ({size_mb:.1f} MB)")
        built.append(wheel_path)

    print(f"\nBuilt {len(built)} wheel(s) in {dist_dir}/")
    if missing:
        print(f"Skipped {len(missing)} target(s) (archive not found): {', '.join(missing)}")

    if not built:
        print("ERROR: No wheels were built!", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
